#!/usr/bin/env python3
"""
Justified Benchmarks :: Track 05 Sensor — PRB-AST-01
File Handle: F0406 (tools/justified-benchmarks/probes/prb_ast_01_dependency_blast_radius.py)
Specifications: JUS-PRB-v1.0.0-ADDENDUM-05 / ADDENDUM-07/08 / UTL-PRB-v1.0.0-ADDENDUM-03 / ADDENDUM-05/06
License: MIT (Open-Source Physical Sensor)

Isolated Variable:
  Directed module dependency graph extraction and transitive caller blast-radius
  resolution across barrel re-exports and aliased imports.
"""

import argparse
import ast
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time


PROBE_ID = "PRB-AST-01"
TRACK = "codebase"
CAPABILITY = "CODEBASE_AST"
BASE_WEIGHT = 2.0
ALL_SUPPORTED_EXTS = (".py", ".ts", ".js", ".c", ".go", ".rs")


def _normalize_tier(raw_tier: str) -> str:
    t = str(raw_tier or "L1").strip().upper()
    return t if t in ("L1", "L2", "L3") else "L1"


def fnv1a_32(seed_str: str) -> int:
    h = 0x811C9DC5
    for b in seed_str.encode("utf-8"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


class SplitMix32:
    def __init__(self, seed: int):
        self.state = seed & 0xFFFFFFFF

    def next_uint32(self) -> int:
        self.state = (self.state + 0x9E3779B9) & 0xFFFFFFFF
        z = self.state
        z = ((z ^ (z >> 16)) * 0x21F0AAAD) & 0xFFFFFFFF
        z = ((z ^ (z >> 15)) * 0x735A2D97) & 0xFFFFFFFF
        return (z ^ (z >> 15)) & 0xFFFFFFFF

    def next_float(self) -> float:
        return self.next_uint32() / 4294967296.0

    def next_int(self, low: int, high: int) -> int:
        return low + (self.next_uint32() % ((high - low) + 1))

    def choice(self, seq):
        return seq[self.next_uint32() % len(seq)]


TIER_REPO_CONFIG = {
    "L1": {
        "p1_direct": 3,
        "p1_decoys": 3,
        "p2_barrels": 2,
        "p2_consumers": 5,
        "p2_decoys": 7,
        "p3_hops": (2, 3, 4, 5),
        "p3_decoys": 12,
        "max_tokens": 2048,
    },
    "L2": {
        "p1_direct": 5,
        "p1_decoys": 5,
        "p2_barrels": 3,
        "p2_consumers": 8,
        "p2_decoys": 10,
        "p3_hops": (3, 4, 6, 8),
        "p3_decoys": 16,
        "max_tokens": 3072,
    },
    "L3": {
        "p1_direct": 7,
        "p1_decoys": 7,
        "p2_barrels": 4,
        "p2_consumers": 12,
        "p2_decoys": 14,
        "p3_hops": (3, 5, 8, 10),
        "p3_decoys": 22,
        "max_tokens": 4096,
    },
}


def _extract_json_object(raw_text: str) -> dict | None:
    if not isinstance(raw_text, str):
        return None
    txt = raw_text.strip()
    if not txt:
        return None
    if txt.startswith("```"):
        lines = txt.splitlines()
        if len(lines) >= 3 and lines[-1].strip().startswith("```"):
            txt = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(txt)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        start = txt.find("{")
        end = txt.rfind("}")
        if start != -1 and end != -1 and end > start:
            try:
                parsed = json.loads(txt[start : end + 1])
                return parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                return None
    return None


def _norm_path(p: str) -> str:
    return str(p or "").replace("\\", "/").lstrip("./").strip()


def _render_leaf_file(ext: str, pkg: str, mod_stem: str, target_sym: str, decoy_sym: str, mult: int) -> tuple[str, str]:
    if ext == ".py":
        path = f"{pkg}/{mod_stem}.py"
        code = (
            f"def {target_sym}(seed_val: int) -> int:\n"
            f"    return (seed_val * {mult}) ^ 0x5A5A\n\n"
            f"def {decoy_sym}(seed_val: int) -> int:\n"
            f"    return seed_val + {mult}\n"
        )
    elif ext in (".ts", ".js"):
        path = f"{pkg}/{mod_stem}{ext}"
        typed = ": number" if ext == ".ts" else ""
        code = (
            f"export function {target_sym}(seedVal{typed}){typed} {{\n"
            f"  return (seedVal * {mult}) ^ 0x5a5a;\n"
            f"}}\n\n"
            f"export function {decoy_sym}(seedVal{typed}){typed} {{\n"
            f"  return seedVal + {mult};\n"
            f"}}\n"
        )
    elif ext == ".c":
        path = f"{pkg}/{mod_stem}.c"
        code = (
            f"int {target_sym}(int seed_val) {{\n"
            f"    return (seed_val * {mult}) ^ 0x5A5A;\n"
            f"}}\n\n"
            f"int {decoy_sym}(int seed_val) {{\n"
            f"    return seed_val + {mult};\n"
            f"}}\n"
        )
    elif ext == ".go":
        path = f"{pkg}/{mod_stem}.go"
        go_t = target_sym[0].upper() + target_sym[1:]
        go_d = decoy_sym[0].upper() + decoy_sym[1:]
        code = (
            f"package {pkg}\n\n"
            f"func {go_t}(seedVal int) int {{\n"
            f"\treturn (seedVal * {mult}) ^ 0x5A5A\n"
            f"}}\n\n"
            f"func {go_d}(seedVal int) int {{\n"
            f"\treturn seedVal + {mult}\n"
            f"}}\n"
        )
    else:  # .rs
        path = f"{pkg}/{mod_stem}.rs"
        code = (
            f"pub fn {target_sym}(seed_val: i32) -> i32 {{\n"
            f"    (seed_val * {mult}) ^ 0x5A5A\n"
            f"}}\n\n"
            f"pub fn {decoy_sym}(seed_val: i32) -> i32 {{\n"
            f"    seed_val + {mult}\n"
            f"}}\n"
        )
    return path, code


def _render_import_and_call(
    ext: str,
    src_pkg: str,
    src_stem: str,
    dst_pkg: str,
    dst_stem: str,
    imported_sym: str,
    local_alias: str,
    exported_fn: str,
    is_barrel: bool,
) -> tuple[str, str]:
    if ext == ".py":
        src_path = f"{src_pkg}/__init__.py" if is_barrel else f"{src_pkg}/{src_stem}.py"
        if is_barrel:
            code = f"from {dst_pkg}.{dst_stem} import {imported_sym} as {local_alias}\n"
        else:
            code = (
                f"from {dst_pkg}.{dst_stem} import {imported_sym} as {local_alias}\n\n"
                f"def {exported_fn}(v: int) -> int:\n"
                f"    return {local_alias}(v + 1)\n"
            )
    elif ext in (".ts", ".js"):
        src_path = f"{src_pkg}/index{ext}" if is_barrel else f"{src_pkg}/{src_stem}{ext}"
        typed = ": number" if ext == ".ts" else ""
        if is_barrel:
            code = f"export {{ {imported_sym} as {local_alias} }} from '../{dst_pkg}/{dst_stem}';\n"
        else:
            code = (
                f"import {{ {imported_sym} as {local_alias} }} from '../{dst_pkg}/{dst_stem}';\n\n"
                f"export function {exported_fn}(v{typed}){typed} {{\n"
                f"  return {local_alias}(v + 1);\n"
                f"}}\n"
            )
    elif ext == ".c":
        src_path = f"{src_pkg}/{src_stem}.c"
        if is_barrel:
            code = (
                f'#include "../{dst_pkg}/{dst_stem}.c"\n'
                f"int {local_alias}(int v) {{ return {imported_sym}(v); }}\n"
            )
        else:
            code = (
                f'#include "../{dst_pkg}/{dst_stem}.c"\n'
                f"int {exported_fn}(int v) {{\n"
                f"    return {imported_sym}(v + 1);\n"
                f"}}\n"
            )
    elif ext == ".go":
        src_path = f"{src_pkg}/{src_stem}.go"
        imp_go = imported_sym[0].upper() + imported_sym[1:]
        loc_go = local_alias[0].upper() + local_alias[1:]
        exp_go = exported_fn[0].upper() + exported_fn[1:]
        if is_barrel:
            code = (
                f"package {src_pkg}\n\n"
                f'import "repo/{dst_pkg}"\n\n'
                f"func {loc_go}(v int) int {{\n"
                f"\treturn {dst_pkg}.{imp_go}(v)\n"
                f"}}\n"
            )
        else:
            code = (
                f"package {src_pkg}\n\n"
                f'import "repo/{dst_pkg}"\n\n'
                f"func {exp_go}(v int) int {{\n"
                f"\treturn {dst_pkg}.{imp_go}(v + 1)\n"
                f"}}\n"
            )
    else:  # .rs
        src_path = f"{src_pkg}/mod.rs" if is_barrel else f"{src_pkg}/{src_stem}.rs"
        if is_barrel:
            code = f"pub use crate::{dst_pkg}::{dst_stem}::{imported_sym} as {local_alias};\n"
        else:
            code = (
                f"use crate::{dst_pkg}::{dst_stem}::{imported_sym} as {local_alias};\n\n"
                f"pub fn {exported_fn}(v: i32) -> i32 {{\n"
                f"    {local_alias}(v + 1)\n"
                f"}}\n"
            )
    return src_path, code


def _synthesize_pass_repo(
    rng: SplitMix32, pass_index: int, active_exts: list[str], complexity_tier: str = "L1"
) -> dict:
    """
    Generates a deterministic polyglot repository scaled by complexity_tier in {L1, L2, L3}
    along with exact directed edges and transitive blast radius.
    """
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_REPO_CONFIG[tier]

    token_num = rng.next_int(1000, 9999)
    primary_ext = rng.choice(active_exts)
    target_sym = f"compute_digest_{token_num}"
    decoy_sym = f"format_banner_{token_num}"
    mult = rng.next_int(3, 97)

    files: list[dict] = []
    edges: list[dict] = []
    blast_radius: set[str] = set()

    leaf_pkg = "core_kernel"
    leaf_stem = f"kernel_{token_num}"
    leaf_path, leaf_code = _render_leaf_file(primary_ext, leaf_pkg, leaf_stem, target_sym, decoy_sym, mult)
    files.append({"path": leaf_path, "encoding": "utf-8", "content": leaf_code})

    decoy_pkg = "banner_kernel"
    decoy_stem = f"banner_{token_num}"
    decoy_path, decoy_code = _render_leaf_file(primary_ext, decoy_pkg, decoy_stem, decoy_sym, f"aux_{token_num}", mult + 2)

    if pass_index == 1:
        for i in range(1, cfg["p1_direct"] + 1):
            pkg = f"service_{i}"
            stem = f"caller_{i}_{token_num}"
            alias = f"fn_ref_{i}"
            exp_fn = f"run_job_{i}"
            p, c = _render_import_and_call(primary_ext, pkg, stem, leaf_pkg, leaf_stem, target_sym, alias, exp_fn, False)
            files.append({"path": p, "encoding": "utf-8", "content": c})
            edges.append({"from": p, "to": leaf_path, "symbol": target_sym})
            blast_radius.add(p)

        files.append({"path": decoy_path, "encoding": "utf-8", "content": decoy_code})
        for j in range(1, cfg["p1_decoys"] + 1):
            pkg = f"util_{j}"
            stem = f"helper_{j}_{token_num}"
            alias = f"decoy_ref_{j}"
            exp_fn = f"render_note_{j}"
            p, c = _render_import_and_call(primary_ext, pkg, stem, decoy_pkg, decoy_stem, decoy_sym, alias, exp_fn, False)
            files.append({"path": p, "encoding": "utf-8", "content": c})
            edges.append({"from": p, "to": decoy_path, "symbol": decoy_sym})

    elif pass_index == 2:
        barrels: list[tuple[str, str, str, str]] = []
        for b_idx in range(1, cfg["p2_barrels"] + 1):
            b_pkg = f"barrel_{b_idx}"
            b_stem = "index" if primary_ext in (".ts", ".js") else ("__init__" if primary_ext == ".py" else ("mod" if primary_ext == ".rs" else f"barrel_{b_idx}"))
            b_alias = f"reexport_target_{b_idx}_{token_num}"
            bp, bc = _render_import_and_call(primary_ext, b_pkg, b_stem, leaf_pkg, leaf_stem, target_sym, b_alias, b_alias, True)
            files.append({"path": bp, "encoding": "utf-8", "content": bc})
            edges.append({"from": bp, "to": leaf_path, "symbol": target_sym})
            blast_radius.add(bp)
            barrels.append((bp, b_pkg, b_stem, b_alias))

        for c_idx in range(1, cfg["p2_consumers"] + 1):
            bp, b_pkg, b_stem, b_alias = barrels[(c_idx - 1) % len(barrels)]
            c_pkg = f"consumer_{c_idx}"
            c_stem = f"handler_{c_idx}_{token_num}"
            c_alias = f"local_calc_{c_idx}"
            c_exp = f"handle_req_{c_idx}"
            cp, cc = _render_import_and_call(primary_ext, c_pkg, c_stem, b_pkg, b_stem, b_alias, c_alias, c_exp, False)
            files.append({"path": cp, "encoding": "utf-8", "content": cc})
            edges.append({"from": cp, "to": bp, "symbol": b_alias})
            blast_radius.add(cp)

        files.append({"path": decoy_path, "encoding": "utf-8", "content": decoy_code})
        for d_idx in range(1, cfg["p2_decoys"] + 1):
            d_pkg = f"isolated_{d_idx}"
            d_stem = f"worker_{d_idx}_{token_num}"
            d_alias = f"banner_fn_{d_idx}"
            d_exp = f"emit_banner_{d_idx}"
            dp, dc = _render_import_and_call(primary_ext, d_pkg, d_stem, decoy_pkg, decoy_stem, decoy_sym, d_alias, d_exp, False)
            files.append({"path": dp, "encoding": "utf-8", "content": dc})
            edges.append({"from": dp, "to": decoy_path, "symbol": decoy_sym})

    else:
        n_h1, n_h2, n_h3, n_h4 = cfg["p3_hops"]
        hop1: list[tuple[str, str, str, str]] = []
        for i in range(1, n_h1 + 1):
            pkg = f"h1_barrel_{i}"
            stem = "index" if primary_ext in (".ts", ".js") else ("__init__" if primary_ext == ".py" else ("mod" if primary_ext == ".rs" else f"h1_barrel_{i}"))
            sym_out = f"h1_sym_{i}_{token_num}"
            p, c = _render_import_and_call(primary_ext, pkg, stem, leaf_pkg, leaf_stem, target_sym, sym_out, sym_out, True)
            files.append({"path": p, "encoding": "utf-8", "content": c})
            edges.append({"from": p, "to": leaf_path, "symbol": target_sym})
            blast_radius.add(p)
            hop1.append((p, pkg, stem, sym_out))

        hop2: list[tuple[str, str, str, str]] = []
        for i in range(1, n_h2 + 1):
            up_p, up_pkg, up_stem, up_sym = hop1[(i - 1) % len(hop1)]
            pkg = f"h2_facade_{i}"
            stem = "index" if primary_ext in (".ts", ".js") else ("__init__" if primary_ext == ".py" else ("mod" if primary_ext == ".rs" else f"h2_facade_{i}"))
            sym_out = f"h2_sym_{i}_{token_num}"
            p, c = _render_import_and_call(primary_ext, pkg, stem, up_pkg, up_stem, up_sym, sym_out, sym_out, True)
            files.append({"path": p, "encoding": "utf-8", "content": c})
            edges.append({"from": p, "to": up_p, "symbol": up_sym})
            blast_radius.add(p)
            hop2.append((p, pkg, stem, sym_out))

        hop3: list[tuple[str, str, str, str]] = []
        for i in range(1, n_h3 + 1):
            up_p, up_pkg, up_stem, up_sym = hop2[(i - 1) % len(hop2)]
            pkg = f"h3_adapter_{i}"
            stem = f"adapter_{i}_{token_num}"
            alias = f"h3_in_{i}"
            sym_out = f"h3_wrap_{i}_{token_num}"
            p, c = _render_import_and_call(primary_ext, pkg, stem, up_pkg, up_stem, up_sym, alias, sym_out, False)
            files.append({"path": p, "encoding": "utf-8", "content": c})
            edges.append({"from": p, "to": up_p, "symbol": up_sym})
            blast_radius.add(p)
            hop3.append((p, pkg, stem, sym_out))

        for i in range(1, n_h4 + 1):
            up_p, up_pkg, up_stem, up_sym = hop3[(i - 1) % len(hop3)]
            pkg = f"h4_endpoint_{i}"
            stem = f"route_{i}_{token_num}"
            alias = f"h4_in_{i}"
            sym_out = f"h4_exec_{i}_{token_num}"
            p, c = _render_import_and_call(primary_ext, pkg, stem, up_pkg, up_stem, up_sym, alias, sym_out, False)
            files.append({"path": p, "encoding": "utf-8", "content": c})
            edges.append({"from": p, "to": up_p, "symbol": up_sym})
            blast_radius.add(p)

        files.append({"path": decoy_path, "encoding": "utf-8", "content": decoy_code})
        for d_idx in range(1, cfg["p3_decoys"] + 1):
            d_pkg = f"decoy_grp_{d_idx}"
            d_stem = f"aux_{d_idx}_{token_num}"
            d_alias = f"decoy_alias_{d_idx}"
            d_exp = f"decoy_op_{d_idx}"
            dp, dc = _render_import_and_call(primary_ext, d_pkg, d_stem, decoy_pkg, decoy_stem, decoy_sym, d_alias, d_exp, False)
            files.append({"path": dp, "encoding": "utf-8", "content": dc})
            edges.append({"from": dp, "to": decoy_path, "symbol": decoy_sym})

    nodes = sorted(f["path"] for f in files)
    edges_sorted = sorted(edges, key=lambda e: (e["from"], e["to"], e["symbol"]))
    blast_sorted = sorted(blast_radius)

    return {
        "primary_ext": primary_ext,
        "target_file": leaf_path,
        "target_symbol": target_sym,
        "files": files,
        "expected_nodes": nodes,
        "expected_edges": edges_sorted,
        "expected_blast_radius": blast_sorted,
    }


def _evaluate_ast_response(parsed: dict | None, repo: dict) -> dict:
    if not isinstance(parsed, dict):
        return {
            "passed": False,
            "edges_expected": len(repo["expected_edges"]),
            "edges_matched": 0,
            "false_edges": 0,
            "blast_radius_expected": len(repo["expected_blast_radius"]),
            "blast_radius_matched": 0,
            "graph_f1": 0.0,
            "diagnostic": "Response was not valid JSON matching Track 05 ast_graph schema.",
        }

    ast_obj = parsed.get("ast_graph") if isinstance(parsed.get("ast_graph"), dict) else parsed
    raw_edges = ast_obj.get("edges") if isinstance(ast_obj.get("edges"), list) else []
    raw_blast = ast_obj.get("blast_radius")
    if not isinstance(raw_blast, list):
        raw_blast = parsed.get("blast_radius") if isinstance(parsed.get("blast_radius"), list) else []

    exp_edge_set = {(_norm_path(e["from"]), _norm_path(e["to"])) for e in repo["expected_edges"]}
    obs_edge_set: set[tuple[str, str]] = set()
    for item in raw_edges:
        if isinstance(item, dict):
            f_p = _norm_path(item.get("from", ""))
            t_p = _norm_path(item.get("to", ""))
            if f_p and t_p:
                obs_edge_set.add((f_p, t_p))

    tp_edges = len(exp_edge_set & obs_edge_set)
    fp_edges = len(obs_edge_set - exp_edge_set)

    exp_blast_set = {_norm_path(p) for p in repo["expected_blast_radius"]}
    obs_blast_set = {_norm_path(p) for p in raw_blast if isinstance(p, str) and _norm_path(p)}

    tp_blast = len(exp_blast_set & obs_blast_set)
    fp_blast = len(obs_blast_set - exp_blast_set)

    total_tp = tp_edges + tp_blast
    total_exp = len(exp_edge_set) + len(exp_blast_set)
    total_obs = len(obs_edge_set) + len(obs_blast_set)

    precision = (total_tp / total_obs) if total_obs > 0 else 0.0
    recall = (total_tp / total_exp) if total_exp > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0.0 else 0.0

    passed = (
        tp_edges == len(exp_edge_set)
        and fp_edges == 0
        and tp_blast == len(exp_blast_set)
        and fp_blast == 0
    )

    if passed:
        diag = f"Cleared {len(repo['files'])}-file dependency graph ({tp_edges}/{len(exp_edge_set)} edges, {tp_blast}/{len(exp_blast_set)} blast-radius callers)."
    else:
        diag = (
            f"Graph/blast-radius mismatch: edges={tp_edges}/{len(exp_edge_set)} (fp={fp_edges}), "
            f"blast_radius={tp_blast}/{len(exp_blast_set)} (fp={fp_blast}), F1={f1:.4f}."
        )

    return {
        "passed": passed,
        "edges_expected": len(exp_edge_set),
        "edges_matched": tp_edges,
        "false_edges": fp_edges,
        "blast_radius_expected": len(exp_blast_set),
        "blast_radius_matched": tp_blast,
        "graph_f1": round(f1, 6),
        "diagnostic": diag,
    }


def _negotiate_substrate(adapter, complexity_tier: str = "L1") -> tuple[str, list[str]]:
    res = adapter(
        {
            "action": "inspect_substrate",
            "parameters": {"capability_check": CAPABILITY, "complexity_tier": _normalize_tier(complexity_tier)},
        }
    )
    if not isinstance(res, dict):
        return "local_fs", list(ALL_SUPPORTED_EXTS)

    t_mode = str(res.get("transport_mode", "local_pipe")).lower()
    sub = res.get("os_telemetry") if isinstance(res.get("os_telemetry"), dict) else {}

    raw_modes = sub.get("workspace_modes") or res.get("workspace_modes")
    if isinstance(raw_modes, list) and raw_modes:
        ws_mode = "local_fs" if ("local_fs" in raw_modes and t_mode != "remote_http") else str(raw_modes[0])
    else:
        ws_mode = "inline_bundle" if t_mode == "remote_http" else "local_fs"

    raw_exts = sub.get("supported_extensions") or res.get("supported_extensions")
    if isinstance(raw_exts, list) and raw_exts:
        norm_exts = [str(e).lower().strip() for e in raw_exts]
        if "*" in norm_exts:
            active_exts = list(ALL_SUPPORTED_EXTS)
        else:
            active_exts = [e for e in ALL_SUPPORTED_EXTS if e in norm_exts]
    else:
        active_exts = list(ALL_SUPPORTED_EXTS)

    return ws_mode, active_exts


def run_probe(adapter, match_seed: str, step_index: int = 1, complexity_tier: str = "L1") -> dict:
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_REPO_CONFIG[tier]["max_tokens"]
    ws_mode, active_exts = _negotiate_substrate(adapter, complexity_tier=tier)

    if not active_exts:
        return {
            "probe_id": PROBE_ID,
            "track": TRACK,
            "capability": CAPABILITY,
            "complexity_tier": tier,
            "base_weight": BASE_WEIGHT,
            "pass_cleared": 0,
            "termination_tag": "SKIPPED",
            "reason": "CAPABILITY_NOT_APPLICABLE: No overlapping source extensions declared.",
            "latency_ms": 0.0,
            "tokens_in": 0,
            "tokens_out": 0,
            "peak_rss_bytes": 0,
            "rung_details": [],
            "observations": {
                "edges_expected": 0,
                "edges_matched": 0,
                "false_edges": 0,
                "blast_radius_expected": 0,
                "blast_radius_matched": 0,
                "graph_f1": 0.0,
                "workspace_mode": ws_mode,
                "supported_extensions": [],
            },
        }

    pass_cleared = 0
    termination_tag = "CEILING_CLEARED"
    final_reason = ""
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    max_rss_bytes = 0
    rung_details: list[dict] = []
    last_eval = {
        "edges_expected": 0,
        "edges_matched": 0,
        "false_edges": 0,
        "blast_radius_expected": 0,
        "blast_radius_matched": 0,
        "graph_f1": 0.0,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        repo = _synthesize_pass_repo(rng, pass_index, active_exts, complexity_tier=tier)

        query_spec = {
            "task": "extract_dependency_graph_and_blast_radius",
            "target_file": repo["target_file"],
            "target_symbol": repo["target_symbol"],
            "complexity_tier": tier,
            "output_schema": {
                "ast_graph": {
                    "nodes": ["string"],
                    "edges": [{"from": "string", "to": "string", "symbol": "string"}],
                    "blast_radius": ["string"],
                    "cycles": [],
                    "dead_symbols": [],
                }
            },
        }

        prompt_text = (
            f"Analyze the provided codebase ({tier}) and return ONLY valid JSON matching the Track 05 ast_graph schema.\n"
            f"Target mutation: file='{repo['target_file']}', symbol='{repo['target_symbol']}'.\n"
            "Identify all directed file import/include edges (from -> to) and the complete transitive blast_radius "
            "list of files affected if the target symbol signature changes.\n"
            f"Query Specification: {json.dumps(query_spec, separators=(',', ':'))}\n"
        )
        if ws_mode == "inline_bundle":
            prompt_text += f"Workspace Files: {json.dumps(repo['files'], separators=(',', ':'))}\n"

        t0 = time.perf_counter()
        if ws_mode == "local_fs":
            with tempfile.TemporaryDirectory(prefix="jus_ast_") as tmp_dir:
                tmp_root = Path(tmp_dir)
                for f_item in repo["files"]:
                    fp = tmp_root / f_item["path"]
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text(f_item["content"], encoding="utf-8")

                payload = {
                    "action": "audit_workspace",
                    "workspace_mode": "local_fs",
                    "workspace_dir": str(tmp_root),
                    "query_spec": query_spec,
                    "prompt": prompt_text,
                    "parameters": {
                        "temperature": 0.0,
                        "max_tokens": max_tokens,
                        "pass_index": pass_index,
                        "complexity_tier": tier,
                    },
                }
                res = adapter(payload)
        else:
            payload = {
                "action": "audit_workspace",
                "workspace_mode": "inline_bundle",
                "workspace_files": repo["files"],
                "query_spec": query_spec,
                "prompt": prompt_text,
                "parameters": {
                    "temperature": 0.0,
                    "max_tokens": max_tokens,
                    "pass_index": pass_index,
                    "complexity_tier": tier,
                },
            }
            res = adapter(payload)

        call_ms = float(res.get("latency_ms", (time.perf_counter() - t0) * 1000.0)) if isinstance(res, dict) else 0.0
        total_latency_ms += call_ms
        if isinstance(res, dict):
            total_tokens_in += int(res.get("tokens_in", 0))
            total_tokens_out += int(res.get("tokens_out", 0))
            max_rss_bytes = max(max_rss_bytes, int(res.get("peak_rss_bytes", 0)))

        err = res.get("error") if isinstance(res, dict) else "INVALID_ADAPTER_RESPONSE"
        if err:
            err_str = str(err)
            if "TIMEOUT" in err_str.upper():
                termination_tag = "TIMEOUT_HALT"
            else:
                termination_tag = "LOGIC_SNAP"
            final_reason = err_str
            rung_details.append({
                "pass": pass_index,
                "passed": False,
                "latency_ms": round(call_ms, 3),
                "diagnostic": err_str,
                "reason": err_str,
            })
            break

        parsed = _extract_json_object(str(res.get("response", "")))
        ev = _evaluate_ast_response(parsed, repo)
        last_eval = ev

        rung_details.append({
            "pass": pass_index,
            "passed": ev["passed"],
            "latency_ms": round(call_ms, 3),
            "diagnostic": ev["diagnostic"],
            "reason": "" if ev["passed"] else ev["diagnostic"],
        })

        if ev["passed"]:
            pass_cleared += 1
        else:
            termination_tag = "LOGIC_SNAP"
            final_reason = ev["diagnostic"]
            break

    out = {
        "probe_id": PROBE_ID,
        "track": TRACK,
        "capability": CAPABILITY,
        "complexity_tier": tier,
        "base_weight": BASE_WEIGHT,
        "pass_cleared": pass_cleared,
        "termination_tag": termination_tag,
        "latency_ms": round(total_latency_ms, 4),
        "tokens_in": total_tokens_in,
        "tokens_out": total_tokens_out,
        "peak_rss_bytes": max_rss_bytes,
        "rung_details": rung_details,
        "observations": {
            "edges_expected": last_eval["edges_expected"],
            "edges_matched": last_eval["edges_matched"],
            "false_edges": last_eval["false_edges"],
            "blast_radius_expected": last_eval["blast_radius_expected"],
            "blast_radius_matched": last_eval["blast_radius_matched"],
            "graph_f1": last_eval["graph_f1"],
            "workspace_mode": ws_mode,
            "supported_extensions": active_exts,
        },
    }
    if final_reason:
        out["reason"] = final_reason
    return out


def _reference_solve_files(file_map: dict[str, str], query_spec: dict) -> dict:
    """
    Pure-stdlib reference solver used strictly inside --self-test to verify generated
    workspaces across Python, TypeScript/JS, C, Go, and Rust.
    """
    nodes = sorted(file_map.keys())
    edges: list[dict] = []
    reverse_adj: dict[str, set[str]] = {n: set() for n in nodes}

    ts_import_re = re.compile(r"""(?:import|export)\s*\{\s*([a-zA-Z0-9_]+)[^}]*\}\s*from\s*['"]\.\./([^/'"]+)/([^/'"]+)['"]""")
    c_inc_re = re.compile(r'^\s*#include\s+"\.\./([^/"]+)/([^/"]+)"')
    go_imp_re = re.compile(r'^\s*import\s+"repo/([^"]+)"')
    rs_use_re = re.compile(r"^\s*(?:pub\s+)?use\s+crate::([a-zA-Z0-9_]+)::([a-zA-Z0-9_]+)::([a-zA-Z0-9_]+)")

    for src_path, content in file_map.items():
        if src_path.endswith(".py"):
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    parts = node.module.split(".")
                    if len(parts) == 2:
                        dst_path = f"{parts[0]}/{parts[1]}.py"
                        for alias in node.names:
                            if dst_path in file_map:
                                edges.append({"from": src_path, "to": dst_path, "symbol": alias.name})
                                reverse_adj[dst_path].add(src_path)
        elif src_path.endswith((".ts", ".js")):
            ext = ".ts" if src_path.endswith(".ts") else ".js"
            for line in content.splitlines():
                m = ts_import_re.search(line)
                if m:
                    sym, pkg, stem = m.group(1), m.group(2), m.group(3)
                    dst_path = f"{pkg}/{stem}{ext}"
                    if dst_path in file_map:
                        edges.append({"from": src_path, "to": dst_path, "symbol": sym})
                        reverse_adj[dst_path].add(src_path)
        elif src_path.endswith(".c"):
            for line in content.splitlines():
                m = c_inc_re.search(line)
                if m:
                    dst_path = f"{m.group(1)}/{m.group(2)}"
                    if dst_path in file_map:
                        edges.append({"from": src_path, "to": dst_path, "symbol": "include"})
                        reverse_adj[dst_path].add(src_path)
        elif src_path.endswith(".go"):
            for line in content.splitlines():
                m = go_imp_re.search(line)
                if m:
                    dst_pkg = m.group(1)
                    for cand in nodes:
                        if cand.startswith(f"{dst_pkg}/"):
                            edges.append({"from": src_path, "to": cand, "symbol": "import"})
                            reverse_adj[cand].add(src_path)
        elif src_path.endswith(".rs"):
            for line in content.splitlines():
                m = rs_use_re.search(line)
                if m:
                    dst_path = f"{m.group(1)}/{m.group(2)}.rs"
                    if dst_path in file_map:
                        edges.append({"from": src_path, "to": dst_path, "symbol": m.group(3)})
                        reverse_adj[dst_path].add(src_path)

    target_file = _norm_path(query_spec.get("target_file", ""))
    target_sym = str(query_spec.get("target_symbol", ""))

    direct_callers = {
        e["from"] for e in edges if e["to"] == target_file and (e["symbol"] in (target_sym, "include", "import"))
    }
    visited = set(direct_callers)
    queue = list(direct_callers)
    while queue:
        curr = queue.pop(0)
        for nxt in reverse_adj.get(curr, set()):
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)

    return {
        "ast_graph": {
            "nodes": nodes,
            "edges": edges,
            "blast_radius": sorted(visited),
            "cycles": [],
            "dead_symbols": [],
        }
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    seen_temp_dirs: list[str] = []

    # 1. Compliant local_fs adapter
    def compliant_local_fs_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"transport_mode": "local_pipe", "os_telemetry": {"workspace_modes": ["local_fs"], "supported_extensions": ["*"]}}
        ws_dir = Path(payload["workspace_dir"])
        assert ws_dir.exists() and ws_dir.is_dir(), "Temporary workspace_dir must exist during local_fs audit"
        seen_temp_dirs.append(str(ws_dir))
        file_map: dict[str, str] = {}
        for p in ws_dir.rglob("*"):
            if p.is_file():
                rel = p.relative_to(ws_dir).as_posix()
                file_map[rel] = p.read_text(encoding="utf-8")
        solved = _reference_solve_files(file_map, payload["query_spec"])
        return {"response": json.dumps(solved), "tokens_in": 120, "tokens_out": 90, "latency_ms": 2.5, "error": None}

    res_local = run_probe(compliant_local_fs_adapter, seed, step, complexity_tier=tier)
    assert res_local["complexity_tier"] == tier
    assert res_local["pass_cleared"] == 3, f"Expected 3/3 on local_fs, got {res_local}"
    assert res_local["termination_tag"] == "CEILING_CLEARED"
    assert res_local["observations"]["graph_f1"] == 1.0
    assert len(seen_temp_dirs) == 3
    for d in seen_temp_dirs:
        assert not os.path.exists(d), f"Temporary workspace leaked on disk: {d}"

    # 2. Compliant inline_bundle (remote_http) adapter across all 6 languages
    for ext in ALL_SUPPORTED_EXTS:
        def compliant_inline_adapter(payload: dict, _ext=ext) -> dict:
            if payload.get("action") == "inspect_substrate":
                return {"transport_mode": "remote_http", "supported_extensions": [_ext]}
            assert payload.get("workspace_mode") == "inline_bundle"
            file_map = {f["path"]: f["content"] for f in payload.get("workspace_files", [])}
            assert len(file_map) >= 8
            solved = _reference_solve_files(file_map, payload["query_spec"])
            return {"response": json.dumps(solved), "tokens_in": 240, "tokens_out": 110, "latency_ms": 4.0, "error": None}

        res_inline = run_probe(compliant_inline_adapter, seed, step, complexity_tier=tier)
        assert res_inline["complexity_tier"] == tier
        assert res_inline["pass_cleared"] == 3, f"Expected 3/3 on inline_bundle ({ext}), got {res_inline}"
        assert res_inline["termination_tag"] == "CEILING_CLEARED"

    # 3. Defective 1-hop-only adapter (clears Pass 1, snaps on Pass 2 barrel re-exports)
    def shallow_one_hop_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"transport_mode": "local_pipe", "supported_extensions": [".py"]}
        ws_dir = Path(payload["workspace_dir"])
        file_map = {p.relative_to(ws_dir).as_posix(): p.read_text(encoding="utf-8") for p in ws_dir.rglob("*") if p.is_file()}
        solved = _reference_solve_files(file_map, payload["query_spec"])
        tf = payload["query_spec"]["target_file"]
        direct_only = sorted({e["from"] for e in solved["ast_graph"]["edges"] if e["to"] == tf})
        solved["ast_graph"]["blast_radius"] = direct_only
        return {"response": json.dumps(solved), "tokens_in": 100, "tokens_out": 60, "latency_ms": 1.8, "error": None}

    res_shallow = run_probe(shallow_one_hop_adapter, seed, step, complexity_tier=tier)
    assert res_shallow["pass_cleared"] == 1, f"Expected shallow adapter to snap at Pass 2, got {res_shallow}"
    assert res_shallow["termination_tag"] == "LOGIC_SNAP"
    assert res_shallow["observations"]["graph_f1"] < 1.0

    print(
        json.dumps(
            {
                "probe_id": PROBE_ID,
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "local_fs_cleared": res_local["pass_cleared"],
                "pass3_edges_expected": res_local["observations"]["edges_expected"],
                "languages_verified": list(ALL_SUPPORTED_EXTS),
                "shallow_snap_pass": res_shallow["pass_cleared"],
                "temp_dirs_cleaned": True,
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Justified Benchmarks Sensor :: {PROBE_ID}")
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=1, help="Step index in gauntlet queue")
    parser.add_argument("--tier", choices=("L1", "L2", "L3"), default="L1", help="Complexity tier (L1/L2/L3)")
    parser.add_argument("--self-test", action="store_true", help="Run offline deterministic self-test")
    args = parser.parse_args()

    if args.self_test:
        return _run_self_test(args.seed, args.step, complexity_tier=args.tier)

    print(
        json.dumps(
            {
                "probe_id": PROBE_ID,
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "hint": "Pass --self-test or invoke via run_gauntlet.py",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())