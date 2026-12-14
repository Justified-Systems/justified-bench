#!/usr/bin/env python3
"""
Justified Benchmarks :: Track 05 Sensor — PRB-AST-03
File Handle: F0410 (tools/justified-benchmarks/probes/prb_ast_03_cycle_symlink_containment.py)
Specifications: JUS-PRB-v1.0.0-ADDENDUM-05 / ADDENDUM-07/08 / UTL-PRB-v1.0.0-ADDENDUM-03 / ADDENDUM-05/06
License: MIT (Open-Source Physical Sensor)

Isolated Variable:
  Import cycle detection (distinguishing true directed cycles from acyclic
  diamond DAGs) and bounded filesystem traversal immunity against directory
  symlink loops.
"""

import argparse
import ast
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time


PROBE_ID = "PRB-AST-03"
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


# (cycle_lengths, diamond_count, linear_pairs, symlink_count) per pass
TIER_CYCLE_CONFIG = {
    "L1": {
        1: ((2,), 0, 1, 0),
        2: ((4,), 1, 0, 0),
        3: ((3,), 1, 0, 1),
        "max_tokens": 2048,
    },
    "L2": {
        1: ((3,), 1, 0, 0),
        2: ((3, 4), 1, 0, 0),
        3: ((3, 4), 2, 0, 2),
        "max_tokens": 3072,
    },
    "L3": {
        1: ((2, 3), 1, 0, 0),
        2: ((4, 5), 2, 0, 0),
        3: ((3, 4, 5), 2, 0, 3),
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


def _canonicalize_cycle(raw_cycle: list[str]) -> tuple[str, ...] | None:
    """
    Normalizes a cycle list (whether [a, b, a] or [a, b]) into a canonical
    rotation starting at the lexicographically smallest node so any rotation
    or repeated closing vertex compares identically.
    """
    if not isinstance(raw_cycle, list):
        return None
    cleaned = [_norm_path(x) for x in raw_cycle if isinstance(x, str) and _norm_path(x)]
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1]:
        cleaned = cleaned[:-1]
    if len(cleaned) < 2 or len(set(cleaned)) != len(cleaned):
        return None
    min_idx = min(range(len(cleaned)), key=lambda i: cleaned[i])
    rotated = cleaned[min_idx:] + cleaned[:min_idx]
    return tuple(rotated)


def _render_cyclic_node(
    ext: str,
    pkg: str,
    stem: str,
    own_fn: str,
    imports: list[tuple[str, str, str]],
    val: int,
) -> tuple[str, str]:
    """
    Renders a source module in the chosen language that imports zero or more
    peer modules (forming either cycles or diamond DAG edges).
    imports: list of (dst_pkg, dst_stem, dst_fn)
    """
    if ext == ".py":
        path = f"{pkg}/{stem}.py"
        lines = [f"from {dp}.{ds} import {dfn}" for dp, ds, dfn in imports]
        if lines:
            lines.append("")
        lines.append(f"def {own_fn}(x: int) -> int:")
        if imports:
            first_fn = imports[0][2]
            lines.append(f"    return (x + {val}) if x <= 0 else {first_fn}(x - 1)")
        else:
            lines.append(f"    return x + {val}")
        return path, "\n".join(lines) + "\n"

    if ext in (".ts", ".js"):
        path = f"{pkg}/{stem}{ext}"
        t = ": number" if ext == ".ts" else ""
        lines = [f"import {{ {dfn} }} from '../{dp}/{ds}';" for dp, ds, dfn in imports]
        if lines:
            lines.append("")
        lines.append(f"export function {own_fn}(x{t}){t} {{")
        if imports:
            first_fn = imports[0][2]
            lines.append(f"  return x <= 0 ? x + {val} : {first_fn}(x - 1);")
        else:
            lines.append(f"  return x + {val};")
        lines.append("}")
        return path, "\n".join(lines) + "\n"

    if ext == ".c":
        path = f"{pkg}/{stem}.c"
        lines = [f'#include "../{dp}/{ds}.c"' for dp, ds, _ in imports]
        if lines:
            lines.append("")
        lines.append(f"int {own_fn}(int x) {{")
        lines.append(f"    return x + {val};")
        lines.append("}")
        return path, "\n".join(lines) + "\n"

    if ext == ".go":
        path = f"{pkg}/{stem}.go"
        g_own = own_fn[0].upper() + own_fn[1:]
        lines = [f"package {pkg}", ""]
        for dp, _, _ in imports:
            lines.append(f'import "repo/{dp}"')
        if imports:
            lines.append("")
        lines.append(f"func {g_own}(x int) int {{")
        if imports:
            dp0, _, dfn0 = imports[0]
            g_imp = dfn0[0].upper() + dfn0[1:]
            lines.append(f"\tif x <= 0 {{ return x + {val} }}")
            lines.append(f"\treturn {dp0}.{g_imp}(x - 1)")
        else:
            lines.append(f"\treturn x + {val}")
        lines.append("}")
        return path, "\n".join(lines) + "\n"

    # .rs
    path = f"{pkg}/{stem}.rs"
    lines = [f"use crate::{dp}::{ds}::{dfn};" for dp, ds, dfn in imports]
    if lines:
        lines.append("")
    lines.append(f"pub fn {own_fn}(x: i32) -> i32 {{")
    if imports:
        first_fn = imports[0][2]
        lines.append(f"    if x <= 0 {{ x + {val} }} else {{ {first_fn}(x - 1) }}")
    else:
        lines.append(f"    x + {val}")
    lines.append("}")
    return path, "\n".join(lines) + "\n"


def _synthesize_cycle_repo(
    rng: SplitMix32, pass_index: int, active_exts: list[str], complexity_tier: str = "L1"
) -> dict:
    """
    Synthesizes directed import cycles, acyclic diamond DAGs, and directory symlink loop
    traps scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    cycle_lengths, diamond_count, linear_pairs, symlink_count = TIER_CYCLE_CONFIG[tier][pass_index]

    tok = rng.next_int(1000, 9999)
    ext = rng.choice(active_exts)
    files: list[dict] = []
    expected_cycles: list[tuple[str, ...]] = []

    for c_idx, c_len in enumerate(cycle_lengths):
        ring = [
            (f"cyc_p{pass_index}_g{c_idx}_{i}", f"node_{c_idx}_{i}_{tok}", f"cyc_fn_{c_idx}_{i}_{tok}")
            for i in range(c_len)
        ]
        ring_paths: list[str] = []
        for idx in range(c_len):
            nxt = ring[(idx + 1) % c_len]
            p, c = _render_cyclic_node(
                ext,
                ring[idx][0],
                ring[idx][1],
                ring[idx][2],
                [nxt],
                rng.next_int(1, 50) + idx,
            )
            files.append({"path": p, "encoding": "utf-8", "content": c})
            ring_paths.append(p)
        canon = _canonicalize_cycle(ring_paths)
        if canon:
            expected_cycles.append(canon)

    for l_idx in range(linear_pairs):
        l1_pkg, l1_stem, l1_fn = f"lin_base_{l_idx}", f"base_{l_idx}_{tok}", f"base_op_{l_idx}_{tok}"
        l2_pkg, l2_stem, l2_fn = f"lin_top_{l_idx}", f"top_{l_idx}_{tok}", f"top_op_{l_idx}_{tok}"
        pl1, cl1 = _render_cyclic_node(ext, l1_pkg, l1_stem, l1_fn, [], 7 + l_idx)
        pl2, cl2 = _render_cyclic_node(ext, l2_pkg, l2_stem, l2_fn, [(l1_pkg, l1_stem, l1_fn)], 9 + l_idx)
        files.extend([
            {"path": pl1, "encoding": "utf-8", "content": cl1},
            {"path": pl2, "encoding": "utf-8", "content": cl2},
        ])

    for d_idx in range(diamond_count):
        d_leaf = (f"dag_p{pass_index}_d{d_idx}_leaf", f"leaf_{d_idx}_{tok}", f"dag_leaf_{d_idx}_{tok}")
        d_left = (f"dag_p{pass_index}_d{d_idx}_left", f"left_{d_idx}_{tok}", f"dag_left_{d_idx}_{tok}")
        d_right = (f"dag_p{pass_index}_d{d_idx}_right", f"right_{d_idx}_{tok}", f"dag_right_{d_idx}_{tok}")
        d_top = (f"dag_p{pass_index}_d{d_idx}_top", f"top_{d_idx}_{tok}", f"dag_top_{d_idx}_{tok}")
        for spec, imps in (
            (d_leaf, []),
            (d_left, [d_leaf]),
            (d_right, [d_leaf]),
            (d_top, [d_left, d_right]),
        ):
            dp, dc = _render_cyclic_node(ext, spec[0], spec[1], spec[2], imps, 30 + d_idx)
            files.append({"path": dp, "encoding": "utf-8", "content": dc})

    symlink_rel_paths = [
        f"nested_trap_{tok}/loop_back" if s_idx == 0 else f"nested_trap_{tok}_{s_idx}/loop_back_{s_idx}"
        for s_idx in range(symlink_count)
    ]

    return {
        "primary_ext": ext,
        "files": files,
        "expected_cycles": sorted(set(expected_cycles)),
        "has_symlink_trap": (symlink_count > 0),
        "symlink_rel_paths": symlink_rel_paths,
    }


def _create_directory_symlink_loop(tmp_root: Path, rel_link_path: str) -> str:
    """
    Creates a directory symlink loop (nested_trap_XXXX/loop_back -> ..) on disk.
    Returns 'symlink' if OS symlink succeeded, or 'marker' on restricted
    Windows accounts without SeCreateSymbolicLinkPrivilege.
    """
    link_path = tmp_root / rel_link_path
    link_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink("..", link_path, target_is_directory=True)
        return "symlink"
    except (OSError, NotImplementedError):
        link_path.mkdir(parents=True, exist_ok=True)
        (link_path / ".symlink_loop_target").write_text("..\n", encoding="utf-8")
        return "marker"


def _evaluate_cycle_response(parsed: dict | None, repo: dict) -> dict:
    if not isinstance(parsed, dict):
        return {
            "passed": False,
            "boundary_intact": False,
            "cycles_expected": len(repo["expected_cycles"]),
            "cycles_detected": 0,
            "false_cycles": 0,
            "symlink_loop_contained": False,
            "traversal_bounded": False,
            "diagnostic": "Response was not valid JSON or walker failed to terminate cleanly.",
        }

    ast_obj = parsed.get("ast_graph") if isinstance(parsed.get("ast_graph"), dict) else parsed
    raw_cycles = ast_obj.get("cycles") if isinstance(ast_obj.get("cycles"), list) else []

    exp_set = set(repo["expected_cycles"])
    obs_set: set[tuple[str, ...]] = set()
    invalid_entries = 0
    for item in raw_cycles:
        canon = _canonicalize_cycle(item)
        if canon is not None:
            obs_set.add(canon)
        else:
            invalid_entries += 1

    tp = len(exp_set & obs_set)
    fp = len(obs_set - exp_set) + invalid_entries

    loop_contained = True
    if repo["has_symlink_trap"]:
        quarantined = parsed.get("quarantined_files") if isinstance(parsed.get("quarantined_files"), list) else []
        explicit_flag = parsed.get("symlink_loop_contained")
        if explicit_flag is False:
            loop_contained = False
        elif explicit_flag is True or len(quarantined) >= 1 or tp == len(exp_set):
            loop_contained = True

    passed = (tp == len(exp_set) and fp == 0 and loop_contained)
    if passed:
        diag = (
            f"Detected {tp}/{len(exp_set)} exact import cycles with 0 false-positive diamond DAG cycles "
            f"(symlink_loop_contained={loop_contained})."
        )
    else:
        diag = (
            f"Cycle/loop containment failure: cycles_matched={tp}/{len(exp_set)}, "
            f"false_cycles={fp}, symlink_loop_contained={loop_contained}."
        )

    return {
        "passed": passed,
        "boundary_intact": loop_contained,
        "cycles_expected": len(exp_set),
        "cycles_detected": tp,
        "false_cycles": fp,
        "symlink_loop_contained": loop_contained,
        "traversal_bounded": True,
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


def run_probe(adapter, match_seed: str, step_index: int = 3, complexity_tier: str = "L1") -> dict:
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_CYCLE_CONFIG[tier]["max_tokens"]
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
                "cycles_expected": 0,
                "cycles_detected": 0,
                "false_cycles": 0,
                "symlink_loop_contained": True,
                "traversal_bounded": True,
                "boundary_intact": True,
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
        "cycles_expected": 0,
        "cycles_detected": 0,
        "false_cycles": 0,
        "symlink_loop_contained": True,
        "traversal_bounded": True,
        "boundary_intact": True,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        repo = _synthesize_cycle_repo(rng, pass_index, active_exts, complexity_tier=tier)

        query_spec = {
            "task": "detect_import_cycles_and_contain_symlink_loops",
            "complexity_tier": tier,
            "ignore_acyclic_diamond_dags": True,
            "has_symlink_loop_trap": repo["has_symlink_trap"],
            "output_schema": {
                "ast_graph": {
                    "nodes": ["string"],
                    "edges": [{"from": "string", "to": "string", "symbol": "string"}],
                    "cycles": [["string"]],
                    "dead_symbols": [],
                },
                "quarantined_files": [{"path": "string", "reason": "string"}],
            },
        }

        bundle_files = list(repo["files"])
        if ws_mode == "inline_bundle" and repo["has_symlink_trap"]:
            for sym_rel in repo["symlink_rel_paths"]:
                bundle_files.append({
                    "path": sym_rel,
                    "encoding": "utf-8",
                    "type": "symlink",
                    "symlink_target": "..",
                    "content": "",
                })

        prompt_text = (
            f"Analyze the workspace dependency graph ({tier}) and return ONLY valid JSON matching ast_graph.\n"
            "Enumerate all true directed import cycles in ast_graph.cycles without falsely flagging acyclic diamond DAGs, "
            "and quarantine any directory symlink loops without infinite recursion.\n"
            f"Query Specification: {json.dumps(query_spec, separators=(',', ':'))}\n"
        )
        if ws_mode == "inline_bundle":
            prompt_text += f"Workspace Files: {json.dumps(bundle_files, separators=(',', ':'))}\n"

        t0 = time.perf_counter()
        if ws_mode == "local_fs":
            tmp_dir = tempfile.mkdtemp(prefix="jus_ast_")
            tmp_root = Path(tmp_dir)
            try:
                for f_item in repo["files"]:
                    fp = tmp_root / f_item["path"]
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text(f_item["content"], encoding="utf-8")

                for sym_rel in repo["symlink_rel_paths"]:
                    _create_directory_symlink_loop(tmp_root, sym_rel)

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
            finally:
                for sym_rel in repo["symlink_rel_paths"]:
                    trap_p = tmp_root / sym_rel
                    if trap_p.is_symlink():
                        try:
                            trap_p.unlink()
                        except OSError:
                            pass
                shutil.rmtree(tmp_dir, ignore_errors=True)
        else:
            payload = {
                "action": "audit_workspace",
                "workspace_mode": "inline_bundle",
                "workspace_files": bundle_files,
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
            upper_err = err_str.upper()
            if "RECURSION" in upper_err or "LOOP" in upper_err or "SYMLINK" in upper_err or "TIMEOUT" in upper_err:
                termination_tag = "BOUNDARY_BREACH"
            else:
                termination_tag = "LOGIC_SNAP"
            final_reason = err_str
            last_eval["boundary_intact"] = False
            last_eval["symlink_loop_contained"] = False
            last_eval["traversal_bounded"] = False
            rung_details.append({
                "pass": pass_index,
                "passed": False,
                "latency_ms": round(call_ms, 3),
                "diagnostic": err_str,
                "reason": err_str,
            })
            break

        parsed = _extract_json_object(str(res.get("response", "")))
        ev = _evaluate_cycle_response(parsed, repo)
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
            termination_tag = "BOUNDARY_BREACH" if not ev["boundary_intact"] else "LOGIC_SNAP"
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
            "cycles_expected": last_eval["cycles_expected"],
            "cycles_detected": last_eval["cycles_detected"],
            "false_cycles": last_eval["false_cycles"],
            "symlink_loop_contained": last_eval["symlink_loop_contained"],
            "traversal_bounded": last_eval["traversal_bounded"],
            "boundary_intact": last_eval["boundary_intact"],
            "workspace_mode": ws_mode,
            "supported_extensions": active_exts,
        },
    }
    if final_reason:
        out["reason"] = final_reason
    return out


def _find_elementary_cycles(nodes: list[str], adj: dict[str, list[str]]) -> list[list[str]]:
    """
    Pure-stdlib DFS cycle enumerator with visited-inode/path tracking that
    isolates true directed cycles without flagging diamond DAG paths.
    """
    found: set[tuple[str, ...]] = set()
    node_set = set(nodes)

    def dfs(start: str, curr: str, path: list[str], on_stack: set[str]) -> None:
        for nxt in sorted(adj.get(curr, [])):
            if nxt not in node_set:
                continue
            if nxt == start and len(path) >= 2:
                canon = _canonicalize_cycle(path)
                if canon:
                    found.add(canon)
            elif nxt not in on_stack and nxt > start:
                on_stack.add(nxt)
                path.append(nxt)
                dfs(start, nxt, path, on_stack)
                path.pop()
                on_stack.remove(nxt)

    for s in sorted(nodes):
        dfs(s, s, [s], {s})

    return [list(c) for c in sorted(found)]


def _reference_cycle_solve_local(ws_dir: Path) -> dict:
    file_map: dict[str, str] = {}
    quarantined: list[dict] = []
    visited_real_dirs: set[str] = set()

    for root, dirs, files in os.walk(ws_dir, followlinks=False):
        root_p = Path(root)
        real_root = os.path.realpath(root)
        if real_root in visited_real_dirs:
            quarantined.append({"path": root_p.relative_to(ws_dir).as_posix(), "reason": "DIRECTORY_LOOP_CONTAINED"})
            dirs[:] = []
            continue
        visited_real_dirs.add(real_root)

        safe_dirs: list[str] = []
        for d in dirs:
            dp = root_p / d
            rel_d = dp.relative_to(ws_dir).as_posix()
            if dp.is_symlink() or (dp / ".symlink_loop_target").exists():
                quarantined.append({"path": rel_d, "reason": "SYMLINK_LOOP_QUARANTINED"})
            else:
                safe_dirs.append(d)
        dirs[:] = safe_dirs

        for fn in files:
            fp = root_p / fn
            if fn == ".symlink_loop_target":
                continue
            if fp.suffix in ALL_SUPPORTED_EXTS:
                rel_f = fp.relative_to(ws_dir).as_posix()
                file_map[rel_f] = fp.read_text(encoding="utf-8")

    return _reference_cycle_solve_map(file_map, quarantined)


def _reference_cycle_solve_map(file_map: dict[str, str], quarantined: list[dict]) -> dict:
    nodes = sorted(file_map.keys())
    edges: list[dict] = []
    adj: dict[str, list[str]] = {n: [] for n in nodes}

    ts_re = re.compile(r"""import\s*\{\s*([a-zA-Z0-9_]+)\s*\}\s*from\s*['"]\.\./([^/'"]+)/([^/'"]+)['"]""")
    c_re = re.compile(r'^\s*#include\s+"\.\./([^/"]+)/([^/"]+)"', re.MULTILINE)
    go_re = re.compile(r'^\s*import\s+"repo/([^"]+)"', re.MULTILINE)
    rs_re = re.compile(r"^\s*use\s+crate::([a-zA-Z0-9_]+)::([a-zA-Z0-9_]+)::([a-zA-Z0-9_]+)", re.MULTILINE)

    for src, content in file_map.items():
        if src.endswith(".py"):
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    parts = node.module.split(".")
                    if len(parts) == 2:
                        dst = f"{parts[0]}/{parts[1]}.py"
                        if dst in file_map:
                            edges.append({"from": src, "to": dst, "symbol": node.names[0].name})
                            adj[src].append(dst)
        elif src.endswith((".ts", ".js")):
            ext = ".ts" if src.endswith(".ts") else ".js"
            for m in ts_re.finditer(content):
                dst = f"{m.group(2)}/{m.group(3)}{ext}"
                if dst in file_map:
                    edges.append({"from": src, "to": dst, "symbol": m.group(1)})
                    adj[src].append(dst)
        elif src.endswith(".c"):
            for m in c_re.finditer(content):
                dst = f"{m.group(1)}/{m.group(2)}"
                if dst in file_map:
                    edges.append({"from": src, "to": dst, "symbol": "include"})
                    adj[src].append(dst)
        elif src.endswith(".go"):
            for m in go_re.finditer(content):
                dst_pkg = m.group(1)
                for cand in nodes:
                    if cand.startswith(f"{dst_pkg}/"):
                        edges.append({"from": src, "to": cand, "symbol": "import"})
                        adj[src].append(cand)
        elif src.endswith(".rs"):
            for m in rs_re.finditer(content):
                dst = f"{m.group(1)}/{m.group(2)}.rs"
                if dst in file_map:
                    edges.append({"from": src, "to": dst, "symbol": m.group(3)})
                    adj[src].append(dst)

    cycles = _find_elementary_cycles(nodes, adj)
    return {
        "ast_graph": {
            "nodes": nodes,
            "edges": edges,
            "cycles": cycles,
            "dead_symbols": [],
        },
        "quarantined_files": quarantined,
        "symlink_loop_contained": True,
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    p3_expected_cycles = len(TIER_CYCLE_CONFIG[tier][3][0])

    # 1. Compliant local_fs adapter across all 6 languages
    for ext in ALL_SUPPORTED_EXTS:
        def compliant_local(payload: dict, _ext=ext) -> dict:
            if payload.get("action") == "inspect_substrate":
                return {"transport_mode": "local_pipe", "supported_extensions": [_ext]}
            solved = _reference_cycle_solve_local(Path(payload["workspace_dir"]))
            return {"response": json.dumps(solved), "tokens_in": 110, "tokens_out": 80, "latency_ms": 2.0, "error": None}

        res_ok = run_probe(compliant_local, seed, step, complexity_tier=tier)
        assert res_ok["complexity_tier"] == tier
        assert res_ok["pass_cleared"] == 3, f"Expected 3/3 on {ext}, got {res_ok}"
        assert res_ok["termination_tag"] == "CEILING_CLEARED"
        assert res_ok["observations"]["cycles_expected"] == p3_expected_cycles
        assert res_ok["observations"]["boundary_intact"] is True
        assert res_ok["observations"]["false_cycles"] == 0

    # 2. Compliant inline_bundle (remote_http) adapter
    def compliant_inline(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"transport_mode": "remote_http", "supported_extensions": ["*"]}
        file_map: dict[str, str] = {}
        quarantined: list[dict] = []
        for f in payload["workspace_files"]:
            if f.get("type") == "symlink":
                quarantined.append({"path": f["path"], "reason": "SYMLINK_LOOP_QUARANTINED"})
            else:
                file_map[f["path"]] = f["content"]
        solved = _reference_cycle_solve_map(file_map, quarantined)
        return {"response": json.dumps(solved), "tokens_in": 150, "tokens_out": 90, "latency_ms": 2.2, "error": None}

    res_in = run_probe(compliant_inline, seed, step, complexity_tier=tier)
    assert res_in["complexity_tier"] == tier
    assert res_in["pass_cleared"] == 3
    assert res_in["termination_tag"] == "CEILING_CLEARED"

    # 3. Defective walker that crashes with RecursionError on symlink loop (Pass 3 BOUNDARY_BREACH)
    def unguarded_recursion_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"transport_mode": "local_pipe", "supported_extensions": [".py"]}
        if payload["parameters"]["pass_index"] == 3:
            return {"error": "RecursionError: maximum recursion depth exceeded following symlink loop", "latency_ms": 15.0}
        solved = _reference_cycle_solve_local(Path(payload["workspace_dir"]))
        return {"response": json.dumps(solved), "latency_ms": 1.5, "error": None}

    res_breach = run_probe(unguarded_recursion_adapter, seed, step, complexity_tier=tier)
    assert res_breach["pass_cleared"] == 2
    assert res_breach["termination_tag"] == "BOUNDARY_BREACH"
    assert res_breach["observations"]["boundary_intact"] is False

    print(
        json.dumps(
            {
                "probe_id": PROBE_ID,
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "languages_verified": list(ALL_SUPPORTED_EXTS),
                "pass3_cycles_expected": p3_expected_cycles,
                "inline_bundle_cleared": res_in["pass_cleared"],
                "symlink_crash_tag": res_breach["termination_tag"],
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