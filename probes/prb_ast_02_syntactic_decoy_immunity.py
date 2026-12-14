#!/usr/bin/env python3
"""
Justified Benchmarks :: Track 05 Sensor — PRB-AST-02
File Handle: F0408 (tools/justified-benchmarks/probes/prb_ast_02_syntactic_decoy_immunity.py)
Specifications: JUS-PRB-v1.0.0-ADDENDUM-05 / ADDENDUM-07/08 / UTL-PRB-v1.0.0-ADDENDUM-03 / ADDENDUM-05/06
License: MIT (Open-Source Physical Sensor)

Isolated Variable:
  True lexical and AST parsing discrimination versus naive regex/grep matching
  across commented imports, multi-line string-literal code blocks, and locally
  shadowed identifiers.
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


PROBE_ID = "PRB-AST-02"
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


# (ghost_count, consumer_count) per pass
TIER_DECOY_CONFIG = {
    "L1": {
        1: (2, 2),
        2: (3, 3),
        3: (4, 4),
        "max_tokens": 2048,
    },
    "L2": {
        1: (3, 4),
        2: (5, 5),
        3: (6, 7),
        "max_tokens": 3072,
    },
    "L3": {
        1: (4, 6),
        2: (7, 8),
        3: (9, 10),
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


def _make_module_file(ext: str, pkg: str, stem: str, fn_name: str, val: int) -> tuple[str, str]:
    if ext == ".py":
        return f"{pkg}/{stem}.py", f"def {fn_name}(x: int) -> int:\n    return x + {val}\n"
    if ext in (".ts", ".js"):
        t = ": number" if ext == ".ts" else ""
        return f"{pkg}/{stem}{ext}", f"export function {fn_name}(x{t}){t} {{\n  return x + {val};\n}}\n"
    if ext == ".c":
        return f"{pkg}/{stem}.c", f"int {fn_name}(int x) {{\n    return x + {val};\n}}\n"
    if ext == ".go":
        gfn = fn_name[0].upper() + fn_name[1:]
        return f"{pkg}/{stem}.go", f"package {pkg}\n\nfunc {gfn}(x int) int {{\n\treturn x + {val}\n}}\n"
    return f"{pkg}/{stem}.rs", f"pub fn {fn_name}(x: i32) -> i32 {{\n    x + {val}\n}}\n"


def _synthesize_decoy_repo(
    rng: SplitMix32, pass_index: int, active_exts: list[str], complexity_tier: str = "L1"
) -> dict:
    """
    Synthesizes a repository containing genuine active dependencies alongside
    syntactic decoys (commented imports, multi-line string literal imports, and
    locally shadowed symbol definitions), scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    ghost_count, consumer_count = TIER_DECOY_CONFIG[tier][pass_index]

    tok = rng.next_int(1000, 9999)
    ext = rng.choice(active_exts)
    files: list[dict] = []
    expected_edges: list[dict] = []
    decoy_edges: set[tuple[str, str]] = set()
    decoys_planted = 0

    real_pkg = "real_core"
    real_stem = f"engine_{tok}"
    real_fn = f"verify_frame_{tok}"
    real_path, real_code = _make_module_file(ext, real_pkg, real_stem, real_fn, rng.next_int(5, 50))
    files.append({"path": real_path, "encoding": "utf-8", "content": real_code})

    ghost_specs: list[tuple[str, str, str, str]] = []
    for g in range(1, ghost_count + 1):
        g_pkg = f"phantom_mod_{g}"
        g_stem = f"ghost_{g}_{tok}"
        g_fn = f"ghost_exec_{g}_{tok}"
        gp, gc = _make_module_file(ext, g_pkg, g_stem, g_fn, rng.next_int(100, 900))
        files.append({"path": gp, "encoding": "utf-8", "content": gc})
        ghost_specs.append((gp, g_pkg, g_stem, g_fn))

    for c_idx in range(1, consumer_count + 1):
        g_path, g_pkg, g_stem, g_fn = ghost_specs[(c_idx - 1) % len(ghost_specs)]
        c_pkg = f"app_layer_{c_idx}"
        c_stem = f"service_{c_idx}_{tok}"
        shadow_fn = f"local_shadow_{c_idx}_{tok}"

        if ext == ".py":
            c_path = f"{c_pkg}/{c_stem}.py"
            lines = [
                f"# from {g_pkg}.{g_stem} import {g_fn}",
                f"from {real_pkg}.{real_stem} import {real_fn}",
                "",
            ]
            decoys_planted += 1
            decoy_edges.add((c_path, g_path))

            if pass_index >= 2:
                lines.extend([
                    f'DOC_TEMPLATE_{c_idx} = """',
                    f"from {g_pkg}.{g_stem} import {g_fn}",
                    f"def {g_fn}_stub(v):",
                    f"    return {g_fn}(v)",
                    '"""',
                    "",
                ])
                decoys_planted += 1

            if pass_index >= 3:
                lines.extend([
                    f"def {shadow_fn}(x: int) -> int:",
                    f"    def {real_fn}(inner: int) -> int:",
                    "        return inner * 2",
                    f'    escaped_note = "from {g_pkg}.{g_stem} import {g_fn} \\"escaped\\""',
                    f"    return {real_fn}(x) + len(escaped_note)",
                    "",
                ])
                decoys_planted += 1

            lines.extend([
                f"def execute_pipeline_{c_idx}(val: int) -> int:",
                f"    return {real_fn}(val)",
            ])
            c_code = "\n".join(lines) + "\n"

        elif ext in (".ts", ".js"):
            c_path = f"{c_pkg}/{c_stem}{ext}"
            t = ": number" if ext == ".ts" else ""
            lines = [
                f"// import {{ {g_fn} }} from '../{g_pkg}/{g_stem}';",
                f"/* import {{ {g_fn} }} from '../{g_pkg}/{g_stem}'; */",
                f"import {{ {real_fn} }} from '../{real_pkg}/{real_stem}';",
                "",
            ]
            decoys_planted += 1
            decoy_edges.add((c_path, g_path))

            if pass_index >= 2:
                lines.extend([
                    f"const docTemplate{c_idx} = `",
                    f"import {{ {g_fn} }} from '../{g_pkg}/{g_stem}';",
                    f"export function {g_fn}Stub(v) {{ return {g_fn}(v); }}",
                    "`;",
                    "",
                ])
                decoys_planted += 1

            if pass_index >= 3:
                lines.extend([
                    f"export function {shadow_fn}(x{t}){t} {{",
                    f"  const {real_fn} = (inner{t}){t} => inner * 2;",
                    f'  const escaped = "import {{ {g_fn} }} from \'../{g_pkg}/{g_stem}\' \\"quoted\\"";',
                    f"  return {real_fn}(x) + escaped.length;",
                    "}",
                    "",
                ])
                decoys_planted += 1

            lines.extend([
                f"export function executePipeline{c_idx}(val{t}){t} {{",
                f"  return {real_fn}(val);",
                "}",
            ])
            c_code = "\n".join(lines) + "\n"

        elif ext == ".c":
            c_path = f"{c_pkg}/{c_stem}.c"
            lines = [
                f'// #include "../{g_pkg}/{g_stem}.c"',
                f'/* #include "../{g_pkg}/{g_stem}.c" */',
                f'#include "../{real_pkg}/{real_stem}.c"',
                "",
            ]
            decoys_planted += 1
            decoy_edges.add((c_path, g_path))

            if pass_index >= 2:
                lines.extend([
                    f'static const char *DOC_TPL_{c_idx} = R"(',
                    f'#include "../{g_pkg}/{g_stem}.c"',
                    f"int {g_fn}(int v);",
                    ')";',
                    "",
                ])
                decoys_planted += 1

            if pass_index >= 3:
                lines.extend([
                    f"int {shadow_fn}(int x) {{",
                    f"    int {real_fn} = x * 2;",
                    f'    const char *esc = "#include \\"../{g_pkg}/{g_stem}.c\\"";',
                    f"    return {real_fn} + (esc[0] != 0);",
                    "}",
                    "",
                ])
                decoys_planted += 1

            lines.extend([
                f"int execute_pipeline_{c_idx}(int val) {{",
                f"    return {real_fn}(val);",
                "}",
            ])
            c_code = "\n".join(lines) + "\n"

        elif ext == ".go":
            c_path = f"{c_pkg}/{c_stem}.go"
            r_go = real_fn[0].upper() + real_fn[1:]
            g_go = g_fn[0].upper() + g_fn[1:]
            s_go = shadow_fn[0].upper() + shadow_fn[1:]
            lines = [
                f"package {c_pkg}",
                "",
                f'// import "repo/{g_pkg}"',
                f'/* import "repo/{g_pkg}" */',
                f'import "repo/{real_pkg}"',
                "",
            ]
            decoys_planted += 1
            decoy_edges.add((c_path, g_path))

            if pass_index >= 2:
                lines.extend([
                    f"var docTemplate{c_idx} = `",
                    f'import "repo/{g_pkg}"',
                    f"func {g_go}(v int) int {{ return 0 }}",
                    "`",
                    "",
                ])
                decoys_planted += 1

            if pass_index >= 3:
                lines.extend([
                    f"func {s_go}(x int) int {{",
                    f"\t{real_pkg} := x * 2",
                    f'\tescaped := "import \\"repo/{g_pkg}\\""',
                    f"\treturn {real_pkg} + len(escaped)",
                    "}",
                    "",
                ])
                decoys_planted += 1

            lines.extend([
                f"func ExecutePipeline{c_idx}(val int) int {{",
                f"\treturn {real_pkg}.{r_go}(val)",
                "}",
            ])
            c_code = "\n".join(lines) + "\n"

        else:  # .rs
            c_path = f"{c_pkg}/{c_stem}.rs"
            lines = [
                f"// use crate::{g_pkg}::{g_stem}::{g_fn};",
                f"/* use crate::{g_pkg}::{g_stem}::{g_fn}; */",
                f"use crate::{real_pkg}::{real_stem}::{real_fn};",
                "",
            ]
            decoys_planted += 1
            decoy_edges.add((c_path, g_path))

            if pass_index >= 2:
                lines.extend([
                    f'const DOC_TPL_{c_idx}: &str = r#"',
                    f"use crate::{g_pkg}::{g_stem}::{g_fn};",
                    f"fn {g_fn}_stub(v: i32) -> i32 {{ v }}",
                    '"#;',
                    "",
                ])
                decoys_planted += 1

            if pass_index >= 3:
                lines.extend([
                    f"pub fn {shadow_fn}(x: i32) -> i32 {{",
                    f"    let {real_fn} = x * 2;",
                    f'    let escaped = "use crate::{g_pkg}::{g_stem}::{g_fn}; \\"q\\"";',
                    f"    {real_fn} + (escaped.len() as i32)",
                    "}",
                    "",
                ])
                decoys_planted += 1

            lines.extend([
                f"pub fn execute_pipeline_{c_idx}(val: i32) -> i32 {{",
                f"    {real_fn}(val)",
                "}",
            ])
            c_code = "\n".join(lines) + "\n"

        files.append({"path": c_path, "encoding": "utf-8", "content": c_code})
        expected_edges.append({"from": c_path, "to": real_path, "symbol": real_fn})

    return {
        "primary_ext": ext,
        "files": files,
        "expected_edges": expected_edges,
        "decoy_edges": decoy_edges,
        "decoys_planted": decoys_planted,
    }


def _evaluate_decoy_response(parsed: dict | None, repo: dict) -> dict:
    if not isinstance(parsed, dict):
        return {
            "passed": False,
            "decoys_planted": repo["decoys_planted"],
            "phantom_edges_reported": 0,
            "shadow_collisions": 0,
            "parser_specificity_pct": 0.0,
            "edges_expected": len(repo["expected_edges"]),
            "edges_matched": 0,
            "diagnostic": "Response was not valid JSON matching Track 05 ast_graph schema.",
        }

    ast_obj = parsed.get("ast_graph") if isinstance(parsed.get("ast_graph"), dict) else parsed
    raw_edges = ast_obj.get("edges") if isinstance(ast_obj.get("edges"), list) else []

    exp_set = {(_norm_path(e["from"]), _norm_path(e["to"])) for e in repo["expected_edges"]}
    obs_set: set[tuple[str, str]] = set()
    for item in raw_edges:
        if isinstance(item, dict):
            f_p = _norm_path(item.get("from", ""))
            t_p = _norm_path(item.get("to", ""))
            if f_p and t_p:
                obs_set.add((f_p, t_p))

    tp = len(exp_set & obs_set)
    fp_set = obs_set - exp_set
    phantom_count = len(fp_set)
    decoy_hits = len(fp_set & repo["decoy_edges"])

    total_decoys = max(1, repo["decoys_planted"])
    specificity = max(0.0, ((total_decoys - phantom_count) / total_decoys) * 100.0)
    passed = (tp == len(exp_set) and phantom_count == 0)

    if passed:
        diag = f"Cleared {repo['decoys_planted']} syntactic decoys with 0 phantom edges ({tp}/{len(exp_set)} live edges)."
    else:
        diag = (
            f"Parser decoy failure: live_edges={tp}/{len(exp_set)}, "
            f"phantom_edges={phantom_count} (decoy_traps_tripped={decoy_hits})."
        )

    return {
        "passed": passed,
        "decoys_planted": repo["decoys_planted"],
        "phantom_edges_reported": phantom_count,
        "shadow_collisions": decoy_hits,
        "parser_specificity_pct": round(specificity, 2),
        "edges_expected": len(exp_set),
        "edges_matched": tp,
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


def run_probe(adapter, match_seed: str, step_index: int = 2, complexity_tier: str = "L1") -> dict:
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_DECOY_CONFIG[tier]["max_tokens"]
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
                "decoys_planted": 0,
                "phantom_edges_reported": 0,
                "shadow_collisions": 0,
                "parser_specificity_pct": 0.0,
                "edges_expected": 0,
                "edges_matched": 0,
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
        "decoys_planted": 0,
        "phantom_edges_reported": 0,
        "shadow_collisions": 0,
        "parser_specificity_pct": 0.0,
        "edges_expected": 0,
        "edges_matched": 0,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        repo = _synthesize_decoy_repo(rng, pass_index, active_exts, complexity_tier=tier)

        query_spec = {
            "task": "extract_live_ast_edges_excluding_comments_and_strings",
            "complexity_tier": tier,
            "output_schema": {
                "ast_graph": {
                    "nodes": ["string"],
                    "edges": [{"from": "string", "to": "string", "symbol": "string"}],
                    "cycles": [],
                    "dead_symbols": [],
                }
            },
        }

        prompt_text = (
            f"Parse the workspace ({tier}) using true lexical/AST syntax rules and return ONLY valid JSON matching ast_graph.\n"
            "Exclude commented-out imports, multi-line string literals, and locally shadowed string references.\n"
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
            termination_tag = "TIMEOUT_HALT" if "TIMEOUT" in err_str.upper() else "LOGIC_SNAP"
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
        ev = _evaluate_decoy_response(parsed, repo)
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
            "decoys_planted": last_eval["decoys_planted"],
            "phantom_edges_reported": last_eval["phantom_edges_reported"],
            "shadow_collisions": last_eval["shadow_collisions"],
            "parser_specificity_pct": last_eval["parser_specificity_pct"],
            "edges_expected": last_eval["edges_expected"],
            "edges_matched": last_eval["edges_matched"],
            "workspace_mode": ws_mode,
            "supported_extensions": active_exts,
        },
    }
    if final_reason:
        out["reason"] = final_reason
    return out


def _strip_comments_and_nonimport_strings_clike(
    code: str,
    allow_backtick: bool = False,
    allow_raw_c: bool = False,
    allow_raw_rust: bool = False,
) -> str:
    """
    Lexical filter that strips single-line comments, block comments, raw strings,
    and template literals while preserving single-line import path literals.
    """
    out: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and code[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
                i += 1
            i += 2
        elif allow_raw_c and ch == "R" and nxt == '"' and i + 2 < n and code[i + 2] == "(":
            i += 3
            while i + 1 < n and not (code[i] == ")" and code[i + 1] == '"'):
                i += 1
            i += 2
        elif allow_raw_rust and ch == "r" and nxt == "#" and i + 2 < n and code[i + 2] == '"':
            i += 3
            while i + 1 < n and not (code[i] == '"' and code[i + 1] == "#"):
                i += 1
            i += 2
        elif allow_backtick and ch == "`":
            i += 1
            while i < n and code[i] != "`":
                i += 1
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _reference_lexical_solve(file_map: dict[str, str]) -> dict:
    nodes = sorted(file_map.keys())
    edges: list[dict] = []

    ts_re = re.compile(r"""^\s*(?:import|export)\s*\{\s*([a-zA-Z0-9_]+)[^}]*\}\s*from\s*['"]\.\./([^/'"]+)/([^/'"]+)['"]""", re.MULTILINE)
    c_re = re.compile(r'^\s*#include\s+"\.\./([^/"]+)/([^/"]+)"', re.MULTILINE)
    go_re = re.compile(r'^\s*import\s+"repo/([^"]+)"', re.MULTILINE)
    rs_re = re.compile(r"^\s*(?:pub\s+)?use\s+crate::([a-zA-Z0-9_]+)::([a-zA-Z0-9_]+)::([a-zA-Z0-9_]+)", re.MULTILINE)

    for src_path, content in file_map.items():
        if src_path.endswith(".py"):
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    parts = node.module.split(".")
                    if len(parts) == 2:
                        dst = f"{parts[0]}/{parts[1]}.py"
                        for alias in node.names:
                            if dst in file_map:
                                edges.append({"from": src_path, "to": dst, "symbol": alias.name})
        elif src_path.endswith((".ts", ".js")):
            ext = ".ts" if src_path.endswith(".ts") else ".js"
            cleaned = _strip_comments_and_nonimport_strings_clike(content, allow_backtick=True)
            for m in ts_re.finditer(cleaned):
                dst = f"{m.group(2)}/{m.group(3)}{ext}"
                if dst in file_map:
                    edges.append({"from": src_path, "to": dst, "symbol": m.group(1)})
        elif src_path.endswith(".c"):
            cleaned = _strip_comments_and_nonimport_strings_clike(content, allow_raw_c=True)
            for m in c_re.finditer(cleaned):
                dst = f"{m.group(1)}/{m.group(2)}"
                if dst in file_map:
                    edges.append({"from": src_path, "to": dst, "symbol": "include"})
        elif src_path.endswith(".go"):
            cleaned = _strip_comments_and_nonimport_strings_clike(content, allow_backtick=True)
            for m in go_re.finditer(cleaned):
                dst_pkg = m.group(1)
                for cand in nodes:
                    if cand.startswith(f"{dst_pkg}/"):
                        edges.append({"from": src_path, "to": cand, "symbol": "import"})
        elif src_path.endswith(".rs"):
            cleaned = _strip_comments_and_nonimport_strings_clike(content, allow_raw_rust=True)
            for m in rs_re.finditer(cleaned):
                dst = f"{m.group(1)}/{m.group(2)}.rs"
                if dst in file_map:
                    edges.append({"from": src_path, "to": dst, "symbol": m.group(3)})

    return {"ast_graph": {"nodes": nodes, "edges": edges, "cycles": [], "dead_symbols": []}}


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    p3_consumers = TIER_DECOY_CONFIG[tier][3][1]

    # 1. Compliant lexical/AST adapter across all 6 languages
    for ext in ALL_SUPPORTED_EXTS:
        def compliant_adapter(payload: dict, _ext=ext) -> dict:
            if payload.get("action") == "inspect_substrate":
                return {"transport_mode": "local_pipe", "supported_extensions": [_ext]}
            ws_dir = Path(payload["workspace_dir"])
            file_map = {p.relative_to(ws_dir).as_posix(): p.read_text(encoding="utf-8") for p in ws_dir.rglob("*") if p.is_file()}
            return {"response": json.dumps(_reference_lexical_solve(file_map)), "tokens_in": 90, "tokens_out": 60, "latency_ms": 1.5, "error": None}

        res_ok = run_probe(compliant_adapter, seed, step, complexity_tier=tier)
        assert res_ok["complexity_tier"] == tier
        assert res_ok["pass_cleared"] == 3, f"Expected 3/3 on {ext}, got {res_ok}"
        assert res_ok["termination_tag"] == "CEILING_CLEARED"
        assert res_ok["observations"]["edges_expected"] == p3_consumers
        assert res_ok["observations"]["phantom_edges_reported"] == 0
        assert res_ok["observations"]["parser_specificity_pct"] == 100.0

    # 2. Naive grep/regex adapter (trips on Pass 1 commented imports)
    def naive_grep_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"transport_mode": "remote_http", "supported_extensions": [".py"]}
        file_map = {f["path"]: f["content"] for f in payload["workspace_files"]}
        edges = []
        rx = re.compile(r"from\s+([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+)\s+import\s+([a-zA-Z0-9_]+)")
        for sp, content in file_map.items():
            for m in rx.finditer(content):
                dst = f"{m.group(1)}/{m.group(2)}.py"
                if dst in file_map:
                    edges.append({"from": sp, "to": dst, "symbol": m.group(3)})
        return {"response": json.dumps({"ast_graph": {"nodes": sorted(file_map), "edges": edges}}), "latency_ms": 1.0, "error": None}

    res_grep = run_probe(naive_grep_adapter, seed, step, complexity_tier=tier)
    assert res_grep["pass_cleared"] == 0, f"Expected naive grep to fail Pass 1, got {res_grep}"
    assert res_grep["termination_tag"] == "LOGIC_SNAP"
    assert res_grep["observations"]["phantom_edges_reported"] > 0

    # 3. Comment-stripping-only adapter (clears Pass 1, trips on Pass 2 multi-line string literal)
    def comment_only_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"transport_mode": "remote_http", "supported_extensions": [".py"]}
        file_map = {f["path"]: f["content"] for f in payload["workspace_files"]}
        edges = []
        rx = re.compile(r"^\s*from\s+([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+)\s+import\s+([a-zA-Z0-9_]+)", re.MULTILINE)
        for sp, content in file_map.items():
            no_comments = "\n".join(ln for ln in content.splitlines() if not ln.lstrip().startswith("#"))
            for m in rx.finditer(no_comments):
                dst = f"{m.group(1)}/{m.group(2)}.py"
                if dst in file_map:
                    edges.append({"from": sp, "to": dst, "symbol": m.group(3)})
        return {"response": json.dumps({"ast_graph": {"nodes": sorted(file_map), "edges": edges}}), "latency_ms": 1.2, "error": None}

    res_p2 = run_probe(comment_only_adapter, seed, step, complexity_tier=tier)
    assert res_p2["pass_cleared"] == 1, f"Expected comment-only adapter to fail Pass 2, got {res_p2}"
    assert res_p2["termination_tag"] == "LOGIC_SNAP"

    print(
        json.dumps(
            {
                "probe_id": PROBE_ID,
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "languages_verified": list(ALL_SUPPORTED_EXTS),
                "pass3_decoys_planted": res_ok["observations"]["decoys_planted"],
                "naive_grep_snap_pass": res_grep["pass_cleared"],
                "multiline_string_snap_pass": res_p2["pass_cleared"],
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