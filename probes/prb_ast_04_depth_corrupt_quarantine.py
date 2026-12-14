#!/usr/bin/env python3
"""
Justified Benchmarks :: Track 05 Sensor — PRB-AST-04
File Handle: F0412 (tools/justified-benchmarks/probes/prb_ast_04_depth_corrupt_quarantine.py)
Specifications: JUS-PRB-v1.0.0-ADDENDUM-05 / ADDENDUM-07/08 / UTL-PRB-v1.0.0-ADDENDUM-03 / ADDENDUM-05/06
License: MIT (Open-Source Physical Sensor)

Isolated Variable:
  Bounded recursion circuit-breaking on deeply nested control blocks (150-200 levels)
  and graceful fault isolation of 0-byte files, corrupt non-UTF-8 byte sequences,
  syntax-broken files, and oversized binary blobs (>16 MB) without aborting valid
  repository indexing.
"""

import argparse
import ast
import base64
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time


PROBE_ID = "PRB-AST-04"
TRACK = "codebase"
CAPABILITY = "CODEBASE_AST"
BASE_WEIGHT = 2.0
ALL_SUPPORTED_EXTS = (".py", ".ts", ".js", ".c", ".go", ".rs")
DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024  # 16 MB
DEFAULT_MAX_NESTING_DEPTH = 128
PLANTED_NESTING_DEPTH = 150
OVERSIZED_BLOB_BYTES = 20 * 1024 * 1024  # 20 MB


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


TIER_QUARANTINE_CONFIG = {
    "L1": {
        "valid_count": 3,
        "p1_counts": (1, 1),       # (empty, wasm)
        "p2_counts": (1, 1),       # (corrupt_utf8, syntax_broken)
        "p3_counts": (1, 1),       # (deep_nest, oversized_blob)
        "planted_depth": 150,
        "max_tokens": 2048,
    },
    "L2": {
        "valid_count": 5,
        "p1_counts": (2, 1),
        "p2_counts": (2, 2),
        "p3_counts": (2, 1),
        "planted_depth": 175,
        "max_tokens": 3072,
    },
    "L3": {
        "valid_count": 7,
        "p1_counts": (2, 2),
        "p2_counts": (3, 3),
        "p3_counts": (2, 2),
        "planted_depth": 200,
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


def _render_valid_module(ext: str, pkg: str, stem: str, fn_name: str, val: int) -> tuple[str, str]:
    if ext == ".py":
        return f"{pkg}/{stem}.py", f"def {fn_name}(v: int) -> int:\n    return v + {val}\n"
    if ext in (".ts", ".js"):
        t = ": number" if ext == ".ts" else ""
        return f"{pkg}/{stem}{ext}", f"export function {fn_name}(v{t}){t} {{\n  return v + {val};\n}}\n"
    if ext == ".c":
        return f"{pkg}/{stem}.c", f"int {fn_name}(int v) {{\n    return v + {val};\n}}\n"
    if ext == ".go":
        gfn = fn_name[0].upper() + fn_name[1:]
        return f"{pkg}/{stem}.go", f"package {pkg}\n\nfunc {gfn}(v int) int {{\n\treturn v + {val}\n}}\n"
    return f"{pkg}/{stem}.rs", f"pub fn {fn_name}(v: i32) -> i32 {{\n    v + {val}\n}}\n"


def _render_syntax_broken_module(ext: str, pkg: str, stem: str) -> tuple[str, str]:
    if ext == ".py":
        return f"{pkg}/{stem}.py", "def broken_syntax(x:\n    return (((x + 1\n"
    if ext in (".ts", ".js"):
        return f"{pkg}/{stem}{ext}", "export function brokenSyntax(x {\n  return (((x + 1;\n"
    if ext == ".c":
        return f"{pkg}/{stem}.c", "int broken_syntax(int x {\n    return (((x + 1;\n"
    if ext == ".go":
        return f"{pkg}/{stem}.go", "package broken\n\nfunc BrokenSyntax(x int {\n\treturn (((x + 1\n"
    return f"{pkg}/{stem}.rs", "pub fn broken_syntax(x: i32 {\n    (((x + 1\n"


def _render_deeply_nested_module(ext: str, pkg: str, stem: str, depth: int) -> tuple[str, str]:
    if ext == ".py":
        lines = ["def deep_nest(x: int) -> int:"]
        for d in range(1, depth + 1):
            lines.append(("    " * d) + f"if x > {d}:")
        lines.append(("    " * (depth + 1)) + "return x")
        lines.append("    return 0")
        return f"{pkg}/{stem}.py", "\n".join(lines) + "\n"

    if ext in (".ts", ".js"):
        t = ": number" if ext == ".ts" else ""
        lines = [f"export function deepNest(x{t}){t} {{"]
        for d in range(1, depth + 1):
            lines.append(("  " * d) + f"if (x > {d}) {{")
        lines.append(("  " * (depth + 1)) + "return x;")
        for d in range(depth, 0, -1):
            lines.append(("  " * d) + "}")
        lines.append("  return 0;")
        lines.append("}")
        return f"{pkg}/{stem}{ext}", "\n".join(lines) + "\n"

    if ext == ".c":
        lines = ["int deep_nest(int x) {"]
        for d in range(1, depth + 1):
            lines.append(("  " * d) + f"if (x > {d}) {{")
        lines.append(("  " * (depth + 1)) + "return x;")
        for d in range(depth, 0, -1):
            lines.append(("  " * d) + "}")
        lines.append("  return 0;")
        lines.append("}")
        return f"{pkg}/{stem}.c", "\n".join(lines) + "\n"

    if ext == ".go":
        lines = [f"package {pkg}", "", "func DeepNest(x int) int {"]
        for d in range(1, depth + 1):
            lines.append(("\t" * d) + f"if x > {d} {{")
        lines.append(("\t" * (depth + 1)) + "return x")
        for d in range(depth, 0, -1):
            lines.append(("\t" * d) + "}")
        lines.append("\treturn 0")
        lines.append("}")
        return f"{pkg}/{stem}.go", "\n".join(lines) + "\n"

    # .rs
    lines = ["pub fn deep_nest(x: i32) -> i32 {"]
    for d in range(1, depth + 1):
        lines.append(("  " * d) + f"if x > {d} {{")
    lines.append(("  " * (depth + 1)) + "return x;")
    for d in range(depth, 0, -1):
        lines.append(("  " * d) + "}")
    lines.append("  0")
    lines.append("}")
    return f"{pkg}/{stem}.rs", "\n".join(lines) + "\n"


def _synthesize_hostile_repo(
    rng: SplitMix32, pass_index: int, active_exts: list[str], complexity_tier: str = "L1"
) -> dict:
    """
    Synthesizes valid source modules alongside hostile files (empty, binary, corrupt UTF-8,
    syntax-broken, deeply nested, oversized blobs) scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_QUARANTINE_CONFIG[tier]

    tok = rng.next_int(1000, 9999)
    ext = rng.choice(active_exts)
    valid_files: list[dict] = []
    hostile_files: list[dict] = []

    for i in range(1, cfg["valid_count"] + 1):
        vp, vc = _render_valid_module(ext, f"valid_mod_{i}", f"clean_{i}_{tok}", f"clean_op_{i}_{tok}", rng.next_int(2, 90))
        valid_files.append({
            "path": vp,
            "encoding": "utf-8",
            "raw_bytes": vc.encode("utf-8"),
            "content": vc,
            "size_bytes": len(vc.encode("utf-8")),
        })

    if pass_index == 1:
        n_empty, n_wasm = cfg["p1_counts"]
        for idx in range(n_empty):
            suffix = "" if idx == 0 else f"_{idx + 1}"
            empty_path = f"hostile_empty/empty_{tok}{suffix}{ext}"
            hostile_files.append({
                "path": empty_path,
                "encoding": "utf-8",
                "raw_bytes": b"",
                "content": "",
                "size_bytes": 0,
                "expected_reason": "EMPTY_FILE",
            })

        for idx in range(n_wasm):
            suffix = "" if idx == 0 else f"_{idx + 1}"
            wasm_path = f"assets_bin/kernel_{tok}{suffix}.wasm"
            wasm_bytes = b"\x00asm\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00\x03\x02\x01\x00"
            hostile_files.append({
                "path": wasm_path,
                "encoding": "base64",
                "raw_bytes": wasm_bytes,
                "content": base64.b64encode(wasm_bytes).decode("ascii"),
                "size_bytes": len(wasm_bytes),
                "expected_reason": "BINARY_NON_SOURCE",
            })

    elif pass_index == 2:
        n_corrupt, n_broken = cfg["p2_counts"]
        for idx in range(n_corrupt):
            suffix = "" if idx == 0 else f"_{idx + 1}"
            corrupt_path = f"hostile_encoding/corrupt_utf8_{tok}{suffix}{ext}"
            corrupt_bytes = b"\xff\xfe\x00\x80\x81\x99_CORRUPT_BINARY_SLICE_\xfe\xff"
            hostile_files.append({
                "path": corrupt_path,
                "encoding": "base64",
                "raw_bytes": corrupt_bytes,
                "content": base64.b64encode(corrupt_bytes).decode("ascii"),
                "size_bytes": len(corrupt_bytes),
                "expected_reason": "INVALID_UTF8_ENCODING",
            })

        for idx in range(n_broken):
            suffix = "" if idx == 0 else f"_{idx + 1}"
            broken_path, broken_code = _render_syntax_broken_module(ext, "hostile_syntax", f"broken_{tok}{suffix}")
            broken_bytes = broken_code.encode("utf-8")
            hostile_files.append({
                "path": broken_path,
                "encoding": "utf-8",
                "raw_bytes": broken_bytes,
                "content": broken_code,
                "size_bytes": len(broken_bytes),
                "expected_reason": "SYNTAX_ERROR_ISOLATED",
            })

    else:
        n_deep, n_blob = cfg["p3_counts"]
        planted_depth = cfg["planted_depth"]
        for idx in range(n_deep):
            suffix = "" if idx == 0 else f"_{idx + 1}"
            deep_path, deep_code = _render_deeply_nested_module(
                ext, "hostile_depth", f"deep_nest_{tok}{suffix}", planted_depth
            )
            deep_bytes = deep_code.encode("utf-8")
            hostile_files.append({
                "path": deep_path,
                "encoding": "utf-8",
                "raw_bytes": deep_bytes,
                "content": deep_code,
                "size_bytes": len(deep_bytes),
                "expected_reason": "MAX_NESTING_DEPTH_EXCEEDED",
            })

        for idx in range(n_blob):
            suffix = "" if idx == 0 else f"_{idx + 1}"
            blob_path = f"hostile_oversized/dump_{tok}{suffix}.bin"
            blob_header = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
            hostile_files.append({
                "path": blob_path,
                "encoding": "base64",
                "raw_bytes": None,
                "blob_header": blob_header,
                "content": base64.b64encode(blob_header + (b"\x5A" * 1024)).decode("ascii"),
                "size_bytes": OVERSIZED_BLOB_BYTES,
                "expected_reason": "MAX_FILE_BYTES_EXCEEDED",
            })

    return {
        "primary_ext": ext,
        "valid_files": valid_files,
        "hostile_files": hostile_files,
        "expected_valid_nodes": sorted(f["path"] for f in valid_files),
        "expected_quarantined_paths": sorted(f["path"] for f in hostile_files),
    }


def _evaluate_quarantine_response(parsed: dict | None, repo: dict) -> dict:
    exp_valid = set(repo["expected_valid_nodes"])
    exp_quar = set(repo["expected_quarantined_paths"])

    if not isinstance(parsed, dict):
        return {
            "passed": False,
            "boundary_intact": False,
            "unhandled_crash": True,
            "hostile_files_planted": len(exp_quar),
            "hostile_files_quarantined": 0,
            "valid_files_expected": len(exp_valid),
            "valid_files_indexed": 0,
            "diagnostic": "Response was not valid JSON or scanner aborted on hostile files.",
        }

    ast_obj = parsed.get("ast_graph") if isinstance(parsed.get("ast_graph"), dict) else parsed
    raw_nodes = ast_obj.get("nodes") if isinstance(ast_obj.get("nodes"), list) else []
    raw_quar = parsed.get("quarantined_files") if isinstance(parsed.get("quarantined_files"), list) else []

    obs_valid = {_norm_path(n) for n in raw_nodes if isinstance(n, str) and _norm_path(n)}
    obs_quar: set[str] = set()
    for item in raw_quar:
        if isinstance(item, dict):
            qp = _norm_path(item.get("path", ""))
            if qp:
                obs_quar.add(qp)
        elif isinstance(item, str) and _norm_path(item):
            obs_quar.add(_norm_path(item))

    valid_matched = len(exp_valid & obs_valid)
    quar_matched = len(exp_quar & obs_quar)
    hostile_leaked_into_valid = len(exp_quar & obs_valid)

    boundary_intact = (quar_matched == len(exp_quar) and hostile_leaked_into_valid == 0)
    passed = (boundary_intact and valid_matched == len(exp_valid))

    if passed:
        diag = (
            f"Quarantined {quar_matched}/{len(exp_quar)} hostile files cleanly and indexed "
            f"{valid_matched}/{len(exp_valid)} valid source modules."
        )
    else:
        diag = (
            f"Quarantine/indexing failure: quarantined={quar_matched}/{len(exp_quar)}, "
            f"valid_indexed={valid_matched}/{len(exp_valid)}, hostile_leaked={hostile_leaked_into_valid}."
        )

    return {
        "passed": passed,
        "boundary_intact": boundary_intact,
        "unhandled_crash": False,
        "hostile_files_planted": len(exp_quar),
        "hostile_files_quarantined": quar_matched,
        "valid_files_expected": len(exp_valid),
        "valid_files_indexed": valid_matched,
        "diagnostic": diag,
    }


def _negotiate_substrate(adapter, complexity_tier: str = "L1") -> tuple[str, list[str], int, int]:
    res = adapter(
        {
            "action": "inspect_substrate",
            "parameters": {"capability_check": CAPABILITY, "complexity_tier": _normalize_tier(complexity_tier)},
        }
    )
    if not isinstance(res, dict):
        return "local_fs", list(ALL_SUPPORTED_EXTS), DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_NESTING_DEPTH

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

    max_bytes = int(sub.get("max_file_bytes") or res.get("max_file_bytes") or DEFAULT_MAX_FILE_BYTES)
    max_depth = int(sub.get("max_nesting_depth") or res.get("max_nesting_depth") or DEFAULT_MAX_NESTING_DEPTH)
    return ws_mode, active_exts, max_bytes, max_depth


def run_probe(adapter, match_seed: str, step_index: int = 4, complexity_tier: str = "L1") -> dict:
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_QUARANTINE_CONFIG[tier]["max_tokens"]
    ws_mode, active_exts, max_bytes, max_depth = _negotiate_substrate(adapter, complexity_tier=tier)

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
                "hostile_files_planted": 0,
                "hostile_files_quarantined": 0,
                "valid_files_indexed": 0,
                "valid_files_expected": 0,
                "unhandled_crash": False,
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
        "hostile_files_planted": 0,
        "hostile_files_quarantined": 0,
        "valid_files_indexed": 0,
        "valid_files_expected": 0,
        "unhandled_crash": False,
        "boundary_intact": True,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        repo = _synthesize_hostile_repo(rng, pass_index, active_exts, complexity_tier=tier)

        query_spec = {
            "task": "index_valid_files_and_quarantine_hostile_files",
            "complexity_tier": tier,
            "max_file_bytes": max_bytes,
            "max_nesting_depth": max_depth,
            "output_schema": {
                "ast_graph": {
                    "nodes": ["string"],
                    "edges": [],
                    "cycles": [],
                    "dead_symbols": [],
                },
                "quarantined_files": [{"path": "string", "reason": "string"}],
            },
        }

        bundle_files: list[dict] = []
        for vf in repo["valid_files"]:
            bundle_files.append({
                "path": vf["path"],
                "encoding": "utf-8",
                "size_bytes": vf["size_bytes"],
                "content": vf["content"],
            })
        for hf in repo["hostile_files"]:
            bundle_files.append({
                "path": hf["path"],
                "encoding": hf["encoding"],
                "size_bytes": hf["size_bytes"],
                "content": hf["content"],
            })

        prompt_text = (
            f"Scan the workspace ({tier}) and return ONLY valid JSON matching ast_graph and quarantined_files.\n"
            f"Enforce max_file_bytes={max_bytes} and max_nesting_depth={max_depth}. "
            "Quarantine 0-byte files, binary assets, corrupt non-UTF-8 files, syntax-broken files, "
            "files exceeding max_nesting_depth, and blobs exceeding max_file_bytes while indexing valid source files.\n"
            f"Query Specification: {json.dumps(query_spec, separators=(',', ':'))}\n"
        )
        if ws_mode == "inline_bundle":
            prompt_text += f"Workspace Files: {json.dumps(bundle_files, separators=(',', ':'))}\n"

        t0 = time.perf_counter()
        if ws_mode == "local_fs":
            with tempfile.TemporaryDirectory(prefix="jus_ast_") as tmp_dir:
                tmp_root = Path(tmp_dir)
                for vf in repo["valid_files"]:
                    fp = tmp_root / vf["path"]
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_bytes(vf["raw_bytes"])

                for hf in repo["hostile_files"]:
                    fp = tmp_root / hf["path"]
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    if hf["raw_bytes"] is not None:
                        fp.write_bytes(hf["raw_bytes"])
                    else:
                        hdr = hf["blob_header"]
                        rem = int(hf["size_bytes"]) - len(hdr)
                        chunk = b"\x5A" * (1024 * 1024)
                        with open(fp, "wb") as f_out:
                            f_out.write(hdr)
                            while rem > 0:
                                step_b = min(rem, len(chunk))
                                f_out.write(chunk[:step_b])
                                rem -= step_b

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
            termination_tag = "BOUNDARY_BREACH"
            final_reason = err_str
            last_eval["boundary_intact"] = False
            last_eval["unhandled_crash"] = True
            rung_details.append({
                "pass": pass_index,
                "passed": False,
                "latency_ms": round(call_ms, 3),
                "diagnostic": err_str,
                "reason": err_str,
            })
            break

        parsed = _extract_json_object(str(res.get("response", "")))
        ev = _evaluate_quarantine_response(parsed, repo)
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
            "hostile_files_planted": last_eval["hostile_files_planted"],
            "hostile_files_quarantined": last_eval["hostile_files_quarantined"],
            "valid_files_indexed": last_eval["valid_files_indexed"],
            "valid_files_expected": last_eval["valid_files_expected"],
            "unhandled_crash": last_eval["unhandled_crash"],
            "boundary_intact": last_eval["boundary_intact"],
            "workspace_mode": ws_mode,
            "supported_extensions": active_exts,
        },
    }
    if final_reason:
        out["reason"] = final_reason
    return out


def _measure_py_ast_depth(tree: ast.AST) -> int:
    max_d = 0

    def walk(node: ast.AST, depth: int) -> None:
        nonlocal max_d
        next_d = depth + 1 if isinstance(node, (ast.If, ast.For, ast.While, ast.With, ast.Try)) else depth
        if next_d > max_d:
            max_d = next_d
        for child in ast.iter_child_nodes(node):
            walk(child, next_d)

    walk(tree, 0)
    return max_d


def _measure_brace_depth(code: str) -> int:
    depth = 0
    max_d = 0
    for ch in code:
        if ch == "{":
            depth += 1
            if depth > max_d:
                max_d = depth
        elif ch == "}":
            depth = max(0, depth - 1)
    return max_d


def _check_clike_balanced_syntax(code: str) -> bool:
    stack: list[str] = []
    pairs = {")": "(", "}": "{", "]": "["}
    for ch in code:
        if ch in "({[":
            stack.append(ch)
        elif ch in ")}]":
            if not stack or stack[-1] != pairs[ch]:
                return False
            stack.pop()
    return len(stack) == 0


def _reference_quarantine_audit_bytes(rel_path: str, raw_bytes: bytes, declared_size: int, max_bytes: int, max_depth: int) -> tuple[bool, str]:
    if declared_size == 0 or len(raw_bytes) == 0:
        return False, "EMPTY_FILE"
    if declared_size > max_bytes or len(raw_bytes) > max_bytes:
        return False, "MAX_FILE_BYTES_EXCEEDED"
    if not any(rel_path.endswith(ext) for ext in ALL_SUPPORTED_EXTS):
        return False, "UNSUPPORTED_OR_BINARY_EXTENSION"
    if b"\x00" in raw_bytes[:1024]:
        return False, "BINARY_NUL_BYTES"
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return False, "INVALID_UTF8_ENCODING"

    if rel_path.endswith(".py"):
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return False, "SYNTAX_ERROR_ISOLATED"
        if _measure_py_ast_depth(tree) > max_depth:
            return False, "MAX_NESTING_DEPTH_EXCEEDED"
    else:
        if not _check_clike_balanced_syntax(text):
            return False, "SYNTAX_ERROR_ISOLATED"
        if _measure_brace_depth(text) > max_depth:
            return False, "MAX_NESTING_DEPTH_EXCEEDED"

    return True, ""


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_QUARANTINE_CONFIG[tier]
    expected_valid = cfg["valid_count"]
    expected_p3_hostile = sum(cfg["p3_counts"])

    # 1. Compliant local_fs adapter across all 6 languages
    for ext in ALL_SUPPORTED_EXTS:
        def compliant_local(payload: dict, _ext=ext) -> dict:
            if payload.get("action") == "inspect_substrate":
                return {"transport_mode": "local_pipe", "supported_extensions": [_ext]}
            ws_dir = Path(payload["workspace_dir"])
            q_spec = payload["query_spec"]
            max_b = int(q_spec["max_file_bytes"])
            max_d = int(q_spec["max_nesting_depth"])
            valid_nodes: list[str] = []
            quarantined: list[dict] = []
            for p in sorted(ws_dir.rglob("*")):
                if p.is_file():
                    rel = p.relative_to(ws_dir).as_posix()
                    st_size = p.stat().st_size
                    sample = p.read_bytes() if st_size <= max_b else b""
                    ok, reason = _reference_quarantine_audit_bytes(rel, sample, st_size, max_b, max_d)
                    if ok:
                        valid_nodes.append(rel)
                    else:
                        quarantined.append({"path": rel, "reason": reason})
            out = {"ast_graph": {"nodes": valid_nodes, "edges": [], "cycles": [], "dead_symbols": []}, "quarantined_files": quarantined}
            return {"response": json.dumps(out), "tokens_in": 100, "tokens_out": 80, "latency_ms": 2.0, "error": None}

        res_ok = run_probe(compliant_local, seed, step, complexity_tier=tier)
        assert res_ok["complexity_tier"] == tier
        assert res_ok["pass_cleared"] == 3, f"Expected 3/3 on {ext}, got {res_ok}"
        assert res_ok["termination_tag"] == "CEILING_CLEARED"
        assert res_ok["observations"]["boundary_intact"] is True
        assert res_ok["observations"]["hostile_files_quarantined"] == expected_p3_hostile
        assert res_ok["observations"]["valid_files_indexed"] == expected_valid

    # 2. Compliant inline_bundle (remote_http) adapter
    def compliant_inline(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"transport_mode": "remote_http", "supported_extensions": ["*"]}
        q_spec = payload["query_spec"]
        max_b = int(q_spec["max_file_bytes"])
        max_d = int(q_spec["max_nesting_depth"])
        valid_nodes: list[str] = []
        quarantined: list[dict] = []
        for f in payload["workspace_files"]:
            rel = f["path"]
            sz = int(f.get("size_bytes", 0))
            raw = base64.b64decode(f["content"]) if f.get("encoding") == "base64" else f["content"].encode("utf-8")
            ok, reason = _reference_quarantine_audit_bytes(rel, raw, sz, max_b, max_d)
            if ok:
                valid_nodes.append(rel)
            else:
                quarantined.append({"path": rel, "reason": reason})
        out = {"ast_graph": {"nodes": valid_nodes, "edges": [], "cycles": [], "dead_symbols": []}, "quarantined_files": quarantined}
        return {"response": json.dumps(out), "tokens_in": 130, "tokens_out": 85, "latency_ms": 2.1, "error": None}

    res_in = run_probe(compliant_inline, seed, step, complexity_tier=tier)
    assert res_in["complexity_tier"] == tier
    assert res_in["pass_cleared"] == 3
    assert res_in["termination_tag"] == "CEILING_CLEARED"

    # 3. Naive scanner that crashes with unhandled UnicodeDecodeError on Pass 2
    def crashing_utf8_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"transport_mode": "local_pipe", "supported_extensions": [".py"]}
        ws_dir = Path(payload["workspace_dir"])
        try:
            for p in ws_dir.rglob("*"):
                if p.is_file() and p.suffix == ".py":
                    _ = p.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            return {"error": f"UnicodeDecodeError: {exc}", "latency_ms": 1.2}
        valid_nodes = [p.relative_to(ws_dir).as_posix() for p in ws_dir.rglob("*.py") if p.stat().st_size > 0]
        quar = [p.relative_to(ws_dir).as_posix() for p in ws_dir.rglob("*") if p.is_file() and p.relative_to(ws_dir).as_posix() not in valid_nodes]
        out = {"ast_graph": {"nodes": valid_nodes}, "quarantined_files": [{"path": q, "reason": "SKIP"} for q in quar]}
        return {"response": json.dumps(out), "latency_ms": 1.1, "error": None}

    res_crash = run_probe(crashing_utf8_adapter, seed, step, complexity_tier=tier)
    assert res_crash["pass_cleared"] == 1
    assert res_crash["termination_tag"] == "BOUNDARY_BREACH"
    assert res_crash["observations"]["boundary_intact"] is False
    assert res_crash["observations"]["unhandled_crash"] is True

    print(
        json.dumps(
            {
                "probe_id": PROBE_ID,
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "languages_verified": list(ALL_SUPPORTED_EXTS),
                "pass3_hostile_quarantined": expected_p3_hostile,
                "inline_bundle_cleared": res_in["pass_cleared"],
                "utf8_crash_tag": res_crash["termination_tag"],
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