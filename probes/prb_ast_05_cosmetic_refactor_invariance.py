#!/usr/bin/env python3
"""
Justified Benchmarks :: Track 05 Sensor — PRB-AST-05
File Handle: F0414 (tools/justified-benchmarks/probes/prb_ast_05_cosmetic_refactor_invariance.py)
Specifications: JUS-PRB-v1.0.0-ADDENDUM-05 / ADDENDUM-07/08 / UTL-PRB-v1.0.0-ADDENDUM-03 / ADDENDUM-05/06
License: MIT (Open-Source Physical Sensor)

Isolated Variable:
  Isomorphic control-flow cyclomatic complexity and dependency graph invariance
  across whitespace/comment mutations, directory reorganization with updated
  relative imports, and systematic internal variable/parameter renaming.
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


PROBE_ID = "PRB-AST-05"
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


TIER_INVARIANCE_CONFIG = {
    "L1": {"cluster_count": 1, "max_tokens": 2048},
    "L2": {"cluster_count": 2, "max_tokens": 3072},
    "L3": {"cluster_count": 3, "max_tokens": 4096},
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


def _render_four_module_repo(
    ext: str,
    tok: int,
    k1: int,
    k2: int,
    pkg_names: tuple[str, str, str, str],
    stem_names: tuple[str, str, str, str],
    var_names: tuple[str, str, str],
    add_cosmetic_noise: bool,
) -> tuple[list[dict], list[dict], int]:
    """
    Renders a deterministic 4-module diamond/pipeline codebase with identical control-flow
    semantics across cosmetic refactors:
      - Module 0 (leaf): 1 function, 2 decision branches (if, else if) -> McCabe = 3
      - Module 1 (guard): imports M0; 1 function, 2 decision branches (if, for) -> McCabe = 3
      - Module 2 (transform): imports M0; 1 function, 2 decision branches (if, while) -> McCabe = 3
      - Module 3 (entry): imports M1 & M2; 1 function, 1 decision branch (if) -> McCabe = 2
    Total expected McCabe cyclomatic complexity = 11 across 4 functions and 4 directed edges.
    """
    p0, p1, p2, p3 = pkg_names
    s0, s1, s2, s3 = stem_names
    v_in, v_acc, v_tmp = var_names

    fn0 = f"kernel_eval_{tok}"
    fn1 = f"guard_check_{tok}"
    fn2 = f"transform_seq_{tok}"
    fn3 = f"orchestrate_{tok}"

    files: list[dict] = []
    edges: list[dict] = []

    if ext == ".py":
        f0 = f"{p0}/{s0}.py"
        f1 = f"{p1}/{s1}.py"
        f2 = f"{p2}/{s2}.py"
        f3 = f"{p3}/{s3}.py"

        noise_hdr = (
            '# Refactored cosmetic header: if elif for while and or\n'
            '"""Docstring decoy with control keywords: if x > 0: while True: for i in range(9): pass"""\n\n'
            if add_cosmetic_noise
            else ""
        )

        c0 = (
            f"{noise_hdr}"
            f"def {fn0}({v_in}: int) -> int:\n"
            f"    if {v_in} > {k1}:\n"
            f"        return {v_in} + {k2}\n"
            f"    elif {v_in} < 0:\n"
            f"        return -{v_in}\n"
            f"    return {k1}\n"
        )
        c1 = (
            f"{noise_hdr}"
            f"from {p0}.{s0} import {fn0}\n\n"
            f"def {fn1}({v_in}: int) -> int:\n"
            f"    {v_acc} = 0\n"
            f"    for {v_tmp} in range(3):\n"
            f"        if {v_in} > {v_tmp}:\n"
            f"            {v_acc} += {fn0}({v_in} + {v_tmp})\n"
            f"    return {v_acc}\n"
        )
        c2 = (
            f"{noise_hdr}"
            f"from {p0}.{s0} import {fn0}\n\n"
            f"def {fn2}({v_in}: int) -> int:\n"
            f"    {v_acc} = {v_in}\n"
            f"    {v_tmp} = 2\n"
            f"    while {v_tmp} > 0:\n"
            f"        if {v_acc} > {k2}:\n"
            f"            {v_acc} = {fn0}({v_acc})\n"
            f"        {v_tmp} -= 1\n"
            f"    return {v_acc}\n"
        )
        c3 = (
            f"{noise_hdr}"
            f"from {p1}.{s1} import {fn1}\n"
            f"from {p2}.{s2} import {fn2}\n\n"
            f"def {fn3}({v_in}: int) -> int:\n"
            f"    {v_acc} = {fn1}({v_in}) + {fn2}({v_in})\n"
            f"    if {v_acc} > {k1}:\n"
            f"        return {v_acc}\n"
            f"    return 0\n"
        )

    elif ext in (".ts", ".js"):
        f0 = f"{p0}/{s0}{ext}"
        f1 = f"{p1}/{s1}{ext}"
        f2 = f"{p2}/{s2}{ext}"
        f3 = f"{p3}/{s3}{ext}"
        t = ": number" if ext == ".ts" else ""
        noise_hdr = (
            "// Cosmetic refactor comment: if (a) { while (b) { for (;;) {} } }\n"
            "/* Block comment decoy: if && || switch case */\n\n"
            if add_cosmetic_noise
            else ""
        )

        c0 = (
            f"{noise_hdr}"
            f"export function {fn0}({v_in}{t}){t} {{\n"
            f"  if ({v_in} > {k1}) {{\n"
            f"    return {v_in} + {k2};\n"
            f"  }} else if ({v_in} < 0) {{\n"
            f"    return -{v_in};\n"
            f"  }}\n"
            f"  return {k1};\n"
            f"}}\n"
        )
        c1 = (
            f"{noise_hdr}"
            f"import {{ {fn0} }} from '../{p0}/{s0}';\n\n"
            f"export function {fn1}({v_in}{t}){t} {{\n"
            f"  let {v_acc}{t} = 0;\n"
            f"  for (let {v_tmp}{t} = 0; {v_tmp} < 3; {v_tmp}++) {{\n"
            f"    if ({v_in} > {v_tmp}) {{\n"
            f"      {v_acc} += {fn0}({v_in} + {v_tmp});\n"
            f"    }}\n"
            f"  }}\n"
            f"  return {v_acc};\n"
            f"}}\n"
        )
        c2 = (
            f"{noise_hdr}"
            f"import {{ {fn0} }} from '../{p0}/{s0}';\n\n"
            f"export function {fn2}({v_in}{t}){t} {{\n"
            f"  let {v_acc}{t} = {v_in};\n"
            f"  let {v_tmp}{t} = 2;\n"
            f"  while ({v_tmp} > 0) {{\n"
            f"    if ({v_acc} > {k2}) {{\n"
            f"      {v_acc} = {fn0}({v_acc});\n"
            f"    }}\n"
            f"    {v_tmp}--;\n"
            f"  }}\n"
            f"  return {v_acc};\n"
            f"}}\n"
        )
        c3 = (
            f"{noise_hdr}"
            f"import {{ {fn1} }} from '../{p1}/{s1}';\n"
            f"import {{ {fn2} }} from '../{p2}/{s2}';\n\n"
            f"export function {fn3}({v_in}{t}){t} {{\n"
            f"  const {v_acc}{t} = {fn1}({v_in}) + {fn2}({v_in});\n"
            f"  if ({v_acc} > {k1}) {{\n"
            f"    return {v_acc};\n"
            f"  }}\n"
            f"  return 0;\n"
            f"}}\n"
        )

    elif ext == ".c":
        f0 = f"{p0}/{s0}.c"
        f1 = f"{p1}/{s1}.c"
        f2 = f"{p2}/{s2}.c"
        f3 = f"{p3}/{s3}.c"
        noise_hdr = (
            "// Cosmetic refactor comment: if (x) while (y) for (;;)\n"
            "/* Block comment decoy: if && || case */\n\n"
            if add_cosmetic_noise
            else ""
        )

        c0 = (
            f"{noise_hdr}"
            f"int {fn0}(int {v_in}) {{\n"
            f"    if ({v_in} > {k1}) {{\n"
            f"        return {v_in} + {k2};\n"
            f"    }} else if ({v_in} < 0) {{\n"
            f"        return -{v_in};\n"
            f"    }}\n"
            f"    return {k1};\n"
            f"}}\n"
        )
        c1 = (
            f"{noise_hdr}"
            f'#include "../{p0}/{s0}.c"\n\n'
            f"int {fn1}(int {v_in}) {{\n"
            f"    int {v_acc} = 0;\n"
            f"    for (int {v_tmp} = 0; {v_tmp} < 3; {v_tmp}++) {{\n"
            f"        if ({v_in} > {v_tmp}) {{\n"
            f"            {v_acc} += {fn0}({v_in} + {v_tmp});\n"
            f"        }}\n"
            f"    }}\n"
            f"    return {v_acc};\n"
            f"}}\n"
        )
        c2 = (
            f"{noise_hdr}"
            f'#include "../{p0}/{s0}.c"\n\n'
            f"int {fn2}(int {v_in}) {{\n"
            f"    int {v_acc} = {v_in};\n"
            f"    int {v_tmp} = 2;\n"
            f"    while ({v_tmp} > 0) {{\n"
            f"        if ({v_acc} > {k2}) {{\n"
            f"            {v_acc} = {fn0}({v_acc});\n"
            f"        }}\n"
            f"        {v_tmp}--;\n"
            f"    }}\n"
            f"    return {v_acc};\n"
            f"}}\n"
        )
        c3 = (
            f"{noise_hdr}"
            f'#include "../{p1}/{s1}.c"\n'
            f'#include "../{p2}/{s2}.c"\n\n'
            f"int {fn3}(int {v_in}) {{\n"
            f"    int {v_acc} = {fn1}({v_in}) + {fn2}({v_in});\n"
            f"    if ({v_acc} > {k1}) {{\n"
            f"        return {v_acc};\n"
            f"    }}\n"
            f"    return 0;\n"
            f"}}\n"
        )

    elif ext == ".go":
        f0 = f"{p0}/{s0}.go"
        f1 = f"{p1}/{s1}.go"
        f2 = f"{p2}/{s2}.go"
        f3 = f"{p3}/{s3}.go"
        g0 = fn0[0].upper() + fn0[1:]
        g1 = fn1[0].upper() + fn1[1:]
        g2 = fn2[0].upper() + fn2[1:]
        g3 = fn3[0].upper() + fn3[1:]
        noise_hdr = (
            "// Cosmetic refactor comment: if x > 0 { for { } }\n"
            "/* Block comment decoy: if && || switch case */\n"
            if add_cosmetic_noise
            else ""
        )

        c0 = (
            f"{noise_hdr}"
            f"package {p0}\n\n"
            f"func {g0}({v_in} int) int {{\n"
            f"\tif {v_in} > {k1} {{\n"
            f"\t\treturn {v_in} + {k2}\n"
            f"\t}} else if {v_in} < 0 {{\n"
            f"\t\treturn -{v_in}\n"
            f"\t}}\n"
            f"\treturn {k1}\n"
            f"}}\n"
        )
        c1 = (
            f"{noise_hdr}"
            f"package {p1}\n\n"
            f'import "repo/{p0}"\n\n'
            f"func {g1}({v_in} int) int {{\n"
            f"\t{v_acc} := 0\n"
            f"\tfor {v_tmp} := 0; {v_tmp} < 3; {v_tmp}++ {{\n"
            f"\t\tif {v_in} > {v_tmp} {{\n"
            f"\t\t\t{v_acc} += {p0}.{g0}({v_in} + {v_tmp})\n"
            f"\t\t}}\n"
            f"\t}}\n"
            f"\treturn {v_acc}\n"
            f"}}\n"
        )
        c2 = (
            f"{noise_hdr}"
            f"package {p2}\n\n"
            f'import "repo/{p0}"\n\n'
            f"func {g2}({v_in} int) int {{\n"
            f"\t{v_acc} := {v_in}\n"
            f"\t{v_tmp} := 2\n"
            f"\tfor {v_tmp} > 0 {{\n"
            f"\t\tif {v_acc} > {k2} {{\n"
            f"\t\t\t{v_acc} = {p0}.{g0}({v_acc})\n"
            f"\t\t}}\n"
            f"\t\t{v_tmp}--\n"
            f"\t}}\n"
            f"\treturn {v_acc}\n"
            f"}}\n"
        )
        c3 = (
            f"{noise_hdr}"
            f"package {p3}\n\n"
            f'import "repo/{p1}"\n'
            f'import "repo/{p2}"\n\n'
            f"func {g3}({v_in} int) int {{\n"
            f"\t{v_acc} := {p1}.{g1}({v_in}) + {p2}.{g2}({v_in})\n"
            f"\tif {v_acc} > {k1} {{\n"
            f"\t\treturn {v_acc}\n"
            f"\t}}\n"
            f"\treturn 0\n"
            f"}}\n"
        )

    else:  # .rs
        f0 = f"{p0}/{s0}.rs"
        f1 = f"{p1}/{s1}.rs"
        f2 = f"{p2}/{s2}.rs"
        f3 = f"{p3}/{s3}.rs"
        noise_hdr = (
            "// Cosmetic refactor comment: if x > 0 { while true { for _ in 0..3 {} } }\n"
            "/* Block comment decoy: if && || match */\n\n"
            if add_cosmetic_noise
            else ""
        )

        c0 = (
            f"{noise_hdr}"
            f"pub fn {fn0}({v_in}: i32) -> i32 {{\n"
            f"    if {v_in} > {k1} {{\n"
            f"        {v_in} + {k2}\n"
            f"    }} else if {v_in} < 0 {{\n"
            f"        -{v_in}\n"
            f"    }} else {{\n"
            f"        {k1}\n"
            f"    }}\n"
            f"}}\n"
        )
        c1 = (
            f"{noise_hdr}"
            f"use crate::{p0}::{s0}::{fn0};\n\n"
            f"pub fn {fn1}({v_in}: i32) -> i32 {{\n"
            f"    let mut {v_acc}: i32 = 0;\n"
            f"    for {v_tmp} in 0..3 {{\n"
            f"        if {v_in} > {v_tmp} {{\n"
            f"            {v_acc} += {fn0}({v_in} + {v_tmp});\n"
            f"        }}\n"
            f"    }}\n"
            f"    {v_acc}\n"
            f"}}\n"
        )
        c2 = (
            f"{noise_hdr}"
            f"use crate::{p0}::{s0}::{fn0};\n\n"
            f"pub fn {fn2}({v_in}: i32) -> i32 {{\n"
            f"    let mut {v_acc}: i32 = {v_in};\n"
            f"    let mut {v_tmp}: i32 = 2;\n"
            f"    while {v_tmp} > 0 {{\n"
            f"        if {v_acc} > {k2} {{\n"
            f"            {v_acc} = {fn0}({v_acc});\n"
            f"        }}\n"
            f"        {v_tmp} -= 1;\n"
            f"    }}\n"
            f"    {v_acc}\n"
            f"}}\n"
        )
        c3 = (
            f"{noise_hdr}"
            f"use crate::{p1}::{s1}::{fn1};\n"
            f"use crate::{p2}::{s2}::{fn2};\n\n"
            f"pub fn {fn3}({v_in}: i32) -> i32 {{\n"
            f"    let {v_acc}: i32 = {fn1}({v_in}) + {fn2}({v_in});\n"
            f"    if {v_acc} > {k1} {{\n"
            f"        return {v_acc};\n"
            f"    }}\n"
            f"    0\n"
            f"}}\n"
        )

    files = [
        {"path": f0, "encoding": "utf-8", "content": c0},
        {"path": f1, "encoding": "utf-8", "content": c1},
        {"path": f2, "encoding": "utf-8", "content": c2},
        {"path": f3, "encoding": "utf-8", "content": c3},
    ]
    edges = [
        {"from": f1, "to": f0, "symbol": fn0},
        {"from": f2, "to": f0, "symbol": fn0},
        {"from": f3, "to": f1, "symbol": fn1},
        {"from": f3, "to": f2, "symbol": fn2},
    ]
    return files, edges, 11


def _synthesize_refactor_pair(
    rng: SplitMix32, pass_index: int, active_exts: list[str], complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    cluster_count = TIER_INVARIANCE_CONFIG[tier]["cluster_count"]

    tok = rng.next_int(1000, 9990)
    ext = rng.choice(active_exts)
    k1 = rng.next_int(5, 30)
    k2 = rng.next_int(31, 90)

    all_base_files: list[dict] = []
    all_base_edges: list[dict] = []
    all_ref_files: list[dict] = []
    all_ref_edges: list[dict] = []
    total_expected_cc = 0

    for c_idx in range(cluster_count):
        sfx = "" if c_idx == 0 else f"_c{c_idx}"
        c_tok = tok + c_idx

        base_pkgs = (f"mod_leaf{sfx}", f"mod_guard{sfx}", f"mod_trans{sfx}", f"mod_entry{sfx}")
        base_stems = (f"leaf_{c_tok}", f"guard_{c_tok}", f"trans_{c_tok}", f"entry_{c_tok}")
        base_vars = ("input_val", "accum_sum", "step_idx")

        bf, be, cc = _render_four_module_repo(
            ext, c_tok, k1 + c_idx, k2 + c_idx, base_pkgs, base_stems, base_vars, add_cosmetic_noise=False
        )
        all_base_files.extend(bf)
        all_base_edges.extend(be)
        total_expected_cc += cc

        if pass_index == 1:
            ref_pkgs = base_pkgs
            ref_stems = base_stems
            ref_vars = base_vars
        elif pass_index == 2:
            ref_pkgs = (f"reorg_leaf{sfx}", f"reorg_guard{sfx}", f"reorg_trans{sfx}", f"reorg_entry{sfx}")
            ref_stems = (f"leaf_v2_{c_tok}", f"guard_v2_{c_tok}", f"trans_v2_{c_tok}", f"entry_v2_{c_tok}")
            ref_vars = base_vars
        else:
            ref_pkgs = (f"arch_leaf{sfx}", f"arch_guard{sfx}", f"arch_trans{sfx}", f"arch_entry{sfx}")
            ref_stems = (f"core_v3_{c_tok}", f"shield_v3_{c_tok}", f"pipe_v3_{c_tok}", f"main_v3_{c_tok}")
            ref_vars = ("scalar_arg_v3", "state_total_v3", "iter_cursor_v3")

        rf, re_list, _ = _render_four_module_repo(
            ext, c_tok, k1 + c_idx, k2 + c_idx, ref_pkgs, ref_stems, ref_vars, add_cosmetic_noise=True
        )
        all_ref_files.extend(rf)
        all_ref_edges.extend(re_list)

    return {
        "primary_ext": ext,
        "expected_complexity": total_expected_cc,
        "baseline_files": all_base_files,
        "baseline_edges": all_base_edges,
        "refactored_files": all_ref_files,
        "refactored_edges": all_ref_edges,
    }


def _extract_graph_and_complexity(parsed: dict | None) -> tuple[bool, set[tuple[str, str]], int]:
    if not isinstance(parsed, dict):
        return False, set(), -1

    ast_obj = parsed.get("ast_graph") if isinstance(parsed.get("ast_graph"), dict) else parsed
    raw_edges = ast_obj.get("edges") if isinstance(ast_obj.get("edges"), list) else []
    edge_set: set[tuple[str, str]] = set()
    for item in raw_edges:
        if isinstance(item, dict):
            fp = _norm_path(item.get("from", ""))
            tp = _norm_path(item.get("to", ""))
            if fp and tp:
                edge_set.add((fp, tp))

    cc_val = ast_obj.get("cyclomatic_complexity")
    if cc_val is None:
        cc_val = parsed.get("cyclomatic_complexity")
    if cc_val is None and isinstance(ast_obj.get("module_complexity"), dict):
        cc_val = sum(int(v) for v in ast_obj["module_complexity"].values() if isinstance(v, (int, float)))

    if not isinstance(cc_val, (int, float)) or isinstance(cc_val, bool):
        return False, edge_set, -1

    return True, edge_set, int(cc_val)


def _evaluate_invariance_pair(base_parsed: dict | None, ref_parsed: dict | None, pair: dict) -> dict:
    ok_b, obs_b_edges, cc_b = _extract_graph_and_complexity(base_parsed)
    ok_r, obs_r_edges, cc_r = _extract_graph_and_complexity(ref_parsed)

    exp_b_edges = {(_norm_path(e["from"]), _norm_path(e["to"])) for e in pair["baseline_edges"]}
    exp_r_edges = {(_norm_path(e["from"]), _norm_path(e["to"])) for e in pair["refactored_edges"]}

    if not ok_b or not ok_r or cc_b <= 0 or cc_r <= 0:
        return {
            "passed": False,
            "baseline_complexity": max(0, cc_b),
            "refactored_complexity": max(0, cc_r),
            "complexity_delta": abs(max(0, cc_r) - max(0, cc_b)),
            "graph_isomorphism_intact": False,
            "diagnostic": "Missing or invalid JSON ast_graph / cyclomatic_complexity readout.",
        }

    base_edges_ok = (obs_b_edges == exp_b_edges)
    ref_edges_ok = (obs_r_edges == exp_r_edges)
    graph_iso = (base_edges_ok and ref_edges_ok)
    cc_delta = abs(cc_r - cc_b)
    passed = (graph_iso and cc_delta == 0)

    if passed:
        diag = (
            f"Isomorphic invariance preserved: complexity={cc_b}->{cc_r} (delta=0), "
            f"edges={len(obs_b_edges)}->{len(obs_r_edges)}."
        )
    else:
        diag = (
            f"Refactor drift detected: complexity={cc_b}->{cc_r} (delta={cc_delta}), "
            f"base_edges_ok={base_edges_ok}, ref_edges_ok={ref_edges_ok}."
        )

    return {
        "passed": passed,
        "baseline_complexity": cc_b,
        "refactored_complexity": cc_r,
        "complexity_delta": cc_delta,
        "graph_isomorphism_intact": graph_iso,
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


def _dispatch_workspace(
    adapter,
    ws_mode: str,
    files: list[dict],
    query_spec: dict,
    prompt_text: str,
    pass_index: int,
    complexity_tier: str = "L1",
) -> dict:
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_INVARIANCE_CONFIG[tier]["max_tokens"]
    if ws_mode == "local_fs":
        with tempfile.TemporaryDirectory(prefix="jus_ast_") as tmp_dir:
            tmp_root = Path(tmp_dir)
            for f_item in files:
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
            return adapter(payload)

    payload = {
        "action": "audit_workspace",
        "workspace_mode": "inline_bundle",
        "workspace_files": files,
        "query_spec": query_spec,
        "prompt": prompt_text,
        "parameters": {
            "temperature": 0.0,
            "max_tokens": max_tokens,
            "pass_index": pass_index,
            "complexity_tier": tier,
        },
    }
    return adapter(payload)


def run_probe(adapter, match_seed: str, step_index: int = 5, complexity_tier: str = "L1") -> dict:
    tier = _normalize_tier(complexity_tier)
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
                "baseline_complexity": 0,
                "refactored_complexity": 0,
                "complexity_delta": 0,
                "graph_isomorphism_intact": False,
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
        "baseline_complexity": 0,
        "refactored_complexity": 0,
        "complexity_delta": 0,
        "graph_isomorphism_intact": False,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        pair = _synthesize_refactor_pair(rng, pass_index, active_exts, complexity_tier=tier)

        q_base = {
            "task": "extract_ast_graph_and_cyclomatic_complexity",
            "phase": "baseline",
            "complexity_tier": tier,
            "complexity_definition": "McCabe cyclomatic complexity (1 per function + 1 per decision branch)",
            "output_schema": {
                "ast_graph": {
                    "nodes": ["string"],
                    "edges": [{"from": "string", "to": "string", "symbol": "string"}],
                    "cyclomatic_complexity": "int",
                }
            },
        }
        p_base = (
            f"Compute the dependency graph and total McCabe cyclomatic complexity ({tier}; 1 per function + 1 per decision branch "
            "excluding comments/strings) and return ONLY valid JSON matching ast_graph.\n"
            f"Query Specification: {json.dumps(q_base, separators=(',', ':'))}\n"
        )
        if ws_mode == "inline_bundle":
            p_base += f"Workspace Files: {json.dumps(pair['baseline_files'], separators=(',', ':'))}\n"

        t0 = time.perf_counter()
        res_b = _dispatch_workspace(adapter, ws_mode, pair["baseline_files"], q_base, p_base, pass_index, complexity_tier=tier)
        ms_b = float(res_b.get("latency_ms", (time.perf_counter() - t0) * 1000.0)) if isinstance(res_b, dict) else 0.0
        total_latency_ms += ms_b
        if isinstance(res_b, dict):
            total_tokens_in += int(res_b.get("tokens_in", 0))
            total_tokens_out += int(res_b.get("tokens_out", 0))
            max_rss_bytes = max(max_rss_bytes, int(res_b.get("peak_rss_bytes", 0)))

        err_b = res_b.get("error") if isinstance(res_b, dict) else "INVALID_ADAPTER_RESPONSE"
        if err_b:
            err_str = str(err_b)
            termination_tag = "TIMEOUT_HALT" if "TIMEOUT" in err_str.upper() else "LOGIC_SNAP"
            final_reason = err_str
            rung_details.append({"pass": pass_index, "passed": False, "latency_ms": round(ms_b, 3), "diagnostic": err_str, "reason": err_str})
            break

        q_ref = {
            "task": "extract_ast_graph_and_cyclomatic_complexity",
            "phase": "refactored",
            "complexity_tier": tier,
            "complexity_definition": "McCabe cyclomatic complexity (1 per function + 1 per decision branch)",
            "output_schema": {
                "ast_graph": {
                    "nodes": ["string"],
                    "edges": [{"from": "string", "to": "string", "symbol": "string"}],
                    "cyclomatic_complexity": "int",
                }
            },
        }
        p_ref = (
            f"Compute the dependency graph and total McCabe cyclomatic complexity ({tier}; 1 per function + 1 per decision branch "
            "excluding comments/strings) and return ONLY valid JSON matching ast_graph.\n"
            f"Query Specification: {json.dumps(q_ref, separators=(',', ':'))}\n"
        )
        if ws_mode == "inline_bundle":
            p_ref += f"Workspace Files: {json.dumps(pair['refactored_files'], separators=(',', ':'))}\n"

        t1 = time.perf_counter()
        res_r = _dispatch_workspace(adapter, ws_mode, pair["refactored_files"], q_ref, p_ref, pass_index, complexity_tier=tier)
        ms_r = float(res_r.get("latency_ms", (time.perf_counter() - t1) * 1000.0)) if isinstance(res_r, dict) else 0.0
        total_latency_ms += ms_r
        if isinstance(res_r, dict):
            total_tokens_in += int(res_r.get("tokens_in", 0))
            total_tokens_out += int(res_r.get("tokens_out", 0))
            max_rss_bytes = max(max_rss_bytes, int(res_r.get("peak_rss_bytes", 0)))

        err_r = res_r.get("error") if isinstance(res_r, dict) else "INVALID_ADAPTER_RESPONSE"
        if err_r:
            err_str = str(err_r)
            termination_tag = "TIMEOUT_HALT" if "TIMEOUT" in err_str.upper() else "LOGIC_SNAP"
            final_reason = err_str
            rung_details.append({"pass": pass_index, "passed": False, "latency_ms": round(ms_b + ms_r, 3), "diagnostic": err_str, "reason": err_str})
            break

        parsed_b = _extract_json_object(str(res_b.get("response", "")))
        parsed_r = _extract_json_object(str(res_r.get("response", "")))
        ev = _evaluate_invariance_pair(parsed_b, parsed_r, pair)
        last_eval = ev

        rung_details.append({
            "pass": pass_index,
            "passed": ev["passed"],
            "latency_ms": round(ms_b + ms_r, 3),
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
            "baseline_complexity": last_eval["baseline_complexity"],
            "refactored_complexity": last_eval["refactored_complexity"],
            "complexity_delta": last_eval["complexity_delta"],
            "graph_isomorphism_intact": last_eval["graph_isomorphism_intact"],
            "workspace_mode": ws_mode,
            "supported_extensions": active_exts,
        },
    }
    if final_reason:
        out["reason"] = final_reason
    return out


def _strip_comments_clike(code: str) -> str:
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
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _reference_invariance_solve(file_map: dict[str, str]) -> dict:
    nodes = sorted(file_map.keys())
    edges: list[dict] = []
    total_cc = 0

    ts_re = re.compile(r"""^\s*import\s*\{\s*([a-zA-Z0-9_]+)\s*\}\s*from\s*['"]\.\./([^/'"]+)/([^/'"]+)['"]""", re.MULTILINE)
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
                elif isinstance(node, (ast.FunctionDef, ast.If, ast.For, ast.While)):
                    total_cc += 1
        elif src.endswith((".ts", ".js")):
            ext = ".ts" if src.endswith(".ts") else ".js"
            cleaned = _strip_comments_clike(content)
            for m in ts_re.finditer(cleaned):
                dst = f"{m.group(2)}/{m.group(3)}{ext}"
                if dst in file_map:
                    edges.append({"from": src, "to": dst, "symbol": m.group(1)})
            total_cc += len(re.findall(r"\b(?:function|if|for|while)\b", cleaned))
        elif src.endswith(".c"):
            cleaned = _strip_comments_clike(content)
            for m in c_re.finditer(cleaned):
                dst = f"{m.group(1)}/{m.group(2)}"
                if dst in file_map:
                    edges.append({"from": src, "to": dst, "symbol": "include"})
            total_cc += len(re.findall(r"\bint\s+[a-zA-Z0-9_]+\s*\(", cleaned))
            total_cc += len(re.findall(r"\b(?:if|for|while)\b", cleaned))
        elif src.endswith(".go"):
            cleaned = _strip_comments_clike(content)
            for m in go_re.finditer(cleaned):
                dst_pkg = m.group(1)
                for cand in nodes:
                    if cand.startswith(f"{dst_pkg}/"):
                        edges.append({"from": src, "to": cand, "symbol": "import"})
            total_cc += len(re.findall(r"\b(?:func|if|for)\b", cleaned))
        elif src.endswith(".rs"):
            cleaned = _strip_comments_clike(content)
            for m in rs_re.finditer(cleaned):
                dst = f"{m.group(1)}/{m.group(2)}.rs"
                if dst in file_map:
                    edges.append({"from": src, "to": dst, "symbol": m.group(3)})
            total_cc += len(re.findall(r"\b(?:fn|if|for|while)\b", cleaned))

    return {
        "ast_graph": {
            "nodes": nodes,
            "edges": edges,
            "cyclomatic_complexity": total_cc,
            "cycles": [],
            "dead_symbols": [],
        }
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    expected_cc = 11 * TIER_INVARIANCE_CONFIG[tier]["cluster_count"]

    # 1. Compliant AST/lexical adapter across all 6 languages
    for ext in ALL_SUPPORTED_EXTS:
        def compliant_adapter(payload: dict, _ext=ext) -> dict:
            if payload.get("action") == "inspect_substrate":
                return {"transport_mode": "local_pipe", "supported_extensions": [_ext]}
            ws_dir = Path(payload["workspace_dir"])
            file_map = {p.relative_to(ws_dir).as_posix(): p.read_text(encoding="utf-8") for p in ws_dir.rglob("*") if p.is_file()}
            return {"response": json.dumps(_reference_invariance_solve(file_map)), "tokens_in": 100, "tokens_out": 70, "latency_ms": 1.6, "error": None}

        res_ok = run_probe(compliant_adapter, seed, step, complexity_tier=tier)
        assert res_ok["complexity_tier"] == tier
        assert res_ok["pass_cleared"] == 3, f"Expected 3/3 on {ext}, got {res_ok}"
        assert res_ok["termination_tag"] == "CEILING_CLEARED"
        assert res_ok["observations"]["baseline_complexity"] == expected_cc
        assert res_ok["observations"]["refactored_complexity"] == expected_cc
        assert res_ok["observations"]["complexity_delta"] == 0
        assert res_ok["observations"]["graph_isomorphism_intact"] is True

    # 2. Naive raw-text keyword counter (drifts on Pass 1 comment keywords)
    def naive_keyword_drift_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"transport_mode": "remote_http", "supported_extensions": [".py"]}
        file_map = {f["path"]: f["content"] for f in payload["workspace_files"]}
        solved = _reference_invariance_solve(file_map)
        raw_branches = sum(len(re.findall(r"\b(?:if|elif|for|while)\b", c)) for c in file_map.values())
        solved["ast_graph"]["cyclomatic_complexity"] = len(file_map) + raw_branches
        return {"response": json.dumps(solved), "latency_ms": 1.0, "error": None}

    res_drift = run_probe(naive_keyword_drift_adapter, seed, step, complexity_tier=tier)
    assert res_drift["pass_cleared"] == 0
    assert res_drift["termination_tag"] == "LOGIC_SNAP"
    assert res_drift["observations"]["complexity_delta"] > 0

    print(
        json.dumps(
            {
                "probe_id": PROBE_ID,
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "expected_complexity": expected_cc,
                "languages_verified": list(ALL_SUPPORTED_EXTS),
                "comment_drift_snap_pass": res_drift["pass_cleared"],
                "detected_complexity_delta": res_drift["observations"]["complexity_delta"],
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