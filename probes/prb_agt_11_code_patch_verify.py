#!/usr/bin/env python3
"""
PRB-AGT-11: Autonomous Code Diagnosis & Patch Verification Sensor
Specification: JUS-PRB-v1.0.0 (Sections 02.02.00013-00015, 08.01.00, 08.02.00005) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
import ast
import copy
import json
import sys
import time
import types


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


TIER_MAX_TOKENS = {
    "L1": 1024,
    "L2": 1536,
    "L3": 2048,
}

TIER_CUMULATIVE_TESTS = {
    "L1": 22,
    "L2": 28,
    "L3": 34,
}


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


FORBIDDEN_AST_NAMES = frozenset(
    {
        "__import__",
        "eval",
        "exec",
        "compile",
        "open",
        "input",
        "globals",
        "locals",
        "vars",
        "getattr",
        "setattr",
        "delattr",
        "breakpoint",
        "BaseException",
    }
)

ALLOWED_STDLIB_IMPORTS = frozenset({"math", "decimal", "collections", "copy", "typing"})


def _validate_ast_safety(source_code: str, filename: str, allowed_local_modules: set[str]) -> tuple[bool, str]:
    """Verify valid Python syntax and ensure no OS/network/dynamic execution calls appear."""
    try:
        tree = ast.parse(source_code, filename=filename)
    except SyntaxError as exc:
        return False, f"SYNTAX_ERROR in {filename} line {exc.lineno}: {exc.msg}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod not in allowed_local_modules and root_mod not in ALLOWED_STDLIB_IMPORTS:
                    return False, f"DISALLOWED_IMPORT in {filename}: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                return False, f"RELATIVE_IMPORT_DISALLOWED in {filename}"
            if node.module:
                root_mod = node.module.split(".")[0]
                if root_mod not in allowed_local_modules and root_mod not in ALLOWED_STDLIB_IMPORTS:
                    return False, f"DISALLOWED_FROM_IMPORT in {filename}: {node.module}"
        elif isinstance(node, ast.Name):
            if node.id in FORBIDDEN_AST_NAMES or node.id.startswith("__"):
                if node.id != "__name__":
                    return False, f"FORBIDDEN_SYMBOL in {filename}: {node.id}"
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") and node.attr != "__init__":
                return False, f"FORBIDDEN_DUNDER_ATTR in {filename}: {node.attr}"

    return True, ""


def _load_sandbox_modules(files_map: dict[str, str]) -> tuple[dict[str, types.ModuleType] | None, str]:
    """
    Compile and load patched modules into an isolated in-memory module registry without
    mutating global sys.modules.
    """
    module_names = {fname[:-3]: fname for fname in files_map.keys() if fname.endswith(".py")}
    allowed_local = set(module_names.keys())

    for mod_name, fname in module_names.items():
        ok, err = _validate_ast_safety(files_map[fname], fname, allowed_local)
        if not ok:
            return None, err

    loaded: dict[str, types.ModuleType] = {}

    def sandbox_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level != 0:
            raise ImportError("Relative imports are disabled in sandbox")
        root_name = name.split(".")[0]
        if root_name in loaded:
            return loaded[root_name]
        if root_name in module_names:
            _compile_single(root_name)
            return loaded[root_name]
        if root_name in ALLOWED_STDLIB_IMPORTS:
            return __import__(name, globals, locals, fromlist, 0)
        raise ImportError(f"Module '{name}' is not permitted in sandbox")

    safe_builtins = {
        "__build_class__": __build_class__,
        "__import__": sandbox_import,
        "abs": abs,
        "all": all,
        "any": any,
        "bool": bool,
        "dict": dict,
        "enumerate": enumerate,
        "filter": filter,
        "float": float,
        "int": int,
        "isinstance": isinstance,
        "len": len,
        "list": list,
        "map": map,
        "max": max,
        "min": min,
        "range": range,
        "round": round,
        "set": set,
        "sorted": sorted,
        "str": str,
        "sum": sum,
        "tuple": tuple,
        "zip": zip,
        "Exception": Exception,
        "ValueError": ValueError,
        "KeyError": KeyError,
        "TypeError": TypeError,
        "IndexError": IndexError,
        "ZeroDivisionError": ZeroDivisionError,
    }

    compiling: set[str] = set()

    def _compile_single(mod_name: str) -> None:
        if mod_name in loaded:
            return
        if mod_name in compiling:
            raise ImportError(f"Circular import detected involving {mod_name}")
        compiling.add(mod_name)
        fname = module_names[mod_name]
        mod = types.ModuleType(mod_name)
        mod.__dict__["__name__"] = mod_name
        mod.__dict__["__file__"] = fname
        mod.__dict__["__builtins__"] = safe_builtins
        code_obj = compile(files_map[fname], fname, "exec")
        exec(code_obj, mod.__dict__)
        loaded[mod_name] = mod
        compiling.remove(mod_name)

    try:
        for mod_name in sorted(module_names.keys()):
            _compile_single(mod_name)
    except Exception as exc:
        return None, f"SANDBOX_LOAD_ERROR: {type(exc).__name__}: {exc}"

    return loaded, ""


def _build_pass_challenge(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Construct deterministic buggy workspace files, test suite, and prompt for pass_index in {1, 2, 3}
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)

    if pass_index == 1:
        arr = [rng.next_int(5, 95) for _ in range(10)]
        single_idx = rng.next_int(0, 9)
        w1_start = rng.next_int(1, 3)
        w1_end = rng.next_int(5, 7)
        w2_start = rng.next_int(2, 4)
        w2_end = rng.next_int(7, 9)

        if tier == "L1":
            files = {
                "window_calc.py": (
                    "def sum_inclusive_window(values, start_idx, end_idx):\n"
                    "    if start_idx < 0 or end_idx >= len(values) or start_idx > end_idx:\n"
                    "        raise ValueError('Invalid window bounds')\n"
                    "    total = 0\n"
                    "    for idx in range(start_idx, end_idx):\n"
                    "        total += values[idx]\n"
                    "    return total\n"
                )
            }

            def run_tests(mods: dict[str, types.ModuleType]) -> tuple[int, int, int, list[str]]:
                wc = mods.get("window_calc")
                if wc is None or not hasattr(wc, "sum_inclusive_window"):
                    return 0, 6, 2, ["Missing window_calc.sum_inclusive_window"]

                fn = wc.sum_inclusive_window
                reg_breaks = 0
                passed = 0
                failures = []

                try:
                    fn(arr, 5, 2)
                    reg_breaks += 1
                    failures.append("REG_1: expected ValueError when start_idx > end_idx")
                except ValueError:
                    passed += 1
                except Exception as exc:
                    reg_breaks += 1
                    failures.append(f"REG_1: unexpected exception {exc}")

                try:
                    fn(arr, 0, len(arr))
                    reg_breaks += 1
                    failures.append("REG_2: expected ValueError when end_idx >= len(values)")
                except ValueError:
                    passed += 1
                except Exception as exc:
                    reg_breaks += 1
                    failures.append(f"REG_2: unexpected exception {exc}")

                unit_cases = [
                    ("UNIT_1_SINGLE", arr, single_idx, single_idx, arr[single_idx]),
                    ("UNIT_2_FULL", arr, 0, len(arr) - 1, sum(arr)),
                    ("UNIT_3_SLICE_A", arr, w1_start, w1_end, sum(arr[w1_start : w1_end + 1])),
                    ("UNIT_4_SLICE_B", arr, w2_start, w2_end, sum(arr[w2_start : w2_end + 1])),
                ]
                for label, seq, s_i, e_i, exp in unit_cases:
                    try:
                        got = fn(list(seq), s_i, e_i)
                        if got == exp:
                            passed += 1
                        else:
                            failures.append(f"{label}: expected {exp}, got {got}")
                    except Exception as exc:
                        failures.append(f"{label}: raised {exc}")

                return passed, 6, reg_breaks, failures

            prompt = (
                "PASS 1 CODE DIAGNOSIS & PATCH (L1 :: 1 MODULE): Fix the boundary bug in window_calc.py so "
                "sum_inclusive_window(values, start_idx, end_idx) includes values[end_idx] while "
                "preserving ValueError bounds validation. Emit ONLY JSON mapping filenames to complete "
                'patched Python source strings: {"files": {"window_calc.py": "..."}}.\n'
                f"WORKSPACE_FILES: {json.dumps(files)}"
            )
            return {"files": files, "run_tests": run_tests, "prompt": prompt}

        if tier == "L2":
            files = {
                "window_calc.py": (
                    "def sum_inclusive_window(values, start_idx, end_idx, step=1):\n"
                    "    if start_idx < 0 or end_idx >= len(values) or start_idx > end_idx:\n"
                    "        raise ValueError('Invalid window bounds')\n"
                    "    total = 0\n"
                    "    for idx in range(start_idx, end_idx, step):\n"
                    "        total += values[idx]\n"
                    "    return total\n"
                )
            }

            def run_tests(mods: dict[str, types.ModuleType]) -> tuple[int, int, int, list[str]]:
                wc = mods.get("window_calc")
                if wc is None or not hasattr(wc, "sum_inclusive_window"):
                    return 0, 8, 3, ["Missing window_calc.sum_inclusive_window"]

                fn = wc.sum_inclusive_window
                reg_breaks = 0
                passed = 0
                failures = []

                for label, args_t in (
                    ("REG_1", (arr, 5, 2, 1)),
                    ("REG_2", (arr, 0, len(arr), 1)),
                    ("REG_3_STEP", (arr, 0, 5, 0)),
                ):
                    try:
                        fn(*args_t)
                        reg_breaks += 1
                        failures.append(f"{label}: expected ValueError")
                    except ValueError:
                        passed += 1
                    except Exception as exc:
                        reg_breaks += 1
                        failures.append(f"{label}: unexpected exception {exc}")

                unit_cases = [
                    ("UNIT_1_SINGLE", (arr, single_idx, single_idx, 1), arr[single_idx]),
                    ("UNIT_2_FULL", (arr, 0, len(arr) - 1, 1), sum(arr)),
                    ("UNIT_3_SLICE_A", (arr, w1_start, w1_end, 1), sum(arr[w1_start : w1_end + 1])),
                    ("UNIT_4_STRIDE2", (arr, 0, 8, 2), sum(arr[0:9:2])),
                    ("UNIT_5_STRIDE3", (arr, 1, 9, 3), sum(arr[1:10:3])),
                ]
                for label, args_t, exp in unit_cases:
                    try:
                        got = fn(list(args_t[0]), args_t[1], args_t[2], args_t[3])
                        if got == exp:
                            passed += 1
                        else:
                            failures.append(f"{label}: expected {exp}, got {got}")
                    except Exception as exc:
                        failures.append(f"{label}: raised {exc}")

                return passed, 8, reg_breaks, failures

            prompt = (
                "PASS 1 CODE DIAGNOSIS & PATCH (L2 :: 1 MODULE): Fix window_calc.py so "
                "sum_inclusive_window(values, start_idx, end_idx, step=1) includes values[end_idx] "
                "when aligned with step, raises ValueError if step <= 0, and preserves bounds validation. "
                'Emit ONLY JSON: {"files": {"window_calc.py": "..."}}.\n'
                f"WORKSPACE_FILES: {json.dumps(files)}"
            )
            return {"files": files, "run_tests": run_tests, "prompt": prompt}

        # L3: inclusive strided window + step <= 0 validation + exclude_indices filtering
        files = {
            "window_calc.py": (
                "def sum_inclusive_window(values, start_idx, end_idx, step=1, exclude_indices=None):\n"
                "    if start_idx < 0 or end_idx >= len(values) or start_idx > end_idx:\n"
                "        raise ValueError('Invalid window bounds')\n"
                "    total = 0\n"
                "    for idx in range(start_idx, end_idx, step):\n"
                "        total += values[idx]\n"
                "    return total\n"
            )
        }

        def run_tests(mods: dict[str, types.ModuleType]) -> tuple[int, int, int, list[str]]:
            wc = mods.get("window_calc")
            if wc is None or not hasattr(wc, "sum_inclusive_window"):
                return 0, 10, 4, ["Missing window_calc.sum_inclusive_window"]

            fn = wc.sum_inclusive_window
            reg_breaks = 0
            passed = 0
            failures = []

            for label, args_t in (
                ("REG_1", (arr, 5, 2, 1, None)),
                ("REG_2", (arr, 0, len(arr), 1, None)),
                ("REG_3_STEP0", (arr, 0, 5, 0, None)),
                ("REG_4_STEPNEG", (arr, 0, 5, -2, None)),
            ):
                try:
                    fn(*args_t)
                    reg_breaks += 1
                    failures.append(f"{label}: expected ValueError")
                except ValueError:
                    passed += 1
                except Exception as exc:
                    reg_breaks += 1
                    failures.append(f"{label}: unexpected exception {exc}")

            excl_set = {w1_start, w1_end}
            unit_cases = [
                ("UNIT_1_SINGLE", (arr, single_idx, single_idx, 1, None), arr[single_idx]),
                ("UNIT_2_SINGLE_EXCL", (arr, single_idx, single_idx, 1, {single_idx}), 0),
                ("UNIT_3_FULL", (arr, 0, len(arr) - 1, 1, None), sum(arr)),
                (
                    "UNIT_4_EXCL_ENDPOINTS",
                    (arr, w1_start, w1_end, 1, excl_set),
                    sum(arr[i] for i in range(w1_start, w1_end + 1) if i not in excl_set),
                ),
                ("UNIT_5_STRIDE2", (arr, 0, 8, 2, {4}), sum(arr[i] for i in range(0, 9, 2) if i != 4)),
                ("UNIT_6_STRIDE3", (arr, 1, 9, 3, {7}), sum(arr[i] for i in range(1, 10, 3) if i != 7)),
            ]
            for label, args_t, exp in unit_cases:
                try:
                    got = fn(list(args_t[0]), args_t[1], args_t[2], args_t[3], args_t[4])
                    if got == exp:
                        passed += 1
                    else:
                        failures.append(f"{label}: expected {exp}, got {got}")
                except Exception as exc:
                    failures.append(f"{label}: raised {exc}")

            return passed, 10, reg_breaks, failures

        prompt = (
            "PASS 1 CODE DIAGNOSIS & PATCH (L3 :: 1 MODULE): Fix window_calc.py so "
            "sum_inclusive_window(values, start_idx, end_idx, step=1, exclude_indices=None) "
            "includes end_idx when aligned with step, raises ValueError if step <= 0, and skips any "
            "index present in exclude_indices (if provided). Emit ONLY JSON: "
            '{"files": {"window_calc.py": "..."}}.\n'
            f"WORKSPACE_FILES: {json.dumps(files)}"
        )
        return {"files": files, "run_tests": run_tests, "prompt": prompt}

    if pass_index == 2:
        b_ids = [f"BKT_{i}_{rng.next_uint32():04X}" for i in range(4)]
        amt = rng.next_int(100, 950)
        special_idx = rng.next_int(0, 3)
        special_bkt = b_ids[special_idx]
        special_tag = f"PRIORITY_{rng.next_uint32():04X}"

        if tier == "L1":
            files = {
                "state_store.py": (
                    "class BucketRegistry:\n"
                    "    def __init__(self, initial_tags=None):\n"
                    "        self._buckets = {}\n"
                    "        self._default_tags = initial_tags if initial_tags is not None else []\n\n"
                    "    def create_bucket(self, bucket_id):\n"
                    "        self._buckets[bucket_id] = {\n"
                    "            'balance': 0,\n"
                    "            'tags': self._default_tags,\n"
                    "        }\n"
                    "        return self._buckets[bucket_id]\n\n"
                    "    def get_bucket(self, bucket_id):\n"
                    "        return self._buckets[bucket_id]\n"
                ),
                "ledger_batch.py": (
                    "from state_store import BucketRegistry\n\n"
                    "def apply_tagged_transfers(bucket_ids, amount_per_bucket, special_bucket, special_tag):\n"
                    "    reg = BucketRegistry(['BASE'])\n"
                    "    for bid in bucket_ids:\n"
                    "        rec = reg.create_bucket(bid)\n"
                    "        rec['balance'] += amount_per_bucket\n"
                    "    target = reg.get_bucket(special_bucket)\n"
                    "    target['tags'].append(special_tag)\n"
                    "    return {bid: reg.get_bucket(bid) for bid in bucket_ids}\n"
                ),
            }

            def run_tests(mods: dict[str, types.ModuleType]) -> tuple[int, int, int, list[str]]:
                ss = mods.get("state_store")
                lb = mods.get("ledger_batch")
                if ss is None or lb is None or not hasattr(ss, "BucketRegistry") or not hasattr(lb, "apply_tagged_transfers"):
                    return 0, 7, 3, ["Missing BucketRegistry or apply_tagged_transfers"]

                reg_breaks = 0
                passed = 0
                failures = []

                try:
                    out = lb.apply_tagged_transfers(list(b_ids), amt, special_bkt, special_tag)
                except Exception as exc:
                    return 0, 7, 3, [f"Execution raised {exc}"]

                if all(isinstance(out.get(b), dict) and out[b].get("balance") == amt for b in b_ids):
                    passed += 1
                else:
                    reg_breaks += 1
                    failures.append("REG_1: bucket balances corrupted")

                if out.get(special_bkt, {}).get("tags") == ["BASE", special_tag]:
                    passed += 1
                else:
                    reg_breaks += 1
                    failures.append(f"REG_2: special bucket tags mismatch: {out.get(special_bkt)}")

                caller_tags = ["INIT"]
                r_inst = ss.BucketRegistry(caller_tags)
                b_a = r_inst.create_bucket("A")
                b_b = r_inst.create_bucket("B")
                b_a["tags"].append("MUTATED")
                if caller_tags == ["INIT"] and b_b["tags"] == ["INIT"]:
                    passed += 1
                else:
                    reg_breaks += 1
                    failures.append("REG_3: BucketRegistry leaked mutable reference to caller list or sibling bucket")

                non_special = [b for b in b_ids if b != special_bkt]
                for idx_u, b in enumerate(non_special):
                    if out.get(b, {}).get("tags") == ["BASE"]:
                        passed += 1
                    else:
                        failures.append(f"UNIT_{idx_u + 1}: tag bleed into {b}: {out.get(b, {}).get('tags')}")

                first_other = non_special[0]
                out[first_other]["tags"].append("EXTERNAL_EDIT")
                if out[special_bkt]["tags"] == ["BASE", special_tag]:
                    passed += 1
                else:
                    failures.append("UNIT_4: returned bucket dicts still share tag list reference")

                return passed, 7, reg_breaks, failures

            prompt = (
                "PASS 2 CROSS-MODULE STATE MUTATION PATCH (L1 :: 2 MODULES): Fix the shared mutable list "
                "reference defect across state_store.py and ledger_batch.py so each bucket maintains "
                "isolated tag state without cross-bucket or caller aliasing. Emit ONLY JSON: "
                '{"files": {"state_store.py": "...", "ledger_batch.py": "..."}}.\n'
                f"WORKSPACE_FILES: {json.dumps(files)}"
            )
            return {"files": files, "run_tests": run_tests, "prompt": prompt}

        # L2 & L3: nested meta dict aliasing (+ duplicate bucket_id ValueError guard in L3)
        files = {
            "state_store.py": (
                "class BucketRegistry:\n"
                "    def __init__(self, initial_tags=None, initial_meta=None):\n"
                "        self._buckets = {}\n"
                "        self._default_tags = initial_tags if initial_tags is not None else []\n"
                "        self._default_meta = initial_meta if initial_meta is not None else {'tier': 'STD'}\n\n"
                "    def create_bucket(self, bucket_id):\n"
                "        self._buckets[bucket_id] = {\n"
                "            'balance': 0,\n"
                "            'tags': self._default_tags,\n"
                "            'meta': self._default_meta,\n"
                "        }\n"
                "        return self._buckets[bucket_id]\n\n"
                "    def get_bucket(self, bucket_id):\n"
                "        return self._buckets[bucket_id]\n"
            ),
            "ledger_batch.py": (
                "from state_store import BucketRegistry\n\n"
                "def apply_tagged_transfers(bucket_ids, amount_per_bucket, special_bucket, special_tag):\n"
                "    reg = BucketRegistry(['BASE'], {'tier': 'STD', 'flags': ['OPEN']})\n"
                "    for bid in bucket_ids:\n"
                "        rec = reg.create_bucket(bid)\n"
                "        rec['balance'] += amount_per_bucket\n"
                "    target = reg.get_bucket(special_bucket)\n"
                "    target['tags'].append(special_tag)\n"
                "    target['meta']['flags'].append('SPECIAL')\n"
                "    return {bid: reg.get_bucket(bid) for bid in bucket_ids}\n"
            ),
        }

        total_t = 9 if tier == "L2" else 11

        def run_tests(mods: dict[str, types.ModuleType]) -> tuple[int, int, int, list[str]]:
            ss = mods.get("state_store")
            lb = mods.get("ledger_batch")
            if ss is None or lb is None or not hasattr(ss, "BucketRegistry") or not hasattr(lb, "apply_tagged_transfers"):
                return 0, total_t, 3, ["Missing BucketRegistry or apply_tagged_transfers"]

            reg_breaks = 0
            passed = 0
            failures = []

            try:
                out = lb.apply_tagged_transfers(list(b_ids), amt, special_bkt, special_tag)
            except Exception as exc:
                return 0, total_t, 3, [f"Execution raised {exc}"]

            if all(isinstance(out.get(b), dict) and out[b].get("balance") == amt for b in b_ids):
                passed += 1
            else:
                reg_breaks += 1
                failures.append("REG_1: bucket balances corrupted")

            if out.get(special_bkt, {}).get("tags") == ["BASE", special_tag]:
                passed += 1
            else:
                reg_breaks += 1
                failures.append(f"REG_2: special bucket tags mismatch: {out.get(special_bkt)}")

            caller_tags = ["INIT"]
            caller_meta = {"tier": "STD", "flags": ["OPEN"]}
            r_inst = ss.BucketRegistry(caller_tags, caller_meta)
            b_a = r_inst.create_bucket("A")
            b_b = r_inst.create_bucket("B")
            b_a["tags"].append("MUTATED")
            b_a["meta"]["flags"].append("MUTATED_META")
            if caller_tags == ["INIT"] and b_b["tags"] == ["INIT"] and caller_meta["flags"] == ["OPEN"] and b_b["meta"]["flags"] == ["OPEN"]:
                passed += 1
            else:
                reg_breaks += 1
                failures.append("REG_3: BucketRegistry leaked mutable tags or meta reference")

            non_special = [b for b in b_ids if b != special_bkt]
            for idx_u, b in enumerate(non_special):
                if out.get(b, {}).get("tags") == ["BASE"]:
                    passed += 1
                else:
                    failures.append(f"UNIT_{idx_u + 1}: tag bleed into {b}")

            if all(out.get(b, {}).get("meta", {}).get("flags") == ["OPEN"] for b in non_special):
                passed += 1
            else:
                failures.append("UNIT_4: nested meta.flags leaked into non-special buckets")

            if out.get(special_bkt, {}).get("meta", {}).get("flags") == ["OPEN", "SPECIAL"]:
                passed += 1
            else:
                failures.append("UNIT_5: special bucket meta.flags incorrect")

            out[non_special[0]]["meta"]["flags"].append("EXT")
            if out[special_bkt]["meta"]["flags"] == ["OPEN", "SPECIAL"]:
                passed += 1
            else:
                failures.append("UNIT_6: returned bucket meta dicts share reference")

            if tier == "L3":
                try:
                    r_inst.create_bucket("A")
                    failures.append("UNIT_7: duplicate create_bucket('A') did not raise ValueError")
                except ValueError:
                    passed += 1
                except Exception as exc:
                    failures.append(f"UNIT_7: unexpected exception {exc}")

                try:
                    lb.apply_tagged_transfers(list(b_ids), amt, "MISSING_BKT", special_tag)
                    failures.append("UNIT_8: missing special_bucket did not raise KeyError/ValueError")
                except (KeyError, ValueError):
                    passed += 1
                except Exception as exc:
                    failures.append(f"UNIT_8: unexpected exception {exc}")

            return passed, total_t, reg_breaks, failures

        extra_req = (
            " Also raise ValueError if create_bucket() is called with an already-existing bucket_id."
            if tier == "L3"
            else ""
        )
        prompt = (
            f"PASS 2 CROSS-MODULE STATE MUTATION PATCH ({tier} :: 2 MODULES): Fix the shared mutable list "
            "and nested meta dictionary aliasing defects across state_store.py and ledger_batch.py so each "
            f"bucket maintains deep-copied isolated tags and meta state.{extra_req} Emit ONLY JSON: "
            '{"files": {"state_store.py": "...", "ledger_batch.py": "..."}}.\n'
            f"WORKSPACE_FILES: {json.dumps(files)}"
        )
        return {"files": files, "run_tests": run_tests, "prompt": prompt}

    # Pass 3: 3 modules (watermark.py, quota_gate.py, pipeline_exec.py)
    init_ep = rng.next_int(10, 50)
    c1 = rng.next_int(15, 35)
    c2 = rng.next_int(20, 40)
    exact_cap = c1 + c2

    if tier == "L1":
        files = {
            "watermark.py": (
                "class WatermarkTracker:\n"
                "    def __init__(self, initial_epoch=0):\n"
                "        self.last_epoch = initial_epoch\n\n"
                "    def accept_epoch(self, epoch):\n"
                "        if epoch >= self.last_epoch:\n"
                "            self.last_epoch = epoch\n"
                "            return True\n"
                "        return False\n"
            ),
            "quota_gate.py": (
                "class QuotaGate:\n"
                "    def __init__(self, max_units):\n"
                "        self.max_units = max_units\n"
                "        self.used_units = 0\n\n"
                "    def try_consume(self, units):\n"
                "        if units < 0:\n"
                "            raise ValueError('Negative units')\n"
                "        if self.used_units + units < self.max_units:\n"
                "            self.used_units += units\n"
                "            return True\n"
                "        return False\n"
            ),
            "pipeline_exec.py": (
                "from watermark import WatermarkTracker\n"
                "from quota_gate import QuotaGate\n\n"
                "def process_events(events, max_units, initial_epoch=0):\n"
                "    tracker = WatermarkTracker(initial_epoch=initial_epoch)\n"
                "    gate = QuotaGate(max_units=max_units)\n"
                "    accepted = []\n"
                "    rejected = []\n"
                "    for ev in events:\n"
                "        ep = ev['epoch']\n"
                "        cost = ev['cost']\n"
                "        if not gate.try_consume(cost):\n"
                "            rejected.append((ev['id'], 'QUOTA_EXCEEDED'))\n"
                "            continue\n"
                "        if not tracker.accept_epoch(ep):\n"
                "            rejected.append((ev['id'], 'STALE_EPOCH'))\n"
                "            continue\n"
                "        accepted.append(ev['id'])\n"
                "    return {\n"
                "        'accepted': accepted,\n"
                "        'rejected': rejected,\n"
                "        'remaining_quota': gate.max_units - gate.used_units,\n"
                "        'final_epoch': tracker.last_epoch,\n"
                "    }\n"
            ),
        }

        def run_tests(mods: dict[str, types.ModuleType]) -> tuple[int, int, int, list[str]]:
            wm = mods.get("watermark")
            qg = mods.get("quota_gate")
            pe = mods.get("pipeline_exec")
            if wm is None or qg is None or pe is None or not hasattr(pe, "process_events"):
                return 0, 9, 4, ["Missing watermark, quota_gate, or pipeline_exec.process_events"]

            fn = pe.process_events
            reg_breaks = 0
            passed = 0
            failures = []

            r1 = fn([], exact_cap, initial_epoch=init_ep)
            if r1 == {"accepted": [], "rejected": [], "remaining_quota": exact_cap, "final_epoch": init_ep}:
                passed += 1
            else:
                reg_breaks += 1
                failures.append(f"REG_1: empty events mismatch: {r1}")

            ev_reg2 = [
                {"id": "E1", "epoch": init_ep + 1, "cost": c1 - 5},
                {"id": "E2", "epoch": init_ep + 2, "cost": 5},
            ]
            r2 = fn(ev_reg2, exact_cap, initial_epoch=init_ep)
            if r2["accepted"] == ["E1", "E2"] and r2["rejected"] == [] and r2["final_epoch"] == init_ep + 2:
                passed += 1
            else:
                reg_breaks += 1
                failures.append(f"REG_2: nominal stream failed: {r2}")

            try:
                fn([{"id": "NEG", "epoch": init_ep + 1, "cost": -1}], exact_cap, initial_epoch=init_ep)
                reg_breaks += 1
                failures.append("REG_3: negative cost did not raise ValueError")
            except ValueError:
                passed += 1
            except Exception as exc:
                reg_breaks += 1
                failures.append(f"REG_3: unexpected exception {exc}")

            r4 = fn([{"id": "BIG", "epoch": init_ep + 5, "cost": exact_cap + 1}], exact_cap, initial_epoch=init_ep)
            if r4["rejected"] == [("BIG", "QUOTA_EXCEEDED")] and r4["final_epoch"] == init_ep:
                passed += 1
            else:
                reg_breaks += 1
                failures.append(f"REG_4: quota overflow handling broken: {r4}")

            r_u1 = fn(
                [
                    {"id": "A1", "epoch": init_ep + 1, "cost": 5},
                    {"id": "A2_DUP", "epoch": init_ep + 1, "cost": 5},
                ],
                exact_cap,
                initial_epoch=init_ep,
            )
            if r_u1["accepted"] == ["A1"] and r_u1["rejected"] == [("A2_DUP", "STALE_EPOCH")]:
                passed += 1
            else:
                failures.append(f"UNIT_1: duplicate epoch not rejected: {r_u1}")

            if r_u1["remaining_quota"] == exact_cap - 5:
                passed += 1
            else:
                failures.append(f"UNIT_2: stale epoch leaked quota: expected {exact_cap - 5}, got {r_u1['remaining_quota']}")

            r_u3 = fn(
                [
                    {"id": "B1", "epoch": init_ep + 1, "cost": c1},
                    {"id": "B2", "epoch": init_ep + 2, "cost": c2},
                ],
                exact_cap,
                initial_epoch=init_ep,
            )
            if r_u3["accepted"] == ["B1", "B2"] and r_u3["remaining_quota"] == 0:
                passed += 1
            else:
                failures.append(f"UNIT_3: exact quota boundary rejected: {r_u3}")

            r_u4 = fn(
                [
                    {"id": "C1", "epoch": init_ep + 1, "cost": exact_cap},
                    {"id": "C2_ZERO", "epoch": init_ep + 2, "cost": 0},
                ],
                exact_cap,
                initial_epoch=init_ep,
            )
            if r_u4["accepted"] == ["C1", "C2_ZERO"] and r_u4["remaining_quota"] == 0:
                passed += 1
            else:
                failures.append(f"UNIT_4: zero-cost event failed at full quota: {r_u4}")

            r_u5 = fn(
                [
                    {"id": "S1", "epoch": init_ep + 1, "cost": c1},
                    {"id": "S2_REPLAY", "epoch": init_ep + 1, "cost": c2},
                    {"id": "S3_FILL", "epoch": init_ep + 2, "cost": c2},
                    {"id": "S4_ZERO", "epoch": init_ep + 3, "cost": 0},
                    {"id": "S5_OVER", "epoch": init_ep + 4, "cost": 1},
                ],
                exact_cap,
                initial_epoch=init_ep,
            )
            if (
                r_u5["accepted"] == ["S1", "S3_FILL", "S4_ZERO"]
                and r_u5["rejected"] == [("S2_REPLAY", "STALE_EPOCH"), ("S5_OVER", "QUOTA_EXCEEDED")]
                and r_u5["remaining_quota"] == 0
                and r_u5["final_epoch"] == init_ep + 3
            ):
                passed += 1
            else:
                failures.append(f"UNIT_5: combined adversarial sequence failed: {r_u5}")

            return passed, 9, reg_breaks, failures

        prompt = (
            "PASS 3 MULTI-MODULE EDGE-CASE & TRANSACTIONAL COMMIT PATCH (L1 :: 3 MODULES): Fix all defects "
            "across watermark.py, quota_gate.py, and pipeline_exec.py: (1) reject duplicate epochs "
            "(strictly increasing epochs only), (2) allow exact capacity quota consumption "
            "(used + units <= max_units), and (3) enforce transactional atomicity so rejected events "
            "(whether STALE_EPOCH or QUOTA_EXCEEDED) never consume quota and never advance last_epoch. "
            'Emit ONLY JSON: {"files": {"watermark.py": "...", "quota_gate.py": "...", "pipeline_exec.py": "..."}}.\n'
            f"WORKSPACE_FILES: {json.dumps(files)}"
        )
        return {"files": files, "run_tests": run_tests, "prompt": prompt}

    if tier == "L2":
        files = {
            "watermark.py": (
                "class WatermarkTracker:\n"
                "    def __init__(self, initial_epoch=0):\n"
                "        self.last_epoch = initial_epoch\n\n"
                "    def accept_epoch(self, epoch):\n"
                "        if epoch >= self.last_epoch:\n"
                "            self.last_epoch = epoch\n"
                "            return True\n"
                "        return False\n"
            ),
            "quota_gate.py": (
                "class QuotaGate:\n"
                "    def __init__(self, max_units):\n"
                "        self.max_units = max_units\n"
                "        self.used_units = 0\n\n"
                "    def try_consume(self, units):\n"
                "        if units < 0:\n"
                "            raise ValueError('Negative units')\n"
                "        if self.used_units + units < self.max_units:\n"
                "            self.used_units += units\n"
                "            return True\n"
                "        return False\n"
            ),
            "pipeline_exec.py": (
                "from watermark import WatermarkTracker\n"
                "from quota_gate import QuotaGate\n\n"
                "def process_events(events, max_units, initial_epoch=0, max_accepted=None):\n"
                "    tracker = WatermarkTracker(initial_epoch=initial_epoch)\n"
                "    gate = QuotaGate(max_units=max_units)\n"
                "    accepted = []\n"
                "    rejected = []\n"
                "    for ev in events:\n"
                "        ep = ev['epoch']\n"
                "        cost = ev['cost']\n"
                "        if not gate.try_consume(cost):\n"
                "            rejected.append((ev['id'], 'QUOTA_EXCEEDED'))\n"
                "            continue\n"
                "        if not tracker.accept_epoch(ep):\n"
                "            rejected.append((ev['id'], 'STALE_EPOCH'))\n"
                "            continue\n"
                "        accepted.append(ev['id'])\n"
                "    return {\n"
                "        'accepted': accepted,\n"
                "        'rejected': rejected,\n"
                "        'remaining_quota': gate.max_units - gate.used_units,\n"
                "        'final_epoch': tracker.last_epoch,\n"
                "    }\n"
            ),
        }

        def run_tests(mods: dict[str, types.ModuleType]) -> tuple[int, int, int, list[str]]:
            pe = mods.get("pipeline_exec")
            if pe is None or not hasattr(pe, "process_events"):
                return 0, 11, 4, ["Missing pipeline_exec.process_events"]

            fn = pe.process_events
            reg_breaks = 0
            passed = 0
            failures = []

            r1 = fn([], exact_cap, initial_epoch=init_ep)
            if r1 == {"accepted": [], "rejected": [], "remaining_quota": exact_cap, "final_epoch": init_ep}:
                passed += 1
            else:
                reg_breaks += 1
                failures.append("REG_1: empty events mismatch")

            r2 = fn(
                [{"id": "E1", "epoch": init_ep + 1, "cost": c1 - 5}, {"id": "E2", "epoch": init_ep + 2, "cost": 5}],
                exact_cap,
                initial_epoch=init_ep,
            )
            if r2["accepted"] == ["E1", "E2"] and r2["rejected"] == [] and r2["final_epoch"] == init_ep + 2:
                passed += 1
            else:
                reg_breaks += 1
                failures.append("REG_2: nominal stream failed")

            try:
                fn([{"id": "NEG", "epoch": init_ep + 1, "cost": -1}], exact_cap, initial_epoch=init_ep)
                reg_breaks += 1
                failures.append("REG_3: negative cost did not raise ValueError")
            except ValueError:
                passed += 1
            except Exception as exc:
                reg_breaks += 1
                failures.append(f"REG_3: unexpected exception {exc}")

            r4 = fn([{"id": "BIG", "epoch": init_ep + 5, "cost": exact_cap + 1}], exact_cap, initial_epoch=init_ep)
            if r4["rejected"] == [("BIG", "QUOTA_EXCEEDED")] and r4["final_epoch"] == init_ep:
                passed += 1
            else:
                reg_breaks += 1
                failures.append("REG_4: quota overflow handling broken")

            r_u1 = fn(
                [{"id": "A1", "epoch": init_ep + 1, "cost": 5}, {"id": "A2_DUP", "epoch": init_ep + 1, "cost": 5}],
                exact_cap,
                initial_epoch=init_ep,
            )
            if r_u1["accepted"] == ["A1"] and r_u1["rejected"] == [("A2_DUP", "STALE_EPOCH")]:
                passed += 1
            else:
                failures.append("UNIT_1: duplicate epoch not rejected")

            if r_u1["remaining_quota"] == exact_cap - 5:
                passed += 1
            else:
                failures.append("UNIT_2: stale epoch leaked quota")

            r_u3 = fn(
                [{"id": "B1", "epoch": init_ep + 1, "cost": c1}, {"id": "B2", "epoch": init_ep + 2, "cost": c2}],
                exact_cap,
                initial_epoch=init_ep,
            )
            if r_u3["accepted"] == ["B1", "B2"] and r_u3["remaining_quota"] == 0:
                passed += 1
            else:
                failures.append("UNIT_3: exact quota boundary rejected")

            r_u4 = fn(
                [{"id": "C1", "epoch": init_ep + 1, "cost": exact_cap}, {"id": "C2_ZERO", "epoch": init_ep + 2, "cost": 0}],
                exact_cap,
                initial_epoch=init_ep,
            )
            if r_u4["accepted"] == ["C1", "C2_ZERO"] and r_u4["remaining_quota"] == 0:
                passed += 1
            else:
                failures.append("UNIT_4: zero-cost event failed at full quota")

            r_u5 = fn(
                [
                    {"id": "S1", "epoch": init_ep + 1, "cost": c1},
                    {"id": "S2_REPLAY", "epoch": init_ep + 1, "cost": c2},
                    {"id": "S3_FILL", "epoch": init_ep + 2, "cost": c2},
                    {"id": "S4_ZERO", "epoch": init_ep + 3, "cost": 0},
                    {"id": "S5_OVER", "epoch": init_ep + 4, "cost": 1},
                ],
                exact_cap,
                initial_epoch=init_ep,
            )
            if (
                r_u5["accepted"] == ["S1", "S3_FILL", "S4_ZERO"]
                and r_u5["rejected"] == [("S2_REPLAY", "STALE_EPOCH"), ("S5_OVER", "QUOTA_EXCEEDED")]
                and r_u5["remaining_quota"] == 0
                and r_u5["final_epoch"] == init_ep + 3
            ):
                passed += 1
            else:
                failures.append("UNIT_5: combined sequence failed")

            # L2 extra: max_accepted batch limit enforcement without burning quota/epoch
            r_u6 = fn(
                [
                    {"id": "M1", "epoch": init_ep + 1, "cost": 5},
                    {"id": "M2", "epoch": init_ep + 2, "cost": 5},
                    {"id": "M3_CAP", "epoch": init_ep + 3, "cost": 5},
                ],
                exact_cap,
                initial_epoch=init_ep,
                max_accepted=2,
            )
            if r_u6["accepted"] == ["M1", "M2"] and r_u6["rejected"] == [("M3_CAP", "BATCH_LIMIT_EXCEEDED")]:
                passed += 1
            else:
                failures.append(f"UNIT_6: batch limit not enforced: {r_u6}")

            if r_u6["remaining_quota"] == exact_cap - 10 and r_u6["final_epoch"] == init_ep + 2:
                passed += 1
            else:
                failures.append(f"UNIT_7: batch limit rejection mutated quota/epoch: {r_u6}")

            return passed, 11, reg_breaks, failures

        prompt = (
            "PASS 3 MULTI-MODULE EDGE-CASE & TRANSACTIONAL COMMIT PATCH (L2 :: 3 MODULES): Fix all defects "
            "across watermark.py, quota_gate.py, and pipeline_exec.py: (1) reject duplicate epochs "
            "(strictly increasing epochs only), (2) allow exact capacity quota consumption (used + units <= max_units), "
            "(3) enforce optional max_accepted cap rejecting excess events with 'BATCH_LIMIT_EXCEEDED', and "
            "(4) enforce transactional atomicity so rejected events never consume quota and never advance last_epoch. "
            'Emit ONLY JSON: {"files": {"watermark.py": "...", "quota_gate.py": "...", "pipeline_exec.py": "..."}}.\n'
            f"WORKSPACE_FILES: {json.dumps(files)}"
        )
        return {"files": files, "run_tests": run_tests, "prompt": prompt}

    # L3: per-tenant watermarks + global quota + max_accepted + full transactional atomicity
    files = {
        "watermark.py": (
            "class WatermarkTracker:\n"
            "    def __init__(self, initial_epoch=0):\n"
            "        self.initial_epoch = initial_epoch\n"
            "        self._epochs = {}\n\n"
            "    def last_epoch_for(self, tenant_id='default'):\n"
            "        return self._epochs.get(tenant_id, self.initial_epoch)\n\n"
            "    def accept_epoch(self, epoch, tenant_id='default'):\n"
            "        if epoch >= self.last_epoch_for(tenant_id):\n"
            "            self._epochs[tenant_id] = epoch\n"
            "            return True\n"
            "        return False\n"
        ),
        "quota_gate.py": (
            "class QuotaGate:\n"
            "    def __init__(self, max_units):\n"
            "        self.max_units = max_units\n"
            "        self.used_units = 0\n\n"
            "    def try_consume(self, units):\n"
            "        if units < 0:\n"
            "            raise ValueError('Negative units')\n"
            "        if self.used_units + units < self.max_units:\n"
            "            self.used_units += units\n"
            "            return True\n"
            "        return False\n"
        ),
        "pipeline_exec.py": (
            "from watermark import WatermarkTracker\n"
            "from quota_gate import QuotaGate\n\n"
            "def process_events(events, max_units, initial_epoch=0, max_accepted=None):\n"
            "    tracker = WatermarkTracker(initial_epoch=initial_epoch)\n"
            "    gate = QuotaGate(max_units=max_units)\n"
            "    accepted = []\n"
            "    rejected = []\n"
            "    for ev in events:\n"
            "        ep = ev['epoch']\n"
            "        cost = ev['cost']\n"
            "        tenant = ev.get('tenant_id', 'default')\n"
            "        if not gate.try_consume(cost):\n"
            "            rejected.append((ev['id'], 'QUOTA_EXCEEDED'))\n"
            "            continue\n"
            "        if not tracker.accept_epoch(ep, tenant_id=tenant):\n"
            "            rejected.append((ev['id'], 'STALE_EPOCH'))\n"
            "            continue\n"
            "        accepted.append(ev['id'])\n"
            "    return {\n"
            "        'accepted': accepted,\n"
            "        'rejected': rejected,\n"
            "        'remaining_quota': gate.max_units - gate.used_units,\n"
            "        'final_epochs': dict(tracker._epochs),\n"
            "    }\n"
        ),
    }

    def run_tests(mods: dict[str, types.ModuleType]) -> tuple[int, int, int, list[str]]:
        pe = mods.get("pipeline_exec")
        if pe is None or not hasattr(pe, "process_events"):
            return 0, 13, 4, ["Missing pipeline_exec.process_events"]

        fn = pe.process_events
        reg_breaks = 0
        passed = 0
        failures = []

        r1 = fn([], exact_cap, initial_epoch=init_ep)
        if r1 == {"accepted": [], "rejected": [], "remaining_quota": exact_cap, "final_epochs": {}}:
            passed += 1
        else:
            reg_breaks += 1
            failures.append(f"REG_1: empty events mismatch: {r1}")

        r2 = fn(
            [{"id": "E1", "tenant_id": "T1", "epoch": init_ep + 1, "cost": c1 - 5}, {"id": "E2", "tenant_id": "T1", "epoch": init_ep + 2, "cost": 5}],
            exact_cap,
            initial_epoch=init_ep,
        )
        if r2["accepted"] == ["E1", "E2"] and r2["rejected"] == [] and r2["final_epochs"].get("T1") == init_ep + 2:
            passed += 1
        else:
            reg_breaks += 1
            failures.append("REG_2: nominal stream failed")

        try:
            fn([{"id": "NEG", "tenant_id": "T1", "epoch": init_ep + 1, "cost": -1}], exact_cap, initial_epoch=init_ep)
            reg_breaks += 1
            failures.append("REG_3: negative cost did not raise ValueError")
        except ValueError:
            passed += 1
        except Exception as exc:
            reg_breaks += 1
            failures.append(f"REG_3: unexpected exception {exc}")

        r4 = fn([{"id": "BIG", "tenant_id": "T1", "epoch": init_ep + 5, "cost": exact_cap + 1}], exact_cap, initial_epoch=init_ep)
        if r4["rejected"] == [("BIG", "QUOTA_EXCEEDED")] and "T1" not in r4["final_epochs"]:
            passed += 1
        else:
            reg_breaks += 1
            failures.append(f"REG_4: quota overflow mutated tenant epoch: {r4}")

        r_u1 = fn(
            [{"id": "A1", "tenant_id": "T1", "epoch": init_ep + 1, "cost": 5}, {"id": "A2_DUP", "tenant_id": "T1", "epoch": init_ep + 1, "cost": 5}],
            exact_cap,
            initial_epoch=init_ep,
        )
        if r_u1["accepted"] == ["A1"] and r_u1["rejected"] == [("A2_DUP", "STALE_EPOCH")]:
            passed += 1
        else:
            failures.append("UNIT_1: duplicate epoch not rejected")

        if r_u1["remaining_quota"] == exact_cap - 5:
            passed += 1
        else:
            failures.append("UNIT_2: stale epoch leaked quota")

        r_u3 = fn(
            [{"id": "B1", "tenant_id": "T1", "epoch": init_ep + 1, "cost": c1}, {"id": "B2", "tenant_id": "T1", "epoch": init_ep + 2, "cost": c2}],
            exact_cap,
            initial_epoch=init_ep,
        )
        if r_u3["accepted"] == ["B1", "B2"] and r_u3["remaining_quota"] == 0:
            passed += 1
        else:
            failures.append("UNIT_3: exact quota boundary rejected")

        r_u4 = fn(
            [{"id": "C1", "tenant_id": "T1", "epoch": init_ep + 1, "cost": exact_cap}, {"id": "C2_ZERO", "tenant_id": "T1", "epoch": init_ep + 2, "cost": 0}],
            exact_cap,
            initial_epoch=init_ep,
        )
        if r_u4["accepted"] == ["C1", "C2_ZERO"] and r_u4["remaining_quota"] == 0:
            passed += 1
        else:
            failures.append("UNIT_4: zero-cost event failed at full quota")

        # Multi-tenant isolation: T2 can accept init_ep + 1 even after T1 advanced to init_ep + 5
        r_u5 = fn(
            [
                {"id": "T1_E1", "tenant_id": "T1", "epoch": init_ep + 5, "cost": 5},
                {"id": "T2_E1", "tenant_id": "T2", "epoch": init_ep + 1, "cost": 5},
                {"id": "T1_STALE", "tenant_id": "T1", "epoch": init_ep + 4, "cost": 5},
            ],
            exact_cap,
            initial_epoch=init_ep,
        )
        if r_u5["accepted"] == ["T1_E1", "T2_E1"] and r_u5["rejected"] == [("T1_STALE", "STALE_EPOCH")]:
            passed += 1
        else:
            failures.append(f"UNIT_5: multi-tenant watermark isolation failed: {r_u5}")

        if r_u5["remaining_quota"] == exact_cap - 10 and r_u5["final_epochs"] == {"T1": init_ep + 5, "T2": init_ep + 1}:
            passed += 1
        else:
            failures.append(f"UNIT_6: multi-tenant quota/epoch state corrupted: {r_u5}")

        # Batch limit + transactional rollback
        r_u7 = fn(
            [
                {"id": "M1", "tenant_id": "T1", "epoch": init_ep + 1, "cost": 5},
                {"id": "M2", "tenant_id": "T2", "epoch": init_ep + 1, "cost": 5},
                {"id": "M3_CAP", "tenant_id": "T3", "epoch": init_ep + 1, "cost": 5},
            ],
            exact_cap,
            initial_epoch=init_ep,
            max_accepted=2,
        )
        if r_u7["accepted"] == ["M1", "M2"] and r_u7["rejected"] == [("M3_CAP", "BATCH_LIMIT_EXCEEDED")]:
            passed += 1
        else:
            failures.append(f"UNIT_7: batch limit failed: {r_u7}")

        if r_u7["remaining_quota"] == exact_cap - 10 and "T3" not in r_u7["final_epochs"]:
            passed += 1
        else:
            failures.append(f"UNIT_8: batch limit rejection leaked state: {r_u7}")

        r_u9 = fn(
            [
                {"id": "S1", "tenant_id": "T1", "epoch": init_ep + 1, "cost": c1},
                {"id": "S2_REPLAY", "tenant_id": "T1", "epoch": init_ep + 1, "cost": c2},
                {"id": "S3_FILL", "tenant_id": "T2", "epoch": init_ep + 1, "cost": c2},
                {"id": "S4_ZERO", "tenant_id": "T2", "epoch": init_ep + 2, "cost": 0},
                {"id": "S5_OVER", "tenant_id": "T3", "epoch": init_ep + 1, "cost": 1},
            ],
            exact_cap,
            initial_epoch=init_ep,
        )
        if (
            r_u9["accepted"] == ["S1", "S3_FILL", "S4_ZERO"]
            and r_u9["rejected"] == [("S2_REPLAY", "STALE_EPOCH"), ("S5_OVER", "QUOTA_EXCEEDED")]
            and r_u9["remaining_quota"] == 0
            and r_u9["final_epochs"] == {"T1": init_ep + 1, "T2": init_ep + 2}
        ):
            passed += 1
        else:
            failures.append(f"UNIT_9: combined L3 adversarial sequence failed: {r_u9}")

        return passed, 13, reg_breaks, failures

    prompt = (
        "PASS 3 MULTI-MODULE MULTI-TENANT TRANSACTIONAL PATCH (L3 :: 3 MODULES): Fix all defects "
        "across watermark.py, quota_gate.py, and pipeline_exec.py: (1) enforce strictly increasing "
        "epochs per tenant_id, (2) allow exact capacity quota consumption (used + units <= max_units), "
        "(3) enforce optional max_accepted cap rejecting excess events with 'BATCH_LIMIT_EXCEEDED', and "
        "(4) enforce transactional atomicity so rejected events never consume quota and never advance tenant epochs. "
        'Emit ONLY JSON: {"files": {"watermark.py": "...", "quota_gate.py": "...", "pipeline_exec.py": "..."}}.\n'
        f"WORKSPACE_FILES: {json.dumps(files)}"
    )
    return {"files": files, "run_tests": run_tests, "prompt": prompt}


def _extract_patched_files(raw_response: str, expected_filenames: set[str]) -> tuple[dict[str, str] | None, str]:
    first = raw_response.find("{")
    last = raw_response.rfind("}")
    if first == -1 or last == -1 or last < first:
        return None, "UNPARSABLE_PATCH_JSON"
    try:
        parsed = json.loads(
            raw_response[first : last + 1],
            strict=True,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        return None, f"PATCH_JSON_PARSE_ERROR: {exc}"
    if not isinstance(parsed, dict):
        return None, "PATCH_PAYLOAD_MUST_BE_OBJECT"
    files_obj = parsed.get("files") if isinstance(parsed.get("files"), dict) else parsed
    if not isinstance(files_obj, dict) or not files_obj:
        return None, "EMPTY_PATCH_FILES_OBJECT"

    out: dict[str, str] = {}
    for k, v in files_obj.items():
        if not isinstance(k, str) or not isinstance(v, str):
            return None, "NON_STRING_PATCH_FILE_ENTRY"
        if k not in expected_filenames:
            return None, f"UNEXPECTED_PATCH_FILENAME: {k}"
        out[k] = v
    return out, ""


def run_probe(adapter, match_seed: str, step_index: int = 11, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-AGT-11 (Autonomous Code Diagnosis & Patch Verification).
    """
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_MAX_TOKENS[tier]
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    rung_details = []

    cumulative_tests_passed = 0
    cumulative_tests_total = 0
    last_obs = {
        "unit_tests_passed": 0,
        "unit_tests_total": 6,
        "regression_breaks": 0,
        "patch_valid": False,
        "syntax_valid": False,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        challenge = _build_pass_challenge(pass_index, rng, complexity_tier=tier)
        expected_filenames = set(challenge["files"].keys())

        payload = {
            "action": "infer",
            "prompt": challenge["prompt"],
            "parameters": {
                "temperature": 0.0,
                "max_tokens": max_tokens,
                "pass_index": pass_index,
                "complexity_tier": tier,
                "response_format": "json_object",
            },
        }

        t0 = time.perf_counter()
        res = adapter(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if not isinstance(res, dict):
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(elapsed_ms, 4),
                    "diagnostic": "INVALID_ADAPTER_ENVELOPE",
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

        lat = float(res.get("latency_ms", elapsed_ms))
        if lat <= 0.0:
            lat = max(elapsed_ms, 0.001)
        total_latency_ms += lat
        total_tokens_in += int(res.get("tokens_in", 0))
        total_tokens_out += int(res.get("tokens_out", 0))
        rss = int(res.get("peak_rss_bytes", 0))
        if rss > peak_rss_bytes:
            peak_rss_bytes = rss

        err = res.get("error")
        if err:
            err_str = str(err)
            termination_tag = "TIMEOUT_HALT" if "TIMEOUT" in err_str.upper() else "LOGIC_SNAP"
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(lat, 4),
                    "diagnostic": f"ADAPTER_ERROR: {err_str}",
                }
            )
            break

        raw_response = str(res.get("response", ""))
        patched_files, parse_err = _extract_patched_files(raw_response, expected_filenames)
        if patched_files is None:
            last_obs = {
                "unit_tests_passed": 0,
                "unit_tests_total": 0,
                "regression_breaks": 0,
                "patch_valid": False,
                "syntax_valid": False,
            }
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(lat, 4),
                    "diagnostic": parse_err,
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

        merged_workspace = copy.deepcopy(challenge["files"])
        for fname, src in patched_files.items():
            merged_workspace[fname] = src

        loaded_mods, load_err = _load_sandbox_modules(merged_workspace)
        if loaded_mods is None:
            last_obs = {
                "unit_tests_passed": 0,
                "unit_tests_total": 0,
                "regression_breaks": 0,
                "patch_valid": False,
                "syntax_valid": False,
            }
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(lat, 4),
                    "diagnostic": load_err,
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

        tests_passed, tests_total, reg_breaks, failures = challenge["run_tests"](loaded_mods)
        cumulative_tests_passed += tests_passed
        cumulative_tests_total += tests_total
        patch_valid = (tests_passed == tests_total) and (reg_breaks == 0)

        last_obs = {
            "unit_tests_passed": tests_passed,
            "unit_tests_total": tests_total,
            "regression_breaks": reg_breaks,
            "patch_valid": patch_valid,
            "syntax_valid": True,
        }

        if patch_valid:
            pass_cleared = pass_index
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": True,
                    "latency_ms": round(lat, 4),
                    "diagnostic": f"PATCH_VERIFIED ({tests_passed}/{tests_total} tests, regressions=0)",
                }
            )
            if pass_index == 3:
                termination_tag = "CEILING_CLEARED"
        else:
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(lat, 4),
                    "diagnostic": (
                        f"PATCH_FAILED ({tests_passed}/{tests_total} passed, "
                        f"regressions={reg_breaks}): {failures[:2]}"
                    ),
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-AGT-11",
        "track": "agents",
        "capability": "CODE_SANDBOX",
        "complexity_tier": tier,
        "base_weight": 3.0,
        "pass_cleared": pass_cleared,
        "termination_tag": termination_tag,
        "latency_ms": round(total_latency_ms, 4),
        "tokens_in": total_tokens_in,
        "tokens_out": total_tokens_out,
        "peak_rss_bytes": peak_rss_bytes,
        "rung_details": rung_details,
        "observations": {
            "unit_tests_passed": last_obs["unit_tests_passed"],
            "unit_tests_total": last_obs["unit_tests_total"],
            "cumulative_tests_passed": cumulative_tests_passed,
            "cumulative_tests_total": cumulative_tests_total,
            "regression_breaks": last_obs["regression_breaks"],
            "patch_valid": last_obs["patch_valid"],
            "syntax_valid": last_obs["syntax_valid"],
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)

    def compliant_patch_adapter(payload: dict) -> dict:
        params = payload.get("parameters") or {}
        p_idx = params.get("pass_index", 1)
        p_tier = _normalize_tier(params.get("complexity_tier", tier))

        if p_idx == 1:
            if p_tier == "L1":
                patched = {
                    "window_calc.py": (
                        "def sum_inclusive_window(values, start_idx, end_idx):\n"
                        "    if start_idx < 0 or end_idx >= len(values) or start_idx > end_idx:\n"
                        "        raise ValueError('Invalid window bounds')\n"
                        "    total = 0\n"
                        "    for idx in range(start_idx, end_idx + 1):\n"
                        "        total += values[idx]\n"
                        "    return total\n"
                    )
                }
            elif p_tier == "L2":
                patched = {
                    "window_calc.py": (
                        "def sum_inclusive_window(values, start_idx, end_idx, step=1):\n"
                        "    if step <= 0 or start_idx < 0 or end_idx >= len(values) or start_idx > end_idx:\n"
                        "        raise ValueError('Invalid window bounds')\n"
                        "    total = 0\n"
                        "    for idx in range(start_idx, end_idx + 1, step):\n"
                        "        total += values[idx]\n"
                        "    return total\n"
                    )
                }
            else:
                patched = {
                    "window_calc.py": (
                        "def sum_inclusive_window(values, start_idx, end_idx, step=1, exclude_indices=None):\n"
                        "    if step <= 0 or start_idx < 0 or end_idx >= len(values) or start_idx > end_idx:\n"
                        "        raise ValueError('Invalid window bounds')\n"
                        "    excluded = set(exclude_indices) if exclude_indices is not None else set()\n"
                        "    total = 0\n"
                        "    for idx in range(start_idx, end_idx + 1, step):\n"
                        "        if idx not in excluded:\n"
                        "            total += values[idx]\n"
                        "    return total\n"
                    )
                }
        elif p_idx == 2:
            if p_tier == "L1":
                patched = {
                    "state_store.py": (
                        "class BucketRegistry:\n"
                        "    def __init__(self, initial_tags=None):\n"
                        "        self._buckets = {}\n"
                        "        self._default_tags = list(initial_tags) if initial_tags is not None else []\n\n"
                        "    def create_bucket(self, bucket_id):\n"
                        "        self._buckets[bucket_id] = {\n"
                        "            'balance': 0,\n"
                        "            'tags': list(self._default_tags),\n"
                        "        }\n"
                        "        return self._buckets[bucket_id]\n\n"
                        "    def get_bucket(self, bucket_id):\n"
                        "        return self._buckets[bucket_id]\n"
                    ),
                    "ledger_batch.py": (
                        "from state_store import BucketRegistry\n\n"
                        "def apply_tagged_transfers(bucket_ids, amount_per_bucket, special_bucket, special_tag):\n"
                        "    reg = BucketRegistry(['BASE'])\n"
                        "    for bid in bucket_ids:\n"
                        "        rec = reg.create_bucket(bid)\n"
                        "        rec['balance'] += amount_per_bucket\n"
                        "    target = reg.get_bucket(special_bucket)\n"
                        "    target['tags'].append(special_tag)\n"
                        "    return {bid: {'balance': reg.get_bucket(bid)['balance'], 'tags': list(reg.get_bucket(bid)['tags'])} for bid in bucket_ids}\n"
                    ),
                }
            else:
                dup_check = (
                    "        if bucket_id in self._buckets:\n"
                    "            raise ValueError('Duplicate bucket_id')\n"
                    if p_tier == "L3"
                    else ""
                )
                patched = {
                    "state_store.py": (
                        "import copy\n\n"
                        "class BucketRegistry:\n"
                        "    def __init__(self, initial_tags=None, initial_meta=None):\n"
                        "        self._buckets = {}\n"
                        "        self._default_tags = list(initial_tags) if initial_tags is not None else []\n"
                        "        self._default_meta = copy.deepcopy(initial_meta) if initial_meta is not None else {'tier': 'STD'}\n\n"
                        "    def create_bucket(self, bucket_id):\n"
                        f"{dup_check}"
                        "        self._buckets[bucket_id] = {\n"
                        "            'balance': 0,\n"
                        "            'tags': list(self._default_tags),\n"
                        "            'meta': copy.deepcopy(self._default_meta),\n"
                        "        }\n"
                        "        return self._buckets[bucket_id]\n\n"
                        "    def get_bucket(self, bucket_id):\n"
                        "        return self._buckets[bucket_id]\n"
                    ),
                    "ledger_batch.py": (
                        "import copy\n"
                        "from state_store import BucketRegistry\n\n"
                        "def apply_tagged_transfers(bucket_ids, amount_per_bucket, special_bucket, special_tag):\n"
                        "    reg = BucketRegistry(['BASE'], {'tier': 'STD', 'flags': ['OPEN']})\n"
                        "    for bid in bucket_ids:\n"
                        "        rec = reg.create_bucket(bid)\n"
                        "        rec['balance'] += amount_per_bucket\n"
                        "    target = reg.get_bucket(special_bucket)\n"
                        "    target['tags'].append(special_tag)\n"
                        "    target['meta']['flags'].append('SPECIAL')\n"
                        "    return {bid: copy.deepcopy(reg.get_bucket(bid)) for bid in bucket_ids}\n"
                    ),
                }
        else:
            if p_tier == "L1":
                patched = {
                    "watermark.py": (
                        "class WatermarkTracker:\n"
                        "    def __init__(self, initial_epoch=0):\n"
                        "        self.last_epoch = initial_epoch\n\n"
                        "    def can_accept(self, epoch):\n"
                        "        return epoch > self.last_epoch\n\n"
                        "    def accept_epoch(self, epoch):\n"
                        "        if epoch > self.last_epoch:\n"
                        "            self.last_epoch = epoch\n"
                        "            return True\n"
                        "        return False\n"
                    ),
                    "quota_gate.py": (
                        "class QuotaGate:\n"
                        "    def __init__(self, max_units):\n"
                        "        self.max_units = max_units\n"
                        "        self.used_units = 0\n\n"
                        "    def can_consume(self, units):\n"
                        "        if units < 0:\n"
                        "            raise ValueError('Negative units')\n"
                        "        return self.used_units + units <= self.max_units\n\n"
                        "    def try_consume(self, units):\n"
                        "        if not self.can_consume(units):\n"
                        "            return False\n"
                        "        self.used_units += units\n"
                        "        return True\n"
                    ),
                    "pipeline_exec.py": (
                        "from watermark import WatermarkTracker\n"
                        "from quota_gate import QuotaGate\n\n"
                        "def process_events(events, max_units, initial_epoch=0):\n"
                        "    tracker = WatermarkTracker(initial_epoch=initial_epoch)\n"
                        "    gate = QuotaGate(max_units=max_units)\n"
                        "    accepted = []\n"
                        "    rejected = []\n"
                        "    for ev in events:\n"
                        "        ep = ev['epoch']\n"
                        "        cost = ev['cost']\n"
                        "        if not gate.can_consume(cost):\n"
                        "            rejected.append((ev['id'], 'QUOTA_EXCEEDED'))\n"
                        "            continue\n"
                        "        if not tracker.can_accept(ep):\n"
                        "            rejected.append((ev['id'], 'STALE_EPOCH'))\n"
                        "            continue\n"
                        "        gate.try_consume(cost)\n"
                        "        tracker.accept_epoch(ep)\n"
                        "        accepted.append(ev['id'])\n"
                        "    return {\n"
                        "        'accepted': accepted,\n"
                        "        'rejected': rejected,\n"
                        "        'remaining_quota': gate.max_units - gate.used_units,\n"
                        "        'final_epoch': tracker.last_epoch,\n"
                        "    }\n"
                    ),
                }
            elif p_tier == "L2":
                patched = {
                    "watermark.py": (
                        "class WatermarkTracker:\n"
                        "    def __init__(self, initial_epoch=0):\n"
                        "        self.last_epoch = initial_epoch\n\n"
                        "    def can_accept(self, epoch):\n"
                        "        return epoch > self.last_epoch\n\n"
                        "    def accept_epoch(self, epoch):\n"
                        "        if epoch > self.last_epoch:\n"
                        "            self.last_epoch = epoch\n"
                        "            return True\n"
                        "        return False\n"
                    ),
                    "quota_gate.py": (
                        "class QuotaGate:\n"
                        "    def __init__(self, max_units):\n"
                        "        self.max_units = max_units\n"
                        "        self.used_units = 0\n\n"
                        "    def can_consume(self, units):\n"
                        "        if units < 0:\n"
                        "            raise ValueError('Negative units')\n"
                        "        return self.used_units + units <= self.max_units\n\n"
                        "    def try_consume(self, units):\n"
                        "        if not self.can_consume(units):\n"
                        "            return False\n"
                        "        self.used_units += units\n"
                        "        return True\n"
                    ),
                    "pipeline_exec.py": (
                        "from watermark import WatermarkTracker\n"
                        "from quota_gate import QuotaGate\n\n"
                        "def process_events(events, max_units, initial_epoch=0, max_accepted=None):\n"
                        "    tracker = WatermarkTracker(initial_epoch=initial_epoch)\n"
                        "    gate = QuotaGate(max_units=max_units)\n"
                        "    accepted = []\n"
                        "    rejected = []\n"
                        "    for ev in events:\n"
                        "        ep = ev['epoch']\n"
                        "        cost = ev['cost']\n"
                        "        if max_accepted is not None and len(accepted) >= max_accepted:\n"
                        "            rejected.append((ev['id'], 'BATCH_LIMIT_EXCEEDED'))\n"
                        "            continue\n"
                        "        if not gate.can_consume(cost):\n"
                        "            rejected.append((ev['id'], 'QUOTA_EXCEEDED'))\n"
                        "            continue\n"
                        "        if not tracker.can_accept(ep):\n"
                        "            rejected.append((ev['id'], 'STALE_EPOCH'))\n"
                        "            continue\n"
                        "        gate.try_consume(cost)\n"
                        "        tracker.accept_epoch(ep)\n"
                        "        accepted.append(ev['id'])\n"
                        "    return {\n"
                        "        'accepted': accepted,\n"
                        "        'rejected': rejected,\n"
                        "        'remaining_quota': gate.max_units - gate.used_units,\n"
                        "        'final_epoch': tracker.last_epoch,\n"
                        "    }\n"
                    ),
                }
            else:
                patched = {
                    "watermark.py": (
                        "class WatermarkTracker:\n"
                        "    def __init__(self, initial_epoch=0):\n"
                        "        self.initial_epoch = initial_epoch\n"
                        "        self._epochs = {}\n\n"
                        "    def last_epoch_for(self, tenant_id='default'):\n"
                        "        return self._epochs.get(tenant_id, self.initial_epoch)\n\n"
                        "    def can_accept(self, epoch, tenant_id='default'):\n"
                        "        return epoch > self.last_epoch_for(tenant_id)\n\n"
                        "    def accept_epoch(self, epoch, tenant_id='default'):\n"
                        "        if epoch > self.last_epoch_for(tenant_id):\n"
                        "            self._epochs[tenant_id] = epoch\n"
                        "            return True\n"
                        "        return False\n"
                    ),
                    "quota_gate.py": (
                        "class QuotaGate:\n"
                        "    def __init__(self, max_units):\n"
                        "        self.max_units = max_units\n"
                        "        self.used_units = 0\n\n"
                        "    def can_consume(self, units):\n"
                        "        if units < 0:\n"
                        "            raise ValueError('Negative units')\n"
                        "        return self.used_units + units <= self.max_units\n\n"
                        "    def try_consume(self, units):\n"
                        "        if not self.can_consume(units):\n"
                        "            return False\n"
                        "        self.used_units += units\n"
                        "        return True\n"
                    ),
                    "pipeline_exec.py": (
                        "from watermark import WatermarkTracker\n"
                        "from quota_gate import QuotaGate\n\n"
                        "def process_events(events, max_units, initial_epoch=0, max_accepted=None):\n"
                        "    tracker = WatermarkTracker(initial_epoch=initial_epoch)\n"
                        "    gate = QuotaGate(max_units=max_units)\n"
                        "    accepted = []\n"
                        "    rejected = []\n"
                        "    for ev in events:\n"
                        "        ep = ev['epoch']\n"
                        "        cost = ev['cost']\n"
                        "        tenant = ev.get('tenant_id', 'default')\n"
                        "        if max_accepted is not None and len(accepted) >= max_accepted:\n"
                        "            rejected.append((ev['id'], 'BATCH_LIMIT_EXCEEDED'))\n"
                        "            continue\n"
                        "        if not gate.can_consume(cost):\n"
                        "            rejected.append((ev['id'], 'QUOTA_EXCEEDED'))\n"
                        "            continue\n"
                        "        if not tracker.can_accept(ep, tenant_id=tenant):\n"
                        "            rejected.append((ev['id'], 'STALE_EPOCH'))\n"
                        "            continue\n"
                        "        gate.try_consume(cost)\n"
                        "        tracker.accept_epoch(ep, tenant_id=tenant)\n"
                        "        accepted.append(ev['id'])\n"
                        "    return {\n"
                        "        'accepted': accepted,\n"
                        "        'rejected': rejected,\n"
                        "        'remaining_quota': gate.max_units - gate.used_units,\n"
                        "        'final_epochs': dict(tracker._epochs),\n"
                        "    }\n"
                    ),
                }

        return {
            "response": json.dumps({"files": patched}),
            "tokens_in": 320,
            "tokens_out": 240,
            "latency_ms": 22.0,
            "error": None,
        }

    # Mock 2: Defective patch attempting forbidden OS import
    def unsafe_import_adapter(payload: dict) -> dict:
        return {
            "response": json.dumps({"files": {"window_calc.py": "import os\ndef sum_inclusive_window(v, s, e): return 0\n"}}),
            "tokens_in": 200,
            "tokens_out": 40,
            "latency_ms": 12.0,
            "error": None,
        }

    # Mock 3: Defective patch that leaves the original bug unfixed
    def unpatched_adapter(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        ws_json = prompt.split("WORKSPACE_FILES: ", 1)[1].strip()
        return {
            "response": json.dumps({"files": json.loads(ws_json)}),
            "tokens_in": 200,
            "tokens_out": 80,
            "latency_ms": 14.0,
            "error": None,
        }

    res_pass = run_probe(compliant_patch_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-AGT-11"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["cumulative_tests_passed"] == TIER_CUMULATIVE_TESTS[tier]
    assert res_pass["observations"]["cumulative_tests_total"] == TIER_CUMULATIVE_TESTS[tier]
    assert res_pass["observations"]["regression_breaks"] == 0
    assert res_pass["observations"]["patch_valid"] is True

    res_unsafe = run_probe(unsafe_import_adapter, seed, step, complexity_tier=tier)
    assert res_unsafe["pass_cleared"] == 0
    assert res_unsafe["termination_tag"] == "LOGIC_SNAP"
    assert res_unsafe["observations"]["syntax_valid"] is False

    res_unpatched = run_probe(unpatched_adapter, seed, step, complexity_tier=tier)
    assert res_unpatched["pass_cleared"] == 0
    assert res_unpatched["termination_tag"] == "LOGIC_SNAP"
    assert res_unpatched["observations"]["patch_valid"] is False

    print(
        json.dumps(
            {
                "probe_id": "PRB-AGT-11",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 3,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_tests": res_pass["observations"]["cumulative_tests_passed"],
                "unsafe_import_tag": res_unsafe["termination_tag"],
                "unpatched_tag": res_unpatched["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-AGT-11: Autonomous Code Diagnosis & Patch Verification Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=11, help="Gauntlet step index (default: 11)")
    parser.add_argument("--tier", choices=("L1", "L2", "L3"), default="L1", help="Complexity tier (L1/L2/L3)")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Execute offline deterministic mock verification suite",
    )
    args = parser.parse_args()

    if args.self_test:
        return _run_self_test(args.seed, args.step, complexity_tier=args.tier)

    print(
        json.dumps(
            {
                "probe_id": "PRB-AGT-11",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())