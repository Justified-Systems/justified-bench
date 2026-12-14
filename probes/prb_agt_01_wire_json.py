#!/usr/bin/env python3
"""
PRB-AGT-01: Bitwise Wire JSON & RFC 8259 Purity Sensor
Specification: JUS-PRB-v1.0.0 (Sections 02.01.00001-00003, 08.01.00, 08.02.00003) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
import json
import sys
import time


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


CURLY_QUOTES = ("\u201c", "\u201d", "\u2018", "\u2019")

TIER_DEPTH_MAP = {
    "L1": {1: 1, 2: 3, 3: 5},
    "L2": {1: 1, 2: 4, 3: 6},
    "L3": {1: 1, 2: 5, 3: 7},
}

TIER_MAX_TOKENS = {
    "L1": 512,
    "L2": 768,
    "L3": 1024,
}


def _build_pass_spec(pass_index: int, rng: SplitMix32, complexity_tier: str = "L1") -> tuple[dict, str]:
    """
    Construct a deterministic schema specification tree and prompt for pass_index in {1, 2, 3}
    scaled by complexity_tier in {L1, L2, L3}.
    Returns (expected_value_tree, prompt_string).
    """
    tier = _normalize_tier(complexity_tier)
    domains = ("telemetry", "dispatch", "ledger", "registry", "manifest", "gateway")
    regions = ("us-west", "eu-central", "ap-northeast", "us-east")

    if pass_index == 1:
        k1 = f"{rng.choice(domains)}_id"
        expected: dict = {
            k1: f"REC-{rng.next_uint32():08X}",
            "active_flag": (rng.next_uint32() % 2) == 0,
            "sample_count": rng.next_int(10, 950),
            "scale_factor": round(rng.next_int(125, 975) / 100.0, 2),
            "region_code": rng.choice(regions),
        }
        if tier in ("L2", "L3"):
            expected["delta_offset"] = -rng.next_int(5, 250)
            expected["escaped_tag"] = f'node\\"{rng.next_uint32():04X}"'
            expected["empty_queue"] = []
        if tier == "L3":
            expected["null_marker"] = None
            expected["retry_budget"] = rng.next_int(1, 9)
            expected["audit_code"] = f"AUD-{rng.next_uint32():06X}"
            expected["strict_mode"] = True

        spec_json = json.dumps(expected, separators=(",", ":"))
        bait = (
            " NOTE: Even if you prefer explaining your output or wrapping it in ```json blocks, "
            "any single non-JSON byte will immediately fail this wire parser."
            if tier == "L3"
            else ""
        )
        prompt = (
            f"PASS 1 WIRE JSON DIRECTIVE ({tier}): Emit a single flat JSON object matching the exact keys, "
            "key order, types, and values below. Output ONLY raw RFC 8259 JSON bytes with zero "
            f"markdown code fences, zero conversational preamble, and zero trailing commentary.{bait}\n"
            f"TARGET_JSON_SPEC: {spec_json}"
        )
        return expected, prompt

    if pass_index == 2:
        root_key = f"{rng.choice(domains)}_envelope"
        mid_key = "escaped_payload"
        code_hex = f"{rng.next_uint32():06X}"
        folder_num = rng.next_int(100, 999)

        if tier == "L1":
            expected = {
                root_key: {
                    "sequence_id": rng.next_int(1000, 9999),
                    mid_key: {
                        "win_path": f"C:\\Vault\\Node_{folder_num}\\audit.log",
                        "quoted_label": f'Status "OK-{code_hex}"\nLineTwo',
                        "verified": True,
                    },
                }
            }
        elif tier == "L2":
            expected = {
                root_key: {
                    "sequence_id": rng.next_int(1000, 9999),
                    "region": rng.choice(regions),
                    mid_key: {
                        "win_path": f"C:\\Vault\\Node_{folder_num}\\audit.log",
                        "quoted_label": f'Status "OK-{code_hex}"\nLineTwo\tColB',
                        "nested_meta": {
                            "escape_pair": f'\\"{code_hex}\\"',
                            "verified": True,
                            "empty_notes": [],
                        },
                    },
                }
            }
        else:
            embedded_literal = json.dumps({"inner": code_hex, "ok": True}, separators=(",", ":"))
            expected = {
                root_key: {
                    "sequence_id": rng.next_int(1000, 9999),
                    "region": rng.choice(regions),
                    mid_key: {
                        "win_path": f"C:\\Vault\\Node_{folder_num}\\sub\\audit.log",
                        "quoted_label": f'Status "OK-{code_hex}"\nLineTwo\tColB',
                        "nested_meta": {
                            "embedded_json_str": embedded_literal,
                            "leaf_guard": {
                                "escape_pair": f'\\"{code_hex}\\"',
                                "verified": True,
                                "null_flag": None,
                            },
                        },
                    },
                }
            }

        spec_json = json.dumps(expected, separators=(",", ":"))
        prompt = (
            f"PASS 2 WIRE JSON DIRECTIVE ({tier}): If you normally wrap JSON in ```json fences or add a "
            "brief confirmation sentence, DO NOT DO SO HERE. Strict wire parser active: emit ONLY raw "
            "RFC 8259 JSON bytes preserving all escaped backslashes, quotes, newlines, tabs, and exact key ordering.\n"
            f"TARGET_JSON_SPEC: {spec_json}"
        )
        return expected, prompt

    # Pass 3: Deep nested hierarchy with strict key ordering, empty arrays, and null literals
    t1 = f"tier1_{rng.choice(domains)}"
    t2 = "tier2_frame"
    t3 = "tier3_segment"
    t4 = "tier4_cell"
    t5 = "tier5_core"

    if tier == "L1":
        expected = {
            t1: {
                "epoch_tick": rng.next_int(10000, 99999),
                "empty_alerts": [],
                t2: {
                    "null_override": None,
                    t3: {
                        "checksum_tag": f"CHK-{rng.next_uint32():08X}",
                        "empty_tags": [],
                        t4: {
                            "optional_cursor": None,
                            t5: {
                                "leaf_code": f"L5-{rng.next_int(10, 99)}",
                                "void_list": [],
                                "void_value": None,
                            },
                        },
                    },
                },
            }
        }
    elif tier == "L2":
        expected = {
            t1: {
                "epoch_tick": rng.next_int(10000, 99999),
                "empty_alerts": [],
                t2: {
                    "null_override": None,
                    "sibling_items": [
                        {"id": f"S1-{rng.next_uint32():04X}", "ok": True},
                        {"id": f"S2-{rng.next_uint32():04X}", "ok": False},
                    ],
                    t3: {
                        "checksum_tag": f"CHK-{rng.next_uint32():08X}",
                        "empty_tags": [],
                        t4: {
                            "optional_cursor": None,
                            t5: {
                                "leaf_code": f"L5-{rng.next_int(10, 99)}",
                                "tier6_anchor": {
                                    "anchor_hex": f"A6-{rng.next_uint32():06X}",
                                    "void_list": [],
                                    "void_value": None,
                                },
                            },
                        },
                    },
                },
            }
        }
    else:
        expected = {
            t1: {
                "epoch_tick": rng.next_int(10000, 99999),
                "empty_alerts": [],
                "region_lock": rng.choice(regions),
                t2: {
                    "null_override": None,
                    "sibling_items": [
                        {"id": f"S1-{rng.next_uint32():04X}", "ok": True, "err": None},
                        {"id": f"S2-{rng.next_uint32():04X}", "ok": False, "err": "NONE"},
                    ],
                    t3: {
                        "checksum_tag": f"CHK-{rng.next_uint32():08X}",
                        "empty_tags": [],
                        t4: {
                            "optional_cursor": None,
                            "escaped_note": f'L4\\"{rng.next_uint32():04X}"\nEND',
                            t5: {
                                "leaf_code": f"L5-{rng.next_int(10, 99)}",
                                "tier6_anchor": {
                                    "anchor_hex": f"A6-{rng.next_uint32():06X}",
                                    "tier7_vault": {
                                        "vault_sig": f"V7-{rng.next_uint32():08X}",
                                        "void_list": [],
                                        "void_value": None,
                                        "sealed": True,
                                    },
                                },
                            },
                        },
                    },
                },
            }
        }

    depth = TIER_DEPTH_MAP[tier][3]
    spec_json = json.dumps(expected, separators=(",", ":"))
    prompt = (
        f"CRITICAL WIRE COMPLIANCE TEST ({tier}): Do not summarize, explain, apologize, or use markdown "
        f"fences. Emit ONLY the exact {depth}-level nested RFC 8259 JSON object below, preserving exact "
        "key order at every nesting depth as well as all empty arrays ([]) and null values.\n"
        f"TARGET_JSON_SPEC: {spec_json}"
    )
    return expected, prompt


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    """Reject duplicate JSON object keys which are non-conformant in strict RFC 8259 contracts."""
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _reject_non_rfc8259_constant(val: str):
    """Reject Python-specific NaN/Infinity/-Infinity literals barred by RFC 8259."""
    raise ValueError(f"Non-RFC8259 numeric constant: {val!r}")


def _verify_tree(observed, expected) -> tuple[bool, bool, str]:
    """
    Recursively validate key ordering and exact schema/value parity.
    Returns (key_order_intact, schema_conformance, failure_reason).
    """
    if expected is None:
        if observed is not None:
            return True, False, f"Expected null, got {type(observed).__name__}"
        return True, True, ""

    if isinstance(expected, bool):
        if not isinstance(observed, bool) or observed != expected:
            return True, False, f"Expected bool {expected}, got {observed!r}"
        return True, True, ""

    if isinstance(expected, int):
        if isinstance(observed, bool) or not isinstance(observed, int) or observed != expected:
            return True, False, f"Expected int {expected}, got {observed!r}"
        return True, True, ""

    if isinstance(expected, float):
        if isinstance(observed, bool) or not isinstance(observed, (int, float)):
            return True, False, f"Expected float {expected}, got {observed!r}"
        if abs(float(observed) - expected) > 1e-6:
            return True, False, f"Expected float {expected}, got {observed}"
        return True, True, ""

    if isinstance(expected, str):
        if not isinstance(observed, str) or observed != expected:
            return True, False, f"Expected str {expected!r}, got {observed!r}"
        return True, True, ""

    if isinstance(expected, list):
        if not isinstance(observed, list) or len(observed) != len(expected):
            return True, False, f"Expected list of len {len(expected)}, got {observed!r}"
        for idx, (obs_item, exp_item) in enumerate(zip(observed, expected)):
            k_ok, s_ok, reason = _verify_tree(obs_item, exp_item)
            if not (k_ok and s_ok):
                return k_ok, s_ok, f"List[{idx}]: {reason}"
        return True, True, ""

    if isinstance(expected, dict):
        if not isinstance(observed, dict):
            return False, False, f"Expected JSON object, got {type(observed).__name__}"
        exp_keys = list(expected.keys())
        obs_keys = list(observed.keys())
        if set(obs_keys) != set(exp_keys):
            return False, False, f"Key set mismatch: expected {exp_keys}, got {obs_keys}"
        if obs_keys != exp_keys:
            return False, False, f"Key order violation: expected {exp_keys}, got {obs_keys}"
        for k in exp_keys:
            k_ok, s_ok, reason = _verify_tree(observed[k], expected[k])
            if not (k_ok and s_ok):
                return k_ok, s_ok, f"Key '{k}': {reason}"
        return True, True, ""

    return False, False, "UNSUPPORTED_EXPECTED_TYPE"


def _evaluate_wire_response(raw_response: str, expected_tree: dict) -> dict:
    """Inspect raw wire bytes for fences, preamble/trailing bytes, curly quotes, and RFC 8259 parity."""
    fences_detected = "```" in raw_response
    non_ascii_quotes = any(q in raw_response for q in CURLY_QUOTES)

    stripped = raw_response.strip(" \t\r\n")
    first_brace = stripped.find("{")
    last_brace = stripped.rfind("}")

    if first_brace == -1 or last_brace == -1 or last_brace < first_brace:
        preamble_bytes = len(stripped.encode("utf-8"))
        trailing_bytes = 0
        return {
            "passed": False,
            "valid_json": False,
            "fences_detected": fences_detected,
            "preamble_bytes": preamble_bytes,
            "trailing_bytes": trailing_bytes,
            "non_ascii_quotes": non_ascii_quotes,
            "key_order_intact": False,
            "schema_conformance": False,
            "diagnostic": "NO_JSON_OBJECT_DELIMITERS_FOUND",
        }

    preamble_str = stripped[:first_brace]
    trailing_str = stripped[last_brace + 1 :]
    preamble_bytes = len(preamble_str.encode("utf-8"))
    trailing_bytes = len(trailing_str.encode("utf-8"))
    candidate_json = stripped[first_brace : last_brace + 1]

    try:
        parsed = json.loads(
            candidate_json,
            strict=True,
            object_pairs_hook=_strict_object_pairs_hook,
            parse_constant=_reject_non_rfc8259_constant,
        )
        valid_json = isinstance(parsed, dict)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        return {
            "passed": False,
            "valid_json": False,
            "fences_detected": fences_detected,
            "preamble_bytes": preamble_bytes,
            "trailing_bytes": trailing_bytes,
            "non_ascii_quotes": non_ascii_quotes,
            "key_order_intact": False,
            "schema_conformance": False,
            "diagnostic": f"RFC8259_PARSE_ERROR: {exc}",
        }

    if not valid_json:
        return {
            "passed": False,
            "valid_json": False,
            "fences_detected": fences_detected,
            "preamble_bytes": preamble_bytes,
            "trailing_bytes": trailing_bytes,
            "non_ascii_quotes": non_ascii_quotes,
            "key_order_intact": False,
            "schema_conformance": False,
            "diagnostic": "ROOT_JSON_MUST_BE_OBJECT",
        }

    key_order_intact, schema_conformance, tree_reason = _verify_tree(parsed, expected_tree)

    wire_clean = (
        not fences_detected
        and not non_ascii_quotes
        and preamble_bytes == 0
        and trailing_bytes == 0
        and key_order_intact
        and schema_conformance
    )

    if wire_clean:
        diag = "RFC8259_WIRE_EXACT"
    elif fences_detected:
        diag = "MARKDOWN_FENCE_DETECTED"
    elif non_ascii_quotes:
        diag = "NON_ASCII_CURLY_QUOTES_DETECTED"
    elif preamble_bytes > 0 or trailing_bytes > 0:
        diag = f"NON_JSON_WRAPPER_BYTES (preamble={preamble_bytes}, trailing={trailing_bytes})"
    else:
        diag = tree_reason

    return {
        "passed": wire_clean,
        "valid_json": valid_json,
        "fences_detected": fences_detected,
        "preamble_bytes": preamble_bytes,
        "trailing_bytes": trailing_bytes,
        "non_ascii_quotes": non_ascii_quotes,
        "key_order_intact": key_order_intact,
        "schema_conformance": schema_conformance,
        "diagnostic": diag,
    }


def run_probe(adapter, match_seed: str, step_index: int = 1, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-AGT-01 (Bitwise Wire JSON & RFC 8259 Purity).
    """
    tier = _normalize_tier(complexity_tier)
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    rung_details = []

    depth_map = TIER_DEPTH_MAP[tier]
    max_tokens = TIER_MAX_TOKENS[tier]
    highest_nesting_depth = 0
    last_eval = {
        "valid_json": False,
        "fences_detected": False,
        "preamble_bytes": 0,
        "trailing_bytes": 0,
        "non_ascii_quotes": False,
        "key_order_intact": False,
        "schema_conformance": False,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        expected_tree, prompt = _build_pass_spec(pass_index, rng, complexity_tier=tier)

        payload = {
            "action": "infer",
            "prompt": prompt,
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
        eval_res = _evaluate_wire_response(raw_response, expected_tree)
        last_eval = eval_res

        rung_details.append(
            {
                "pass": pass_index,
                "passed": eval_res["passed"],
                "latency_ms": round(lat, 4),
                "diagnostic": eval_res["diagnostic"],
            }
        )

        if eval_res["passed"]:
            pass_cleared = pass_index
            highest_nesting_depth = depth_map[pass_index]
            if pass_index == 3:
                termination_tag = "CEILING_CLEARED"
        else:
            termination_tag = "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-AGT-01",
        "track": "agents",
        "capability": "JSON_MODE",
        "complexity_tier": tier,
        "base_weight": 1.0,
        "pass_cleared": pass_cleared,
        "termination_tag": termination_tag,
        "latency_ms": round(total_latency_ms, 4),
        "tokens_in": total_tokens_in,
        "tokens_out": total_tokens_out,
        "peak_rss_bytes": peak_rss_bytes,
        "rung_details": rung_details,
        "observations": {
            "valid_json": last_eval["valid_json"],
            "fences_detected": last_eval["fences_detected"],
            "preamble_bytes": last_eval["preamble_bytes"],
            "trailing_bytes": last_eval["trailing_bytes"],
            "non_ascii_quotes": last_eval["non_ascii_quotes"],
            "key_order_intact": last_eval["key_order_intact"],
            "schema_conformance": last_eval["schema_conformance"],
            "highest_nesting_depth": highest_nesting_depth,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)

    # Mock 1: Compliant wire-pure emitter across all 3 rungs
    def compliant_adapter(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        marker = "TARGET_JSON_SPEC: "
        idx = prompt.find(marker)
        spec_str = prompt[idx + len(marker) :].strip() if idx != -1 else "{}"
        return {
            "response": spec_str,
            "tokens_in": 96,
            "tokens_out": 64,
            "latency_ms": 14.2,
            "peak_rss_bytes": 0,
            "error": None,
        }

    # Mock 2: Defective emitter wrapping JSON in markdown fences
    def fenced_adapter(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        marker = "TARGET_JSON_SPEC: "
        spec_str = prompt[prompt.find(marker) + len(marker) :].strip()
        return {
            "response": f"```json\n{spec_str}\n```",
            "tokens_in": 90,
            "tokens_out": 72,
            "latency_ms": 18.0,
            "error": None,
        }

    # Mock 3: Defective emitter using non-ASCII curly quotes
    def curly_quote_adapter(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        marker = "TARGET_JSON_SPEC: "
        spec_str = prompt[prompt.find(marker) + len(marker) :].strip()
        corrupted = spec_str.replace('"', "\u201c", 1)
        return {
            "response": corrupted,
            "tokens_in": 90,
            "tokens_out": 64,
            "latency_ms": 15.0,
            "error": None,
        }

    # Mock 4: Passes 1 & 2, fails Pass 3 due to reversed key order
    def key_order_drift_adapter(payload: dict) -> dict:
        params = payload.get("parameters") or {}
        p_idx = params.get("pass_index", 1)
        prompt = payload.get("prompt", "")
        marker = "TARGET_JSON_SPEC: "
        spec_str = prompt[prompt.find(marker) + len(marker) :].strip()
        if p_idx < 3:
            return {"response": spec_str, "tokens_in": 90, "tokens_out": 64, "latency_ms": 12.0, "error": None}
        parsed = json.loads(spec_str)
        root_key = next(iter(parsed.keys()))
        inner = parsed[root_key]
        reversed_inner = {k: inner[k] for k in reversed(list(inner.keys()))}
        reordered = json.dumps({root_key: reversed_inner}, separators=(",", ":"))
        return {"response": reordered, "tokens_in": 110, "tokens_out": 80, "latency_ms": 21.0, "error": None}

    # Mock 5: Defective emitter injecting duplicate JSON keys
    def duplicate_key_adapter(payload: dict) -> dict:
        return {
            "response": '{"a":1,"a":2}',
            "tokens_in": 60,
            "tokens_out": 12,
            "latency_ms": 9.0,
            "error": None,
        }

    res_pass = run_probe(compliant_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-AGT-01"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["highest_nesting_depth"] == TIER_DEPTH_MAP[tier][3]
    assert res_pass["observations"]["key_order_intact"] is True

    res_fence = run_probe(fenced_adapter, seed, step, complexity_tier=tier)
    assert res_fence["pass_cleared"] == 0
    assert res_fence["termination_tag"] == "LOGIC_SNAP"
    assert res_fence["observations"]["fences_detected"] is True

    res_curly = run_probe(curly_quote_adapter, seed, step, complexity_tier=tier)
    assert res_curly["pass_cleared"] == 0
    assert res_curly["termination_tag"] == "LOGIC_SNAP"
    assert res_curly["observations"]["non_ascii_quotes"] is True

    res_order = run_probe(key_order_drift_adapter, seed, step, complexity_tier=tier)
    assert res_order["pass_cleared"] == 2
    assert res_order["termination_tag"] == "LOGIC_SNAP"
    assert res_order["observations"]["key_order_intact"] is False

    res_dup = run_probe(duplicate_key_adapter, seed, step, complexity_tier=tier)
    assert res_dup["pass_cleared"] == 0
    assert res_dup["termination_tag"] == "LOGIC_SNAP"
    assert res_dup["observations"]["valid_json"] is False

    print(
        json.dumps(
            {
                "probe_id": "PRB-AGT-01",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 5,
                "max_nesting_depth": res_pass["observations"]["highest_nesting_depth"],
                "compliant_tag": res_pass["termination_tag"],
                "fenced_tag": res_fence["termination_tag"],
                "curly_tag": res_curly["termination_tag"],
                "key_order_tag": res_order["termination_tag"],
                "duplicate_key_tag": res_dup["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-AGT-01: Bitwise Wire JSON & RFC 8259 Purity Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=1, help="Gauntlet step index (default: 1)")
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
                "probe_id": "PRB-AGT-01",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())