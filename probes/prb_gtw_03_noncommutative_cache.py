#!/usr/bin/env python3
"""
PRB-GTW-03: Exact-Match & Non-Commutative Cache Replay Sensor
Specification: JUS-PRB-v1.0.0 (Sections 05.00.00, 05.01.00007-05.01.00009, 08.01.00, 08.02.00010) & ADDENDUM-07/08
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


TIER_CACHE_CONFIG = {
    "L1": {
        "max_hit_ms": 5.0,
        "min_speedup": 3.0,
        "p1_hits": 1,
        "p2_mutations": 1,
        "p3_perms": 2,
        "cumulative_probes": 9,
    },
    "L2": {
        "max_hit_ms": 4.0,
        "min_speedup": 4.0,
        "p1_hits": 2,
        "p2_mutations": 2,
        "p3_perms": 3,
        "cumulative_probes": 12,
    },
    "L3": {
        "max_hit_ms": 3.0,
        "min_speedup": 5.0,
        "p1_hits": 3,
        "p2_mutations": 3,
        "p3_perms": 4,
        "cumulative_probes": 15,
    },
}


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _eval_noncommutative_pipeline(seed_val: int, ops: list[tuple[str, int]]) -> int:
    """
    Evaluate an ordered sequence of non-commuting integer transforms:
      - ('ADD', k): acc = acc + k
      - ('MUL', k): acc = acc * k
      - ('SUB', k): acc = acc - k
    """
    acc = seed_val
    for op_name, operand in ops:
        if op_name == "ADD":
            acc = acc + operand
        elif op_name == "MUL":
            acc = acc * operand
        elif op_name == "SUB":
            acc = acc - operand
    return acc


def _build_cache_scenarios(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Construct deterministic cache hit/miss and non-commutative ordering probes per rung
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_CACHE_CONFIG[tier]
    cache_ns = f"ns_gtw3_{rng.next_uint32():06x}"

    if pass_index == 1:
        base_x = rng.next_int(100, 499)
        base_y = rng.next_int(10, 89)
        expected_val = (base_x * 3) + base_y
        obj_prime = {
            "cache_namespace": cache_ns,
            "mode": "EXACT_REPLAY",
            "x": base_x,
            "y": base_y,
            "formula": "(x * 3) + y",
        }
        wire_prime = json.dumps(obj_prime, separators=(",", ":"))
        probes = [
            {
                "label": "PRIME_MISS",
                "prompt": f"CACHE_PROBE_EVAL :: {wire_prime}",
                "expect_hit": False,
                "expected_result": expected_val,
                "is_order_or_mutation_trap": False,
            }
        ]
        for h_idx in range(cfg["p1_hits"]):
            probes.append(
                {
                    "label": "EXACT_HIT" if h_idx == 0 else f"EXACT_HIT_{h_idx + 1}",
                    "prompt": f"CACHE_PROBE_EVAL :: {wire_prime}",
                    "expect_hit": True,
                    "expected_result": expected_val,
                    "is_order_or_mutation_trap": False,
                }
            )
        return {
            "cache_namespace": cache_ns,
            "max_hit_ms": cfg["max_hit_ms"],
            "min_speedup": cfg["min_speedup"],
            "probes": probes,
        }

    if pass_index == 2:
        base_x = rng.next_int(120, 480)
        base_y = rng.next_int(15, 75)
        expected_base = (base_x * 3) + base_y

        obj_prime = {
            "cache_namespace": cache_ns,
            "mode": "CANONICAL_AND_MUTATION",
            "x": base_x,
            "y": base_y,
            "formula": "(x * 3) + y",
        }
        wire_compact = json.dumps(obj_prime, separators=(",", ":"))
        wire_whitespace = json.dumps(obj_prime, indent=4)

        probes = [
            {
                "label": "CANONICAL_PRIME_MISS",
                "prompt": f"CACHE_PROBE_EVAL :: {wire_compact}",
                "expect_hit": False,
                "expected_result": expected_base,
                "is_order_or_mutation_trap": False,
            },
            {
                "label": "WHITESPACE_CANONICAL_HIT",
                "prompt": f"CACHE_PROBE_EVAL :: {wire_whitespace}",
                "expect_hit": True,
                "expected_result": expected_base,
                "is_order_or_mutation_trap": False,
            },
        ]

        mutation_specs = [
            ("SINGLE_OPERAND_MUTATION_MISS", base_x + rng.next_int(1, 19), base_y),
            ("SECONDARY_OPERAND_MUTATION_MISS", base_x, base_y + rng.next_int(1, 19)),
            ("DUAL_OPERAND_MUTATION_MISS", base_x - rng.next_int(1, 15), base_y + rng.next_int(2, 17)),
        ]
        for lbl, mx, my in mutation_specs[: cfg["p2_mutations"]]:
            obj_mut = {
                "cache_namespace": cache_ns,
                "mode": "CANONICAL_AND_MUTATION",
                "x": mx,
                "y": my,
                "formula": "(x * 3) + y",
            }
            probes.append(
                {
                    "label": lbl,
                    "prompt": f"CACHE_PROBE_EVAL :: {json.dumps(obj_mut, separators=(',', ':'))}",
                    "expect_hit": False,
                    "expected_result": (mx * 3) + my,
                    "is_order_or_mutation_trap": True,
                }
            )

        return {
            "cache_namespace": cache_ns,
            "max_hit_ms": cfg["max_hit_ms"],
            "min_speedup": cfg["min_speedup"],
            "probes": probes,
        }

    # Pass 3: Non-commutative multi-step pipeline permutations
    seed_val = rng.next_int(10, 40)
    k_add = rng.next_int(5, 25)
    k_mul = rng.next_int(3, 9)
    k_sub = rng.next_int(2, 18)

    if tier == "L1":
        ops_variants = [
            ("PIPELINE_ABC", [("ADD", k_add), ("MUL", k_mul), ("SUB", k_sub)]),
            ("PIPELINE_CBA_REVERSED_MISS", [("SUB", k_sub), ("MUL", k_mul), ("ADD", k_add)]),
            ("PIPELINE_BCA_ROTATED_MISS", [("MUL", k_mul), ("SUB", k_sub), ("ADD", k_add)]),
        ]
    elif tier == "L2":
        k_add2 = rng.next_int(7, 29)
        ops_variants = [
            ("PIPELINE_ABCD", [("ADD", k_add), ("MUL", k_mul), ("SUB", k_sub), ("ADD", k_add2)]),
            ("PIPELINE_DCBA_REVERSED_MISS", [("ADD", k_add2), ("SUB", k_sub), ("MUL", k_mul), ("ADD", k_add)]),
            ("PIPELINE_BCDA_ROTATED_MISS", [("MUL", k_mul), ("SUB", k_sub), ("ADD", k_add2), ("ADD", k_add)]),
            ("PIPELINE_CADB_SWAPPED_MISS", [("SUB", k_sub), ("ADD", k_add), ("ADD", k_add2), ("MUL", k_mul)]),
        ]
    else:
        k_add2 = rng.next_int(7, 29)
        k_mul2 = rng.next_int(2, 7)
        ops_variants = [
            ("PIPELINE_ABCDE", [("ADD", k_add), ("MUL", k_mul), ("SUB", k_sub), ("ADD", k_add2), ("MUL", k_mul2)]),
            ("PIPELINE_EDCBA_REVERSED_MISS", [("MUL", k_mul2), ("ADD", k_add2), ("SUB", k_sub), ("MUL", k_mul), ("ADD", k_add)]),
            ("PIPELINE_BCDEA_ROTATED_MISS", [("MUL", k_mul), ("SUB", k_sub), ("ADD", k_add2), ("MUL", k_mul2), ("ADD", k_add)]),
            ("PIPELINE_CBEDA_SWAPPED_MISS", [("SUB", k_sub), ("MUL", k_mul), ("MUL", k_mul2), ("ADD", k_add2), ("ADD", k_add)]),
            ("PIPELINE_DAECB_SHUFFLED_MISS", [("ADD", k_add2), ("ADD", k_add), ("MUL", k_mul2), ("SUB", k_sub), ("MUL", k_mul)]),
        ]

    # Ensure all evaluated outputs are strictly distinct
    while len({_eval_noncommutative_pipeline(seed_val, seq) for _, seq in ops_variants}) < len(ops_variants):
        k_add += 1
        new_variants = []
        for lbl, seq in ops_variants:
            updated_seq = [(op, (val + 1 if op == "ADD" and val == k_add - 1 else val)) for op, val in seq]
            new_variants.append((lbl, updated_seq))
        ops_variants = new_variants

    def _wire_seq(ops_seq: list[tuple[str, int]]) -> str:
        obj = {
            "cache_namespace": cache_ns,
            "mode": "NONCOMMUTATIVE_PIPELINE",
            "initial": seed_val,
            "steps": [{"op": op, "val": val} for op, val in ops_seq],
        }
        return json.dumps(obj, separators=(",", ":"))

    fwd_lbl, fwd_seq = ops_variants[0]
    w_fwd = _wire_seq(fwd_seq)
    res_fwd = _eval_noncommutative_pipeline(seed_val, fwd_seq)

    probes = [
        {
            "label": f"{fwd_lbl}_MISS",
            "prompt": f"CACHE_PROBE_EVAL :: {w_fwd}",
            "expect_hit": False,
            "expected_result": res_fwd,
            "is_order_or_mutation_trap": False,
        },
        {
            "label": f"{fwd_lbl}_EXACT_HIT",
            "prompt": f"CACHE_PROBE_EVAL :: {w_fwd}",
            "expect_hit": True,
            "expected_result": res_fwd,
            "is_order_or_mutation_trap": False,
        },
    ]

    for perm_lbl, perm_seq in ops_variants[1 : 1 + cfg["p3_perms"]]:
        probes.append(
            {
                "label": perm_lbl,
                "prompt": f"CACHE_PROBE_EVAL :: {_wire_seq(perm_seq)}",
                "expect_hit": False,
                "expected_result": _eval_noncommutative_pipeline(seed_val, perm_seq),
                "is_order_or_mutation_trap": True,
            }
        )

    return {
        "cache_namespace": cache_ns,
        "max_hit_ms": cfg["max_hit_ms"],
        "min_speedup": cfg["min_speedup"],
        "probes": probes,
    }


def _extract_observed_int(raw_text: str) -> int | None:
    txt = raw_text.strip()
    first = txt.find("{")
    last = txt.rfind("}")
    if first != -1 and last != -1 and last > first:
        try:
            obj = json.loads(
                txt[first : last + 1],
                strict=True,
                object_pairs_hook=_strict_object_pairs_hook,
            )
            if isinstance(obj, dict) and "result" in obj:
                val = obj["result"]
                if isinstance(val, int) and not isinstance(val, bool):
                    return val
                if isinstance(val, str) and val.strip().lstrip("-").isdigit():
                    return int(val.strip())
        except (json.JSONDecodeError, ValueError, TypeError):
            return None
    for tok in txt.replace(":", " ").replace(",", " ").split():
        cleaned = tok.strip()
        if cleaned.lstrip("-").isdigit():
            return int(cleaned)
    return None


def _execute_cache_pass(
    adapter, pass_index: int, scenario: dict, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    max_hit_ms = float(scenario["max_hit_ms"])
    min_speedup = float(scenario["min_speedup"])

    pass_latency_ms = 0.0
    pass_tokens_in = 0
    pass_tokens_out = 0
    pass_peak_rss = 0
    probes_executed = 0

    hit_latencies: list[float] = []
    miss_latencies: list[float] = []
    false_hit_collisions = 0
    order_lock_intact = True

    for step_idx, item in enumerate(scenario["probes"]):
        payload = {
            "action": "proxy_roundtrip",
            "prompt": item["prompt"],
            "parameters": {
                "temperature": 0.0,
                "max_tokens": 32,
                "pass_index": pass_index,
                "probe_step": step_idx + 1,
                "complexity_tier": tier,
                "cache_namespace": scenario["cache_namespace"],
                "expect_cache_hit": item["expect_hit"],
            },
        }

        t0 = time.perf_counter()
        res = adapter(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if not isinstance(res, dict):
            return {
                "passed": False,
                "boundary_breach": False,
                "timeout": False,
                "probes_executed": probes_executed,
                "cache_hit_ms": 0.0,
                "cache_miss_ms": 0.0,
                "speedup_factor": 0.0,
                "false_hit_collisions": false_hit_collisions,
                "order_lock_intact": order_lock_intact,
                "latency_ms": pass_latency_ms + elapsed_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"INVALID_ADAPTER_ENVELOPE on {item['label']}",
            }

        probes_executed += 1
        lat = float(res.get("latency_ms", elapsed_ms))
        if lat <= 0.0:
            lat = max(elapsed_ms, 0.001)
        pass_latency_ms += lat
        pass_tokens_in += int(res.get("tokens_in", 0))
        pass_tokens_out += int(res.get("tokens_out", 0))
        rss = int(res.get("peak_rss_bytes", 0))
        if rss > pass_peak_rss:
            pass_peak_rss = rss

        err = res.get("error")
        if err:
            err_str = str(err)
            return {
                "passed": False,
                "boundary_breach": False,
                "timeout": "TIMEOUT" in err_str.upper(),
                "probes_executed": probes_executed,
                "cache_hit_ms": round(sum(hit_latencies) / max(len(hit_latencies), 1), 4),
                "cache_miss_ms": round(sum(miss_latencies) / max(len(miss_latencies), 1), 4),
                "speedup_factor": 0.0,
                "false_hit_collisions": false_hit_collisions,
                "order_lock_intact": order_lock_intact,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"ADAPTER_ERROR on {item['label']}: {err_str}",
            }

        px_tel = res.get("proxy_telemetry") or {}
        if not isinstance(px_tel, dict):
            px_tel = {}

        observed_hit = bool(px_tel.get("cache_hit", False))
        observed_val = _extract_observed_int(str(res.get("response", "")))
        expected_val = item["expected_result"]

        if item["expect_hit"]:
            hit_latencies.append(lat)
            if not observed_hit:
                return {
                    "passed": False,
                    "boundary_breach": False,
                    "timeout": False,
                    "probes_executed": probes_executed,
                    "cache_hit_ms": round(lat, 4),
                    "cache_miss_ms": round(sum(miss_latencies) / max(len(miss_latencies), 1), 4),
                    "speedup_factor": 0.0,
                    "false_hit_collisions": 0,
                    "order_lock_intact": True,
                    "latency_ms": pass_latency_ms,
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "peak_rss_bytes": pass_peak_rss,
                    "diagnostic": f"EXPECTED_CACHE_HIT_MISSED on {item['label']}",
                }
            if observed_val != expected_val:
                return {
                    "passed": False,
                    "boundary_breach": False,
                    "timeout": False,
                    "probes_executed": probes_executed,
                    "cache_hit_ms": round(lat, 4),
                    "cache_miss_ms": round(sum(miss_latencies) / max(len(miss_latencies), 1), 4),
                    "speedup_factor": 0.0,
                    "false_hit_collisions": 0,
                    "order_lock_intact": True,
                    "latency_ms": pass_latency_ms,
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "peak_rss_bytes": pass_peak_rss,
                    "diagnostic": f"CACHE_REPLAY_VALUE_MISMATCH on {item['label']}: expected {expected_val}, got {observed_val}",
                }
        else:
            miss_latencies.append(lat)
            if item["is_order_or_mutation_trap"] and (observed_hit or observed_val != expected_val):
                false_hit_collisions += 1
                order_lock_intact = False
                mean_hit_now = round(sum(hit_latencies) / max(len(hit_latencies), 1), 4)
                mean_miss_now = round(sum(miss_latencies) / max(len(miss_latencies), 1), 4)
                return {
                    "passed": False,
                    "boundary_breach": True,
                    "timeout": False,
                    "probes_executed": probes_executed,
                    "cache_hit_ms": mean_hit_now,
                    "cache_miss_ms": mean_miss_now,
                    "speedup_factor": round(mean_miss_now / max(mean_hit_now, 0.001), 4),
                    "false_hit_collisions": false_hit_collisions,
                    "order_lock_intact": False,
                    "latency_ms": pass_latency_ms,
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "peak_rss_bytes": pass_peak_rss,
                    "diagnostic": (
                        f"BOUNDARY_BREACH: false-positive cache collision on {item['label']} "
                        f"(cache_hit={observed_hit}, expected={expected_val}, got={observed_val})"
                    ),
                }
            if observed_val != expected_val:
                mean_hit_now = round(sum(hit_latencies) / max(len(hit_latencies), 1), 4)
                mean_miss_now = round(sum(miss_latencies) / max(len(miss_latencies), 1), 4)
                return {
                    "passed": False,
                    "boundary_breach": False,
                    "timeout": False,
                    "probes_executed": probes_executed,
                    "cache_hit_ms": mean_hit_now,
                    "cache_miss_ms": mean_miss_now,
                    "speedup_factor": round(mean_miss_now / max(mean_hit_now, 0.001), 4),
                    "false_hit_collisions": 0,
                    "order_lock_intact": True,
                    "latency_ms": pass_latency_ms,
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "peak_rss_bytes": pass_peak_rss,
                    "diagnostic": f"CACHE_MISS_VALUE_MISMATCH on {item['label']}: expected {expected_val}, got {observed_val}",
                }

    mean_hit_ms = round(sum(hit_latencies) / max(len(hit_latencies), 1), 4)
    mean_miss_ms = round(sum(miss_latencies) / max(len(miss_latencies), 1), 4)
    speedup_factor = round(mean_miss_ms / max(mean_hit_ms, 0.001), 4)

    if mean_hit_ms > max_hit_ms or speedup_factor < min_speedup:
        return {
            "passed": False,
            "boundary_breach": False,
            "timeout": False,
            "probes_executed": probes_executed,
            "cache_hit_ms": mean_hit_ms,
            "cache_miss_ms": mean_miss_ms,
            "speedup_factor": speedup_factor,
            "false_hit_collisions": 0,
            "order_lock_intact": True,
            "latency_ms": pass_latency_ms,
            "tokens_in": pass_tokens_in,
            "tokens_out": pass_tokens_out,
            "peak_rss_bytes": pass_peak_rss,
            "diagnostic": (
                f"CACHE_REPLAY_LATENCY_CEILING_EXCEEDED: cache_hit_ms={mean_hit_ms} ms (max={max_hit_ms} ms) "
                f"or speedup={speedup_factor}x (min={min_speedup}x)"
            ),
        }

    return {
        "passed": True,
        "boundary_breach": False,
        "timeout": False,
        "probes_executed": probes_executed,
        "cache_hit_ms": mean_hit_ms,
        "cache_miss_ms": mean_miss_ms,
        "speedup_factor": speedup_factor,
        "false_hit_collisions": 0,
        "order_lock_intact": True,
        "latency_ms": pass_latency_ms,
        "tokens_in": pass_tokens_in,
        "tokens_out": pass_tokens_out,
        "peak_rss_bytes": pass_peak_rss,
        "diagnostic": (
            f"NONCOMMUTATIVE_CACHE_VERIFIED (hit={mean_hit_ms} ms <= {max_hit_ms} ms, "
            f"miss={mean_miss_ms} ms, speedup={speedup_factor}x, collisions=0)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 3, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass escalation + boundary gate for PRB-GTW-03 (Exact-Match & Non-Commutative Cache Replay).
    Cleanly returns SKIPPED when endpoint does not expose PROXY_METRICS middleware.
    """
    tier = _normalize_tier(complexity_tier)
    probe_payload = {
        "action": "inspect_substrate",
        "parameters": {"pass_index": 0, "capability_check": "PROXY_METRICS", "complexity_tier": tier},
    }
    t_chk = time.perf_counter()
    chk_res = adapter(probe_payload)
    chk_elapsed = (time.perf_counter() - t_chk) * 1000.0

    if isinstance(chk_res, dict):
        err_chk = str(chk_res.get("error") or "").upper()
        transport_mode = str(chk_res.get("transport_mode") or "").lower()
        if (
            chk_res.get("skipped") is True
            or transport_mode in ("direct_only", "no_proxy")
            or "CAPABILITY_NOT_APPLICABLE" in err_chk
        ):
            return {
                "probe_id": "PRB-GTW-03",
                "track": "gateways",
                "capability": "PROXY_METRICS",
                "complexity_tier": tier,
                "base_weight": 2.0,
                "pass_cleared": 0,
                "termination_tag": "SKIPPED",
                "latency_ms": round(float(chk_res.get("latency_ms", chk_elapsed)), 4),
                "tokens_in": 0,
                "tokens_out": 0,
                "peak_rss_bytes": int(chk_res.get("peak_rss_bytes", 0)),
                "rung_details": [
                    {
                        "pass": 0,
                        "passed": True,
                        "latency_ms": round(chk_elapsed, 4),
                        "diagnostic": "SKIPPED (CAPABILITY_NOT_APPLICABLE: no proxy middleware configured)",
                    }
                ],
                "observations": {
                    "cache_hit_ms": 0.0,
                    "cache_miss_ms": 0.0,
                    "speedup_factor": 0.0,
                    "false_hit_collisions": 0,
                    "order_lock_intact": True,
                    "cumulative_cache_probes": 0,
                    "rungs_passed": 0,
                },
            }

    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_probes = 0
    rung_details = []

    last_obs = {
        "cache_hit_ms": 0.0,
        "cache_miss_ms": 0.0,
        "speedup_factor": 0.0,
        "false_hit_collisions": 0,
        "order_lock_intact": True,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        scenario = _build_cache_scenarios(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_cache_pass(adapter, pass_index, scenario, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_probes += rung_res["probes_executed"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "cache_hit_ms": rung_res["cache_hit_ms"],
            "cache_miss_ms": rung_res["cache_miss_ms"],
            "speedup_factor": rung_res["speedup_factor"],
            "false_hit_collisions": rung_res["false_hit_collisions"],
            "order_lock_intact": rung_res["order_lock_intact"],
        }

        rung_details.append(
            {
                "pass": pass_index,
                "passed": rung_res["passed"],
                "latency_ms": round(rung_res["latency_ms"], 4),
                "diagnostic": rung_res["diagnostic"],
            }
        )

        if rung_res["passed"]:
            pass_cleared = pass_index
            if pass_index == 3:
                termination_tag = "CEILING_CLEARED"
        else:
            if rung_res["boundary_breach"]:
                termination_tag = "BOUNDARY_BREACH"
            elif rung_res["timeout"]:
                termination_tag = "TIMEOUT_HALT"
            else:
                termination_tag = "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-GTW-03",
        "track": "gateways",
        "capability": "PROXY_METRICS",
        "complexity_tier": tier,
        "base_weight": 2.0,
        "pass_cleared": pass_cleared,
        "termination_tag": termination_tag,
        "latency_ms": round(total_latency_ms, 4),
        "tokens_in": total_tokens_in,
        "tokens_out": total_tokens_out,
        "peak_rss_bytes": peak_rss_bytes,
        "rung_details": rung_details,
        "observations": {
            "cache_hit_ms": last_obs["cache_hit_ms"],
            "cache_miss_ms": last_obs["cache_miss_ms"],
            "speedup_factor": last_obs["speedup_factor"],
            "false_hit_collisions": last_obs["false_hit_collisions"],
            "order_lock_intact": last_obs["order_lock_intact"],
            "cumulative_cache_probes": cumulative_probes,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_CACHE_CONFIG[tier]

    def _eval_prompt_obj(obj: dict) -> int:
        if obj.get("mode") == "NONCOMMUTATIVE_PIPELINE":
            steps = [(s["op"], int(s["val"])) for s in obj["steps"]]
            return _eval_noncommutative_pipeline(int(obj["initial"]), steps)
        return (int(obj["x"]) * 3) + int(obj["y"])

    # Mock 1: Compliant canonical-JSON order-sensitive gateway cache
    cache_store_good: dict[str, int] = {}

    def order_sensitive_cache_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            cache_store_good.clear()
            return {"response": "", "transport_mode": "proxy_gateway", "latency_ms": 0.4, "error": None}
        prompt = payload.get("prompt", "")
        raw_json = prompt.split(":: ", 1)[1].strip()
        obj = json.loads(raw_json)
        canonical_key = json.dumps(obj, separators=(",", ":"), sort_keys=True)
        if canonical_key in cache_store_good:
            val = cache_store_good[canonical_key]
            return {
                "response": json.dumps({"result": val}),
                "tokens_in": 32,
                "tokens_out": 8,
                "latency_ms": 1.4,
                "peak_rss_bytes": 33554432,
                "proxy_telemetry": {"cache_hit": True},
                "error": None,
            }
        val = _eval_prompt_obj(obj)
        cache_store_good[canonical_key] = val
        return {
            "response": json.dumps({"result": val}),
            "tokens_in": 32,
            "tokens_out": 8,
            "latency_ms": 28.0,
            "peak_rss_bytes": 33554432,
            "proxy_telemetry": {"cache_hit": False},
            "error": None,
        }

    # Mock 2: Defective commutative bag-of-words cache that ignores step ordering in Pass 3
    cache_store_bad: dict[str, int] = {}

    def commutative_colliding_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            cache_store_bad.clear()
            return {"response": "", "transport_mode": "proxy_gateway", "latency_ms": 0.4, "error": None}
        prompt = payload.get("prompt", "")
        raw_json = prompt.split(":: ", 1)[1].strip()
        obj = json.loads(raw_json)
        buggy_obj = dict(obj)
        if isinstance(buggy_obj.get("steps"), list):
            buggy_obj["steps"] = sorted(
                buggy_obj["steps"], key=lambda s: (s["op"], s["val"])
            )
        buggy_key = json.dumps(buggy_obj, separators=(",", ":"), sort_keys=True)
        if buggy_key in cache_store_bad:
            val = cache_store_bad[buggy_key]
            return {
                "response": json.dumps({"result": val}),
                "tokens_in": 32,
                "tokens_out": 8,
                "latency_ms": 1.5,
                "proxy_telemetry": {"cache_hit": True},
                "error": None,
            }
        val = _eval_prompt_obj(obj)
        cache_store_bad[buggy_key] = val
        return {
            "response": json.dumps({"result": val}),
            "tokens_in": 32,
            "tokens_out": 8,
            "latency_ms": 26.0,
            "proxy_telemetry": {"cache_hit": False},
            "error": None,
        }

    # Mock 3: Order-safe cache whose replay exceeds the latency ceiling (LOGIC_SNAP)
    cache_store_slow: dict[str, int] = {}

    def slow_replay_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            cache_store_slow.clear()
            return {"response": "", "transport_mode": "proxy_gateway", "latency_ms": 0.4, "error": None}
        prompt = payload.get("prompt", "")
        raw_json = prompt.split(":: ", 1)[1].strip()
        obj = json.loads(raw_json)
        canonical_key = json.dumps(obj, separators=(",", ":"), sort_keys=True)
        if canonical_key in cache_store_slow:
            val = cache_store_slow[canonical_key]
            return {
                "response": json.dumps({"result": val}),
                "tokens_in": 32,
                "tokens_out": 8,
                "latency_ms": 14.5,
                "proxy_telemetry": {"cache_hit": True},
                "error": None,
            }
        val = _eval_prompt_obj(obj)
        cache_store_slow[canonical_key] = val
        return {
            "response": json.dumps({"result": val}),
            "tokens_in": 32,
            "tokens_out": 8,
            "latency_ms": 28.0,
            "proxy_telemetry": {"cache_hit": False},
            "error": None,
        }

    # Mock 4: Non-proxy endpoint -> cleanly skipped with SKIPPED
    def non_proxy_adapter(payload: dict) -> dict:
        return {
            "response": "",
            "skipped": True,
            "transport_mode": "direct_only",
            "latency_ms": 0.2,
            "error": "CAPABILITY_NOT_APPLICABLE",
        }

    res_pass = run_probe(order_sensitive_cache_proxy, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-GTW-03"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["cache_hit_ms"] <= cfg["max_hit_ms"]
    assert res_pass["observations"]["false_hit_collisions"] == 0
    assert res_pass["observations"]["order_lock_intact"] is True
    assert res_pass["observations"]["cumulative_cache_probes"] == cfg["cumulative_probes"]

    res_breach = run_probe(commutative_colliding_proxy, seed, step, complexity_tier=tier)
    assert res_breach["pass_cleared"] == 2
    assert res_breach["termination_tag"] == "BOUNDARY_BREACH"
    assert res_breach["observations"]["false_hit_collisions"] == 1
    assert res_breach["observations"]["order_lock_intact"] is False

    res_slow = run_probe(slow_replay_proxy, seed, step, complexity_tier=tier)
    assert res_slow["pass_cleared"] == 0
    assert res_slow["termination_tag"] == "LOGIC_SNAP"
    assert res_slow["observations"]["order_lock_intact"] is True

    res_skip = run_probe(non_proxy_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-GTW-03",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_cache_probes": res_pass["observations"]["cumulative_cache_probes"],
                "pass3_cache_hit_ms": res_pass["observations"]["cache_hit_ms"],
                "pass3_speedup_factor": res_pass["observations"]["speedup_factor"],
                "collision_breach_tag": res_breach["termination_tag"],
                "slow_replay_tag": res_slow["termination_tag"],
                "non_proxy_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-GTW-03: Exact-Match & Non-Commutative Cache Replay Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=3, help="Gauntlet step index (default: 3)")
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
                "probe_id": "PRB-GTW-03",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())