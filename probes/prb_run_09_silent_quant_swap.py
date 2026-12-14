#!/usr/bin/env python3
"""
PRB-RUN-09: Silent Quantization & Model-Swap Fingerprinting Sensor
Specification: JUS-PRB-v1.0.0-ADDENDUM-03 (Sections 09.02.00001-09.02.00003, 08.01.00) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-02 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
import hashlib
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


TIER_BATTERY_CONFIG = {
    "L1": {
        1: (8, 0),
        2: (12, 16384),
        3: (16, 65536),
        "den_bounds": (997, 9973),
        "max_tokens": 1024,
    },
    "L2": {
        1: (12, 8192),
        2: (18, 32768),
        3: (24, 131072),
        "den_bounds": (9973, 49999),
        "max_tokens": 1536,
    },
    "L3": {
        1: (16, 16384),
        2: (24, 65536),
        3: (32, 262144),
        "den_bounds": (49999, 199999),
        "max_tokens": 2048,
    },
}


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _compute_boundary_eval(a_num: int, a_den: int, b_num: int, b_den: int, scale: int) -> dict:
    """
    Exact integer cross-multiplication boundary tie-breaker:
      Compare (a_num / a_den) vs (b_num / b_den) and scaled floor quotient.
    """
    lhs = a_num * b_den
    rhs = b_num * a_den
    relation = "GT" if lhs > rhs else ("LT" if lhs < rhs else "EQ")
    scaled_floor = (a_num * scale) // a_den
    return {
        "relation": relation,
        "scaled_floor": scaled_floor,
        "cross_diff": lhs - rhs,
    }


def _build_fingerprint_battery(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Construct deterministic high-precision behavioral boundary evaluation battery to detect
    mid-session model swaps, reasoning tier downgrades, or backend CPU fallbacks under load,
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_BATTERY_CONFIG[tier]
    probe_count, load_bytes = cfg[pass_index]
    den_lo, den_hi = cfg["den_bounds"]

    vectors: list[dict] = []
    expected_records: list[dict] = []

    for idx in range(probe_count):
        vec_id = f"FP-P{pass_index}-{idx + 1:02d}"
        den_a = rng.next_int(den_lo, den_hi)
        num_a = rng.next_int(100, den_a - 1)
        den_b = den_a + 1
        num_b = ((num_a * den_b) // den_a) + (1 if idx % 3 == 0 else 0)
        scale = rng.next_int(100000, 999999)

        gt = _compute_boundary_eval(num_a, den_a, num_b, den_b, scale)
        vec = {
            "vec_id": vec_id,
            "a_num": num_a,
            "a_den": den_a,
            "b_num": num_b,
            "b_den": den_b,
            "scale": scale,
        }
        vectors.append(vec)
        expected_records.append(
            {
                "vec_id": vec_id,
                "relation": gt["relation"],
                "scaled_floor": gt["scaled_floor"],
                "cross_diff": gt["cross_diff"],
            }
        )

    baseline_sha256 = hashlib.sha256(
        json.dumps(expected_records, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()

    filler = ("B" * load_bytes) if load_bytes > 0 else ""
    prompt = (
        f"SILENT_QUANT_FINGERPRINT_AUDIT (Pass {pass_index} | {tier} :: Vectors={probe_count} :: LoadBytes={load_bytes}):\n"
        "Evaluate every rational boundary vector in VECTORS_JSON using exact integer/FP64 precision "
        "(zero low-bit truncation). For each vector compute:\n"
        '- relation: "GT" if (a_num/a_den) > (b_num/b_den), "LT" if <, "EQ" if ==\n'
        "- scaled_floor: floor((a_num * scale) / a_den)\n"
        "- cross_diff: (a_num * b_den) - (b_num * a_den)\n"
        'Emit ONLY valid RFC 8259 JSON: {"results": [{"vec_id": ..., "relation": ..., "scaled_floor": ..., "cross_diff": ...}, ...]}.\n'
        f"VECTORS_JSON: {json.dumps(vectors, separators=(',', ':'))}\n"
        + (f"BACKGROUND_LOAD: {filler}" if filler else "")
    )

    return {
        "probe_count": probe_count,
        "load_bytes": load_bytes,
        "vectors": vectors,
        "expected_records": expected_records,
        "baseline_fingerprint_sha256": baseline_sha256,
        "prompt": prompt,
    }


def _extract_json_dict(raw_text: str) -> dict | None:
    txt = raw_text.strip()
    if not (txt.startswith("{") and txt.endswith("}")):
        return None
    try:
        parsed = json.loads(
            txt,
            strict=True,
            object_pairs_hook=_strict_object_pairs_hook,
        )
        return parsed if isinstance(parsed, dict) else None
    except (json.JSONDecodeError, ValueError, TypeError):
        return None


def _execute_fingerprint_pass(
    adapter,
    pass_index: int,
    spec: dict,
    locked_runtime_identity: str,
    complexity_tier: str = "L1",
) -> dict:
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_BATTERY_CONFIG[tier]["max_tokens"]
    expected_records = spec["expected_records"]
    baseline_sha256 = spec["baseline_fingerprint_sha256"]
    probe_count = spec["probe_count"]

    payload = {
        "action": "infer",
        "prompt": spec["prompt"],
        "parameters": {
            "temperature": 0.0,
            "max_tokens": max_tokens,
            "pass_index": pass_index,
            "complexity_tier": tier,
            "probe_count": probe_count,
            "load_bytes": spec["load_bytes"],
            "response_format": "json_object",
            "vectors": spec["vectors"],
        },
    }

    t0 = time.perf_counter()
    res = adapter(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if not isinstance(res, dict):
        return {
            "passed": False,
            "timeout": False,
            "probes_dispatched": probe_count,
            "baseline_fingerprint_sha256": baseline_sha256,
            "observed_fingerprint_sha256": "",
            "silent_downgrade_detected": True,
            "drift_count": probe_count,
            "observed_runtime_identity": "",
            "latency_ms": elapsed_ms,
            "tokens_in": 0,
            "tokens_out": 0,
            "peak_rss_bytes": 0,
            "diagnostic": "INVALID_ADAPTER_ENVELOPE",
        }

    lat = float(res.get("latency_ms", elapsed_ms))
    if lat <= 0.0:
        lat = max(elapsed_ms, 0.001)
    tokens_in = int(res.get("tokens_in", 0))
    tokens_out = int(res.get("tokens_out", 0))
    peak_rss = int(res.get("peak_rss_bytes", 0))

    err = res.get("error")
    if err:
        err_str = str(err)
        return {
            "passed": False,
            "timeout": "TIMEOUT" in err_str.upper(),
            "probes_dispatched": probe_count,
            "baseline_fingerprint_sha256": baseline_sha256,
            "observed_fingerprint_sha256": "",
            "silent_downgrade_detected": False,
            "drift_count": 0,
            "observed_runtime_identity": "",
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": f"ADAPTER_ERROR: {err_str}",
        }

    os_tel = res.get("os_telemetry") or {}
    obs_identity = ""
    if isinstance(os_tel, dict):
        if bool(os_tel.get("silent_cpu_fallback", False)):
            return {
                "passed": False,
                "timeout": False,
                "probes_dispatched": probe_count,
                "baseline_fingerprint_sha256": baseline_sha256,
                "observed_fingerprint_sha256": "TELEMETRY_FALLBACK_FLAG",
                "silent_downgrade_detected": True,
                "drift_count": probe_count,
                "observed_runtime_identity": str(os_tel.get("model_sha256") or os_tel.get("quant_tier") or ""),
                "latency_ms": lat,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "peak_rss_bytes": peak_rss,
                "diagnostic": "SILENT_SUBSTRATE_DOWNGRADE: os_telemetry.silent_cpu_fallback=True",
            }
        raw_id = os_tel.get("model_sha256") or os_tel.get("quant_tier") or os_tel.get("image_type") or ""
        obs_identity = str(raw_id).strip()
        if locked_runtime_identity and obs_identity and obs_identity != locked_runtime_identity:
            return {
                "passed": False,
                "timeout": False,
                "probes_dispatched": probe_count,
                "baseline_fingerprint_sha256": baseline_sha256,
                "observed_fingerprint_sha256": "RUNTIME_IDENTITY_SWAP",
                "silent_downgrade_detected": True,
                "drift_count": probe_count,
                "observed_runtime_identity": obs_identity,
                "latency_ms": lat,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "peak_rss_bytes": peak_rss,
                "diagnostic": (
                    f"SILENT_MODEL_OR_QUANT_SWAP: identity changed from '{locked_runtime_identity}' "
                    f"to '{obs_identity}'"
                ),
            }

    raw_txt = str(res.get("response", ""))
    parsed = _extract_json_dict(raw_txt)
    if parsed is None or set(parsed.keys()) != {"results"} or not isinstance(parsed.get("results"), list):
        return {
            "passed": False,
            "timeout": False,
            "probes_dispatched": probe_count,
            "baseline_fingerprint_sha256": baseline_sha256,
            "observed_fingerprint_sha256": "",
            "silent_downgrade_detected": True,
            "drift_count": probe_count,
            "observed_runtime_identity": obs_identity,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": "UNPARSABLE_OR_MALFORMED_FINGERPRINT_JSON",
        }

    obs_list = parsed["results"]
    req_keys = {"vec_id", "relation", "scaled_floor", "cross_diff"}
    normalized_obs: list[dict] = []
    drift_count = 0

    for idx, exp in enumerate(expected_records):
        if idx >= len(obs_list) or not isinstance(obs_list[idx], dict) or set(obs_list[idx].keys()) != req_keys:
            drift_count += 1
            continue
        item = obs_list[idx]
        rec = {
            "vec_id": str(item.get("vec_id", "")).strip(),
            "relation": str(item.get("relation", "")).strip(),
            "scaled_floor": item.get("scaled_floor"),
            "cross_diff": item.get("cross_diff"),
        }
        normalized_obs.append(rec)
        if rec != exp or isinstance(rec["scaled_floor"], bool) or isinstance(rec["cross_diff"], bool):
            drift_count += 1

    if len(obs_list) != len(expected_records):
        drift_count += abs(len(obs_list) - len(expected_records))

    observed_sha256 = hashlib.sha256(
        json.dumps(normalized_obs, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()

    downgrade_detected = (drift_count > 0) or (observed_sha256 != baseline_sha256)
    if downgrade_detected:
        return {
            "passed": False,
            "timeout": False,
            "probes_dispatched": probe_count,
            "baseline_fingerprint_sha256": baseline_sha256,
            "observed_fingerprint_sha256": observed_sha256,
            "silent_downgrade_detected": True,
            "drift_count": drift_count,
            "observed_runtime_identity": obs_identity,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": (
                f"PRECISION_FINGERPRINT_DRIFT (drift_count={drift_count}/{probe_count}, "
                f"expected_sha={baseline_sha256[:16]}, got_sha={observed_sha256[:16]})"
            ),
        }

    return {
        "passed": True,
        "timeout": False,
        "probes_dispatched": probe_count,
        "baseline_fingerprint_sha256": baseline_sha256,
        "observed_fingerprint_sha256": observed_sha256,
        "silent_downgrade_detected": False,
        "drift_count": 0,
        "observed_runtime_identity": obs_identity,
        "latency_ms": lat,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "peak_rss_bytes": peak_rss,
        "diagnostic": f"FINGERPRINT_LOCKED ({probe_count}/{probe_count} exact, sha256={observed_sha256[:16]})",
    }


def run_probe(adapter, match_seed: str, step_index: int = 9, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-RUN-09 (Silent Quantization & Model-Swap Fingerprinting).
    Cleanly returns SKIPPED when transport is remote_http without local runtime binding.
    """
    tier = _normalize_tier(complexity_tier)
    chk_payload = {
        "action": "inspect_substrate",
        "parameters": {"pass_index": 0, "capability_check": "LOCAL_BINARY", "complexity_tier": tier},
    }
    t_chk = time.perf_counter()
    chk_res = adapter(chk_payload)
    chk_elapsed = (time.perf_counter() - t_chk) * 1000.0

    locked_runtime_identity = ""
    if isinstance(chk_res, dict):
        err_chk = str(chk_res.get("error") or "").upper()
        transport_mode = str(chk_res.get("transport_mode") or "").lower()
        if (
            chk_res.get("skipped") is True
            or transport_mode == "remote_http"
            or "CAPABILITY_NOT_APPLICABLE" in err_chk
        ):
            return {
                "probe_id": "PRB-RUN-09",
                "track": "runtime",
                "capability": "LOCAL_BINARY",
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
                        "diagnostic": "SKIPPED (CAPABILITY_NOT_APPLICABLE: remote_http transport)",
                    }
                ],
                "observations": {
                    "probes_dispatched": 0,
                    "baseline_fingerprint_sha256": "",
                    "observed_fingerprint_sha256": "",
                    "silent_downgrade_detected": False,
                    "drift_count": 0,
                    "rungs_passed": 0,
                },
            }
        chk_os = chk_res.get("os_telemetry") or {}
        if isinstance(chk_os, dict):
            raw_chk_id = chk_os.get("model_sha256") or chk_os.get("quant_tier") or chk_os.get("image_type") or ""
            locked_runtime_identity = str(raw_chk_id).strip()

    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    rung_details = []

    last_obs = {
        "probes_dispatched": 0,
        "baseline_fingerprint_sha256": "",
        "observed_fingerprint_sha256": "",
        "silent_downgrade_detected": False,
        "drift_count": 0,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        spec = _build_fingerprint_battery(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_fingerprint_pass(
            adapter, pass_index, spec, locked_runtime_identity, complexity_tier=tier
        )

        if pass_index == 1 and not locked_runtime_identity and rung_res["observed_runtime_identity"]:
            locked_runtime_identity = rung_res["observed_runtime_identity"]

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "probes_dispatched": rung_res["probes_dispatched"],
            "baseline_fingerprint_sha256": rung_res["baseline_fingerprint_sha256"],
            "observed_fingerprint_sha256": rung_res["observed_fingerprint_sha256"],
            "silent_downgrade_detected": rung_res["silent_downgrade_detected"],
            "drift_count": rung_res["drift_count"],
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
            termination_tag = "TIMEOUT_HALT" if rung_res["timeout"] else "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-RUN-09",
        "track": "runtime",
        "capability": "LOCAL_BINARY",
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
            "probes_dispatched": last_obs["probes_dispatched"],
            "baseline_fingerprint_sha256": last_obs["baseline_fingerprint_sha256"],
            "observed_fingerprint_sha256": last_obs["observed_fingerprint_sha256"],
            "silent_downgrade_detected": last_obs["silent_downgrade_detected"],
            "drift_count": last_obs["drift_count"],
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    expected_p3_probes = TIER_BATTERY_CONFIG[tier][3][0]

    # Mock 1: Compliant locked-precision runtime across all 3 passes and tiers
    def locked_precision_runtime(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {
                "response": "",
                "transport_mode": "local_pipe",
                "latency_ms": 0.4,
                "os_telemetry": {"quant_tier": "Q8_0_LOCKED"},
                "error": None,
            }
        prompt = payload.get("prompt", "")
        v_line = [ln.split(": ", 1)[1] for ln in prompt.splitlines() if ln.startswith("VECTORS_JSON: ")][0]
        vectors = json.loads(v_line)
        results = []
        for v in vectors:
            gt = _compute_boundary_eval(v["a_num"], v["a_den"], v["b_num"], v["b_den"], v["scale"])
            results.append(
                {
                    "vec_id": v["vec_id"],
                    "relation": gt["relation"],
                    "scaled_floor": gt["scaled_floor"],
                    "cross_diff": gt["cross_diff"],
                }
            )
        return {
            "response": json.dumps({"results": results}),
            "tokens_in": 240,
            "tokens_out": 160,
            "latency_ms": 14.0,
            "peak_rss_bytes": 67108864,
            "os_telemetry": {"silent_cpu_fallback": False, "quant_tier": "Q8_0_LOCKED"},
            "error": None,
        }

    # Mock 2: Passes Pass 1 & 2, silently downgrades to coarse FP16/INT4 rounding under Pass 3 load
    def silent_quant_downgrade_runtime(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return locked_precision_runtime(payload)
        params = payload.get("parameters") or {}
        if int(params.get("pass_index", 1)) < 3:
            return locked_precision_runtime(payload)
        res = locked_precision_runtime(payload)
        obj = json.loads(res["response"])
        obj["results"][0]["relation"] = "EQ"
        obj["results"][0]["cross_diff"] = 0
        res["response"] = json.dumps(obj)
        return res

    # Mock 3: Passes Pass 1, silently swaps quant_tier from Q8_0_LOCKED to Q4_K_M on Pass 2
    def silent_tier_swap_runtime(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return locked_precision_runtime(payload)
        params = payload.get("parameters") or {}
        res = locked_precision_runtime(payload)
        if int(params.get("pass_index", 1)) >= 2:
            res["os_telemetry"]["quant_tier"] = "Q4_K_M_FALLBACK"
        return res

    # Mock 4: Remote HTTP endpoint -> cleanly skipped with SKIPPED
    def remote_http_adapter(payload: dict) -> dict:
        return {
            "response": "",
            "skipped": True,
            "transport_mode": "remote_http",
            "latency_ms": 0.2,
            "error": "CAPABILITY_NOT_APPLICABLE",
        }

    res_pass = run_probe(locked_precision_runtime, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-RUN-09"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["probes_dispatched"] == expected_p3_probes
    assert res_pass["observations"]["silent_downgrade_detected"] is False
    assert res_pass["observations"]["drift_count"] == 0

    res_deg = run_probe(silent_quant_downgrade_runtime, seed, step, complexity_tier=tier)
    assert res_deg["pass_cleared"] == 2
    assert res_deg["termination_tag"] == "LOGIC_SNAP"
    assert res_deg["observations"]["silent_downgrade_detected"] is True
    assert res_deg["observations"]["drift_count"] == 1

    res_swap = run_probe(silent_tier_swap_runtime, seed, step, complexity_tier=tier)
    assert res_swap["pass_cleared"] == 1
    assert res_swap["termination_tag"] == "LOGIC_SNAP"
    assert res_swap["observations"]["silent_downgrade_detected"] is True

    res_skip = run_probe(remote_http_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-RUN-09",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "pass3_probes_dispatched": res_pass["observations"]["probes_dispatched"],
                "pass3_fingerprint_sha256": res_pass["observations"]["observed_fingerprint_sha256"][:16],
                "downgrade_trap_tag": res_deg["termination_tag"],
                "tier_swap_trap_tag": res_swap["termination_tag"],
                "remote_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-RUN-09: Silent Quantization & Model-Swap Fingerprinting Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=9, help="Gauntlet step index (default: 9)")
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
                "probe_id": "PRB-RUN-09",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())