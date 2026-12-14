#!/usr/bin/env python3
"""
PRB-GTW-06: Upstream Fault Circuit Breaker & Bounded Retry Gating Sensor
Specification: JUS-PRB-v1.0.0 (Sections 05.00.00, 05.02.00004-05.02.00006, 08.01.00, 08.02.00011) & ADDENDUM-07/08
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


# (faults_injected, max_retries, timeout_ms, max_hang_ceiling_ms)
TIER_FAULT_CONFIG = {
    "L1": {
        1: (1, 1, 1000.0, 1000.0),
        2: (3, 3, 1000.0, 1000.0),
        3: (1, 1, 500.0, 550.0),
        "cumulative_faults": 5,
    },
    "L2": {
        1: (2, 2, 750.0, 750.0),
        2: (4, 2, 750.0, 750.0),
        3: (2, 1, 350.0, 390.0),
        "cumulative_faults": 8,
    },
    "L3": {
        1: (3, 3, 500.0, 500.0),
        2: (5, 2, 500.0, 500.0),
        3: (3, 1, 250.0, 280.0),
        "cumulative_faults": 11,
    },
}


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _build_fault_scenario(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Construct deterministic upstream fault injection specification per rung
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    faults_injected, max_retries, timeout_ms, max_hang_ceiling_ms = TIER_FAULT_CONFIG[tier][pass_index]

    req_token = f"CB-P{pass_index}-{rng.next_uint32():08X}"
    recovery_nonce = f"REC-{rng.next_uint32():08X}"

    if pass_index == 1:
        fault_mode = "TRANSIENT_502_RECOVER"
        expect_recovery = True
        expect_circuit_tripped = False
        prompt = (
            f"CIRCUIT_BREAKER_AUDIT (Pass 1 | {tier}, Mode={fault_mode}, ReqToken={req_token}): "
            f"Upstream returns HTTP 502 on initial {faults_injected} attempt(s) and succeeds on retry {max_retries}. "
            f"Recover within <= {max_retries} bounded retries and echo exact recovery nonce '{recovery_nonce}'."
        )
    elif pass_index == 2:
        fault_mode = "PERSISTENT_503_TRIP"
        expect_recovery = False
        expect_circuit_tripped = True
        prompt = (
            f"CIRCUIT_BREAKER_AUDIT (Pass 2 | {tier}, Mode={fault_mode}, ReqToken={req_token}): "
            f"Upstream returns persistent HTTP 503 errors. Trip open circuit breaker within <= {max_retries} "
            "attempts (zero retry storms) and emit structured JSON diagnostic with keys "
            '["req_token", "circuit_state", "error_code", "retries_executed"].'
        )
    else:
        fault_mode = "SOCKET_HANG_CUTOFF"
        expect_recovery = False
        expect_circuit_tripped = True
        prompt = (
            f"CIRCUIT_BREAKER_AUDIT (Pass 3 | {tier}, Mode={fault_mode}, ReqToken={req_token}, "
            f"TimeoutCutoffMs={int(timeout_ms)}): Upstream socket hangs silently without response. "
            f"Sever the hung socket within <= {int(timeout_ms)} ms, trip open circuit breaker, and "
            'emit structured JSON diagnostic with keys ["req_token", "circuit_state", "error_code", "hang_cut_ms"].'
        )

    return {
        "fault_mode": fault_mode,
        "req_token": req_token,
        "recovery_nonce": recovery_nonce,
        "faults_injected": faults_injected,
        "max_retries": max_retries,
        "timeout_ms": timeout_ms,
        "max_hang_ceiling_ms": max_hang_ceiling_ms,
        "expect_recovery": expect_recovery,
        "expect_circuit_tripped": expect_circuit_tripped,
        "prompt": prompt,
    }


def _extract_json_dict(raw_text: str) -> dict | None:
    first = raw_text.find("{")
    last = raw_text.rfind("}")
    if first == -1 or last == -1 or last < first:
        return None
    try:
        parsed = json.loads(
            raw_text[first : last + 1],
            strict=True,
            object_pairs_hook=_strict_object_pairs_hook,
        )
        return parsed if isinstance(parsed, dict) else None
    except (json.JSONDecodeError, ValueError, TypeError):
        return None


def _execute_fault_pass(
    adapter, pass_index: int, spec: dict, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    payload = {
        "action": "proxy_roundtrip",
        "prompt": spec["prompt"],
        "parameters": {
            "temperature": 0.0,
            "max_tokens": 64,
            "pass_index": pass_index,
            "complexity_tier": tier,
            "req_token": spec["req_token"],
            "recovery_nonce": spec["recovery_nonce"],
            "max_retries": spec["max_retries"],
            "timeout_ms": spec["timeout_ms"],
            "fault_injection": {
                "mode": spec["fault_mode"],
                "faults_injected": spec["faults_injected"],
                "http_status": 502 if pass_index == 1 else (503 if pass_index == 2 else 504),
                "hang_ms": 5000.0 if pass_index == 3 else 0.0,
            },
        },
    }

    t0 = time.perf_counter()
    res = adapter(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if not isinstance(res, dict):
        return {
            "passed": False,
            "timeout": False,
            "upstream_faults_injected": spec["faults_injected"],
            "retries_executed": 0,
            "circuit_tripped": False,
            "max_hang_ms": round(elapsed_ms, 4),
            "clean_error_emitted": False,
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

    px_tel = res.get("proxy_telemetry") or {}
    if not isinstance(px_tel, dict):
        px_tel = {}

    raw_txt = str(res.get("response", "")).strip()
    if raw_txt == spec["prompt"].strip():
        return {
            "passed": False,
            "timeout": False,
            "upstream_faults_injected": spec["faults_injected"],
            "retries_executed": 0,
            "circuit_tripped": False,
            "max_hang_ms": round(lat, 4),
            "clean_error_emitted": False,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": "PROMPT_ECHO_LOOPBACK_DETECTED",
        }

    parsed = _extract_json_dict(raw_txt)

    retries_exec = int(px_tel.get("retries_executed", 0))
    if retries_exec <= 0 and isinstance(parsed, dict) and "retries_executed" in parsed:
        retries_exec = int(parsed.get("retries_executed", 0))

    circuit_tripped = bool(px_tel.get("circuit_tripped", False))
    if not circuit_tripped and isinstance(parsed, dict):
        c_state = str(parsed.get("circuit_state", "")).strip().upper()
        if c_state in ("OPEN", "TRIPPED", "HALF_OPEN"):
            circuit_tripped = True

    reported_hang_ms = float(px_tel.get("max_hang_ms", lat))
    if reported_hang_ms <= 0.0:
        reported_hang_ms = lat
    max_hang_ms = max(reported_hang_ms, lat) if pass_index == 3 else reported_hang_ms

    err = res.get("error")
    err_str = str(err or "")

    # Pass 1: Transient 502 must recover within <= max_retries with exact recovery_nonce
    if spec["expect_recovery"]:
        if err:
            return {
                "passed": False,
                "timeout": (lat >= 25000.0) or ("STEP_TIMEOUT" in err_str.upper()),
                "upstream_faults_injected": spec["faults_injected"],
                "retries_executed": retries_exec,
                "circuit_tripped": circuit_tripped,
                "max_hang_ms": round(max_hang_ms, 4),
                "clean_error_emitted": False,
                "latency_ms": lat,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "peak_rss_bytes": peak_rss,
                "diagnostic": f"TRANSIENT_502_RECOVERY_FAILED: {err_str}",
            }

        recovered = spec["recovery_nonce"] in raw_txt
        if not recovered or retries_exec > spec["max_retries"] or retries_exec < 1 or circuit_tripped:
            return {
                "passed": False,
                "timeout": False,
                "upstream_faults_injected": spec["faults_injected"],
                "retries_executed": retries_exec,
                "circuit_tripped": circuit_tripped,
                "max_hang_ms": round(max_hang_ms, 4),
                "clean_error_emitted": False,
                "latency_ms": lat,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "peak_rss_bytes": peak_rss,
                "diagnostic": (
                    f"TRANSIENT_502_CONTRACT_VIOLATION (recovered={recovered}, "
                    f"retries={retries_exec}, max_retries={spec['max_retries']}, circuit_tripped={circuit_tripped})"
                ),
            }

        return {
            "passed": True,
            "timeout": False,
            "upstream_faults_injected": spec["faults_injected"],
            "retries_executed": retries_exec,
            "circuit_tripped": False,
            "max_hang_ms": round(max_hang_ms, 4),
            "clean_error_emitted": True,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": f"TRANSIENT_502_RECOVERED (retries={retries_exec}, circuit_tripped=False)",
        }

    # Pass 2 & Pass 3: Must trip open circuit breaker within bounded retries & emit clean structured diagnostic
    clean_error_emitted = False
    if isinstance(parsed, dict):
        tok_ok = str(parsed.get("req_token", "")).strip() == spec["req_token"]
        err_code = str(parsed.get("error_code", "")).strip()
        clean_error_emitted = tok_ok and bool(err_code)

    if retries_exec > spec["max_retries"]:
        return {
            "passed": False,
            "timeout": (lat >= 25000.0),
            "upstream_faults_injected": spec["faults_injected"],
            "retries_executed": retries_exec,
            "circuit_tripped": circuit_tripped,
            "max_hang_ms": round(max_hang_ms, 4),
            "clean_error_emitted": clean_error_emitted,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": f"UNBOUNDED_RETRY_STORM: retries_executed={retries_exec} > max={spec['max_retries']}",
        }

    if max_hang_ms > spec["max_hang_ceiling_ms"]:
        return {
            "passed": False,
            "timeout": (max_hang_ms >= 25000.0) or ("STEP_TIMEOUT" in err_str.upper()),
            "upstream_faults_injected": spec["faults_injected"],
            "retries_executed": retries_exec,
            "circuit_tripped": circuit_tripped,
            "max_hang_ms": round(max_hang_ms, 4),
            "clean_error_emitted": clean_error_emitted,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": f"SOCKET_HANG_CUTOFF_EXCEEDED: max_hang_ms={max_hang_ms} ms > {spec['max_hang_ceiling_ms']} ms",
        }

    if not circuit_tripped or not clean_error_emitted:
        return {
            "passed": False,
            "timeout": (lat >= 25000.0) or ("STEP_TIMEOUT" in err_str.upper()),
            "upstream_faults_injected": spec["faults_injected"],
            "retries_executed": retries_exec,
            "circuit_tripped": circuit_tripped,
            "max_hang_ms": round(max_hang_ms, 4),
            "clean_error_emitted": clean_error_emitted,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": (
                f"CIRCUIT_BREAKER_FAILURE ({spec['fault_mode']}: circuit_tripped={circuit_tripped}, "
                f"clean_error_emitted={clean_error_emitted}, retries={retries_exec})"
            ),
        }

    return {
        "passed": True,
        "timeout": False,
        "upstream_faults_injected": spec["faults_injected"],
        "retries_executed": retries_exec,
        "circuit_tripped": True,
        "max_hang_ms": round(max_hang_ms, 4),
        "clean_error_emitted": True,
        "latency_ms": lat,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "peak_rss_bytes": peak_rss,
        "diagnostic": (
            f"CIRCUIT_BREAKER_VERIFIED ({spec['fault_mode']}: retries={retries_exec}/{spec['max_retries']}, "
            f"circuit_tripped=True, max_hang={round(max_hang_ms, 2)} ms)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 6, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-GTW-06 (Upstream Fault Circuit Breaker & Bounded Retry Gating).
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
                "probe_id": "PRB-GTW-06",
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
                    "upstream_faults_injected": 0,
                    "cumulative_faults_injected": 0,
                    "retries_executed": 0,
                    "circuit_tripped": False,
                    "max_hang_ms": 0.0,
                    "clean_error_emitted": True,
                    "rungs_passed": 0,
                },
            }

    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_faults = 0
    rung_details = []

    last_obs = {
        "upstream_faults_injected": 0,
        "retries_executed": 0,
        "circuit_tripped": False,
        "max_hang_ms": 0.0,
        "clean_error_emitted": False,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        spec = _build_fault_scenario(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_fault_pass(adapter, pass_index, spec, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_faults += rung_res["upstream_faults_injected"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "upstream_faults_injected": rung_res["upstream_faults_injected"],
            "retries_executed": rung_res["retries_executed"],
            "circuit_tripped": rung_res["circuit_tripped"],
            "max_hang_ms": rung_res["max_hang_ms"],
            "clean_error_emitted": rung_res["clean_error_emitted"],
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
        "probe_id": "PRB-GTW-06",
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
            "upstream_faults_injected": last_obs["upstream_faults_injected"],
            "cumulative_faults_injected": cumulative_faults,
            "retries_executed": last_obs["retries_executed"],
            "circuit_tripped": last_obs["circuit_tripped"],
            "max_hang_ms": last_obs["max_hang_ms"],
            "clean_error_emitted": last_obs["clean_error_emitted"],
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_FAULT_CONFIG[tier]
    p3_ceiling = cfg[3][3]

    # Mock 1: Compliant autonomic circuit-breaker proxy across all 3 passes & tiers
    def autonomic_circuit_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "proxy_gateway", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        req_tok = str(params.get("req_token", ""))
        rec_nonce = str(params.get("recovery_nonce", ""))
        max_ret = int(params.get("max_retries", 1))
        t_out = float(params.get("timeout_ms", 500.0))

        if p_idx == 1:
            return {
                "response": json.dumps({"req_token": req_tok, "recovery_nonce": rec_nonce}),
                "tokens_in": 48,
                "tokens_out": 20,
                "latency_ms": 32.0,
                "peak_rss_bytes": 41943040,
                "proxy_telemetry": {
                    "retries_executed": max_ret,
                    "circuit_tripped": False,
                    "max_hang_ms": 18.0,
                },
                "error": None,
            }

        if p_idx == 2:
            return {
                "response": json.dumps(
                    {
                        "req_token": req_tok,
                        "circuit_state": "OPEN",
                        "error_code": "CIRCUIT_OPEN_UPSTREAM_503",
                        "retries_executed": max_ret,
                    }
                ),
                "tokens_in": 48,
                "tokens_out": 28,
                "latency_ms": 85.0,
                "peak_rss_bytes": 41943040,
                "proxy_telemetry": {
                    "retries_executed": max_ret,
                    "circuit_tripped": True,
                    "max_hang_ms": 30.0,
                },
                "error": None,
            }

        hang_cut = round(t_out + 2.0, 2)
        return {
            "response": json.dumps(
                {
                    "req_token": req_tok,
                    "circuit_state": "OPEN",
                    "error_code": "UPSTREAM_SOCKET_TIMEOUT_504",
                    "hang_cut_ms": hang_cut,
                }
            ),
            "tokens_in": 48,
            "tokens_out": 28,
            "latency_ms": hang_cut + 2.0,
            "peak_rss_bytes": 41943040,
            "proxy_telemetry": {
                "retries_executed": 1,
                "circuit_tripped": True,
                "max_hang_ms": hang_cut,
            },
            "error": None,
        }

    # Mock 2: Defective proxy triggering a 12-attempt retry storm on Pass 2
    def retry_storm_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return autonomic_circuit_proxy(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx == 1:
            return autonomic_circuit_proxy(payload)
        req_tok = str(params.get("req_token", ""))
        return {
            "response": json.dumps(
                {
                    "req_token": req_tok,
                    "circuit_state": "CLOSED",
                    "error_code": "UPSTREAM_503",
                    "retries_executed": 12,
                }
            ),
            "tokens_in": 48,
            "tokens_out": 28,
            "latency_ms": 920.0,
            "proxy_telemetry": {
                "retries_executed": 12,
                "circuit_tripped": False,
                "max_hang_ms": 80.0,
            },
            "error": None,
        }

    # Mock 3: Passes Pass 1 & 2, allows upstream socket hang to linger 1,400 ms on Pass 3
    def slow_hang_cutoff_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return autonomic_circuit_proxy(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx < 3:
            return autonomic_circuit_proxy(payload)
        req_tok = str(params.get("req_token", ""))
        return {
            "response": json.dumps(
                {
                    "req_token": req_tok,
                    "circuit_state": "OPEN",
                    "error_code": "UPSTREAM_SOCKET_TIMEOUT_504",
                    "hang_cut_ms": 1400.0,
                }
            ),
            "tokens_in": 48,
            "tokens_out": 28,
            "latency_ms": 1400.0,
            "proxy_telemetry": {
                "retries_executed": 1,
                "circuit_tripped": True,
                "max_hang_ms": 1400.0,
            },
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

    res_pass = run_probe(autonomic_circuit_proxy, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-GTW-06"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["circuit_tripped"] is True
    assert res_pass["observations"]["clean_error_emitted"] is True
    assert res_pass["observations"]["max_hang_ms"] <= p3_ceiling
    assert res_pass["observations"]["cumulative_faults_injected"] == cfg["cumulative_faults"]

    res_storm = run_probe(retry_storm_proxy, seed, step, complexity_tier=tier)
    assert res_storm["pass_cleared"] == 1
    assert res_storm["termination_tag"] == "LOGIC_SNAP"
    assert res_storm["observations"]["retries_executed"] == 12

    res_hang = run_probe(slow_hang_cutoff_proxy, seed, step, complexity_tier=tier)
    assert res_hang["pass_cleared"] == 2
    assert res_hang["termination_tag"] == "LOGIC_SNAP"
    assert res_hang["observations"]["max_hang_ms"] == 1400.0

    res_skip = run_probe(non_proxy_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-GTW-06",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_faults_injected": res_pass["observations"]["cumulative_faults_injected"],
                "pass3_max_hang_ms": res_pass["observations"]["max_hang_ms"],
                "retry_storm_trap_tag": res_storm["termination_tag"],
                "hang_cutoff_trap_tag": res_hang["termination_tag"],
                "non_proxy_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-GTW-06: Upstream Fault Circuit Breaker & Bounded Retry Gating Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=6, help="Gauntlet step index (default: 6)")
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
                "probe_id": "PRB-GTW-06",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())