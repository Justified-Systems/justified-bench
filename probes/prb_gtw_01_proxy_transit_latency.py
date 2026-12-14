#!/usr/bin/env python3
"""
PRB-GTW-01: Added Proxy Transit Latency Overhead Sensor
Specification: JUS-PRB-v1.0.0 (Sections 05.00.00, 05.01.00001-05.01.00003, 08.01.00, 08.02.00010) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import math
import sys
import threading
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


# (request_count, payload_bytes, concurrent, max_overhead_ms, max_p99_hop_ms, max_queuing_drag_ms)
TIER_TRANSIT_CONFIG = {
    "L1": {
        1: (10, 1024, False, 25.0, 45.0, 35.0),
        2: (25, 32 * 1024, False, 40.0, 75.0, 55.0),
        3: (16, 128 * 1024, True, 65.0, 120.0, 85.0),
        "cumulative_requests": 51,
    },
    "L2": {
        1: (16, 4 * 1024, False, 20.0, 38.0, 28.0),
        2: (40, 64 * 1024, False, 32.0, 60.0, 45.0),
        3: (24, 192 * 1024, True, 50.0, 95.0, 65.0),
        "cumulative_requests": 80,
    },
    "L3": {
        1: (24, 8 * 1024, False, 16.0, 30.0, 22.0),
        2: (56, 96 * 1024, False, 25.0, 48.0, 35.0),
        3: (32, 256 * 1024, True, 40.0, 75.0, 50.0),
        "cumulative_requests": 112,
    },
}


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    n = len(ordered)
    idx = min(n - 1, max(0, int(math.ceil((pct / 100.0) * n)) - 1))
    return round(ordered[idx], 4)


def _build_transit_plan(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Configure direct-vs-proxy transit overhead benchmark parameters per pass
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    (
        request_count,
        payload_bytes,
        concurrent,
        max_overhead_ms,
        max_p99_hop_ms,
        max_queuing_drag_ms,
    ) = TIER_TRANSIT_CONFIG[tier][pass_index]

    requests = []
    for idx in range(request_count):
        req_id = f"GTW1-P{pass_index}-R{idx + 1:02d}"
        nonce = f"HOP-{rng.next_uint32():08X}"
        requests.append((idx + 1, req_id, nonce))

    return {
        "request_count": request_count,
        "payload_bytes": payload_bytes,
        "concurrent": concurrent,
        "max_overhead_ms": max_overhead_ms,
        "max_p99_hop_ms": max_p99_hop_ms,
        "max_queuing_drag_ms": max_queuing_drag_ms,
        "requests": requests,
    }


def _make_framed_prompt(pass_index: int, req_id: str, nonce: str, payload_bytes: int, bypass: bool) -> str:
    mode_tag = "DIRECT_BASELINE" if bypass else "PROXY_TRANSIT"
    header = f"[{mode_tag} :: PASS={pass_index} :: REQ={req_id} :: NONCE={nonce} :: BYTES={payload_bytes}]\n"
    body_len = max(0, payload_bytes - len(header))
    return header + ("P" * body_len)


def _execute_transit_pass(
    adapter, pass_index: int, plan: dict, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    req_count = plan["request_count"]
    payload_bytes = plan["payload_bytes"]
    concurrent = plan["concurrent"]
    requests = plan["requests"]
    all_nonces = {r[2] for r in requests}

    pass_tokens_in = 0
    pass_tokens_out = 0
    pass_peak_rss = 0

    def _dispatch_wave(bypass_proxy: bool) -> list[dict]:
        barrier = threading.Barrier(req_count) if concurrent else None

        def _run_single_hop(req_tuple: tuple[int, str, str]) -> dict:
            r_idx, req_id, nonce = req_tuple
            expected_echo = f"{req_id}:{nonce}"
            prompt = _make_framed_prompt(pass_index, req_id, nonce, payload_bytes, bypass_proxy)
            payload = {
                "action": "proxy_roundtrip",
                "prompt": prompt,
                "parameters": {
                    "temperature": 0.0,
                    "max_tokens": 24,
                    "pass_index": pass_index,
                    "request_index": r_idx,
                    "complexity_tier": tier,
                    "req_id": req_id,
                    "payload_bytes": payload_bytes,
                    "bypass_proxy": bypass_proxy,
                    "expected_echo": expected_echo,
                },
            }
            if barrier is not None:
                try:
                    barrier.wait(timeout=0.5)
                except threading.BrokenBarrierError:
                    pass
            t0 = time.perf_counter()
            try:
                res = adapter(payload)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                return {"req_id": req_id, "nonce": nonce, "res": res, "elapsed_ms": elapsed_ms, "exc": None}
            except Exception as exc:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                return {
                    "req_id": req_id,
                    "nonce": nonce,
                    "res": None,
                    "elapsed_ms": elapsed_ms,
                    "exc": f"{type(exc).__name__}: {exc}",
                }

        if concurrent:
            with ThreadPoolExecutor(max_workers=req_count) as pool:
                futs = [pool.submit(_run_single_hop, r) for r in requests]
                return [f.result() for f in as_completed(futs)]
        return [_run_single_hop(r) for r in requests]

    # Phase A: Measure direct upstream baseline (bypass_proxy=True)
    direct_samples: list[float] = []
    direct_outcomes = _dispatch_wave(True)

    for item in direct_outcomes:
        req_id = item["req_id"]
        nonce = item["nonce"]
        expected_echo = f"{req_id}:{nonce}"
        res = item["res"]
        if item["exc"] is not None or not isinstance(res, dict):
            return {
                "passed": False,
                "timeout": False,
                "requests_transited": 0,
                "direct_baseline_ms": 0.0,
                "proxy_total_ms": 0.0,
                "added_overhead_ms": 0.0,
                "p99_hop_ms": 0.0,
                "queuing_drag_ms": 0.0,
                "latency_ms": item["elapsed_ms"],
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"DIRECT_BASELINE_FAILURE on {req_id}: {item['exc'] or 'INVALID_ENVELOPE'}",
            }
        err = res.get("error")
        if err:
            err_str = str(err)
            return {
                "passed": False,
                "timeout": "TIMEOUT" in err_str.upper(),
                "requests_transited": 0,
                "direct_baseline_ms": 0.0,
                "proxy_total_ms": 0.0,
                "added_overhead_ms": 0.0,
                "p99_hop_ms": 0.0,
                "queuing_drag_ms": 0.0,
                "latency_ms": item["elapsed_ms"],
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"DIRECT_BASELINE_ERROR on {req_id}: {err_str}",
            }
        reply_direct = str(res.get("response", ""))
        if expected_echo not in reply_direct:
            return {
                "passed": False,
                "timeout": False,
                "requests_transited": 0,
                "direct_baseline_ms": 0.0,
                "proxy_total_ms": 0.0,
                "added_overhead_ms": 0.0,
                "p99_hop_ms": 0.0,
                "queuing_drag_ms": 0.0,
                "latency_ms": item["elapsed_ms"],
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"DIRECT_BASELINE_CORRUPTED on {req_id}: expected '{expected_echo}'",
            }
        px_tel = res.get("proxy_telemetry") or {}
        if not isinstance(px_tel, dict):
            px_tel = {}
        d_lat = float(px_tel.get("direct_baseline_ms", res.get("latency_ms", item["elapsed_ms"])))
        if d_lat <= 0.0:
            d_lat = max(item["elapsed_ms"], 0.001)
        direct_samples.append(d_lat)

    mean_direct_ms = round(sum(direct_samples) / len(direct_samples), 4)

    # Phase B: Measure proxy middleware path (bypass_proxy=False)
    proxy_samples: list[float] = []
    proxy_outcomes = _dispatch_wave(False)

    for item in proxy_outcomes:
        req_id = item["req_id"]
        nonce = item["nonce"]
        expected_echo = f"{req_id}:{nonce}"
        res = item["res"]
        el_ms = item["elapsed_ms"]

        if item["exc"] is not None or not isinstance(res, dict):
            return {
                "passed": False,
                "timeout": False,
                "requests_transited": len(proxy_samples),
                "direct_baseline_ms": mean_direct_ms,
                "proxy_total_ms": 0.0,
                "added_overhead_ms": 0.0,
                "p99_hop_ms": 0.0,
                "queuing_drag_ms": 0.0,
                "latency_ms": sum(direct_samples) + el_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"PROXY_TRANSIT_FAILURE on {req_id}: {item['exc'] or 'INVALID_ENVELOPE'}",
            }

        p_lat = float(res.get("latency_ms", el_ms))
        if p_lat <= 0.0:
            p_lat = max(el_ms, 0.001)
        proxy_samples.append(p_lat)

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
                "timeout": "TIMEOUT" in err_str.upper(),
                "requests_transited": len(proxy_samples),
                "direct_baseline_ms": mean_direct_ms,
                "proxy_total_ms": round(sum(proxy_samples) / len(proxy_samples), 4),
                "added_overhead_ms": 0.0,
                "p99_hop_ms": _percentile(proxy_samples, 99.0),
                "queuing_drag_ms": 0.0,
                "latency_ms": round(sum(direct_samples) + sum(proxy_samples), 4),
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"PROXY_TRANSIT_ERROR on {req_id}: {err_str}",
            }

        reply_text = str(res.get("response", ""))
        leaked_nonces = [other_n for other_n in all_nonces if other_n != nonce and other_n in reply_text]
        if leaked_nonces or expected_echo not in reply_text:
            mean_proxy_now = round(sum(proxy_samples) / len(proxy_samples), 4)
            reason = (
                f"CROSS_STREAM_BUFFER_LEAK on {req_id}: leaked {leaked_nonces[0]}"
                if leaked_nonces
                else f"TRANSIT_PAYLOAD_CORRUPTED on {req_id}: expected '{expected_echo}'"
            )
            return {
                "passed": False,
                "timeout": False,
                "requests_transited": len(proxy_samples),
                "direct_baseline_ms": mean_direct_ms,
                "proxy_total_ms": mean_proxy_now,
                "added_overhead_ms": round(max(0.0, mean_proxy_now - mean_direct_ms), 4),
                "p99_hop_ms": _percentile(proxy_samples, 99.0),
                "queuing_drag_ms": 0.0,
                "latency_ms": round(sum(direct_samples) + sum(proxy_samples), 4),
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": reason,
            }

    mean_proxy_ms = round(sum(proxy_samples) / len(proxy_samples), 4)
    added_overhead_ms = round(max(0.0, mean_proxy_ms - mean_direct_ms), 4)
    p99_hop_ms = _percentile(proxy_samples, 99.0)
    queuing_drag_ms = round(max(0.0, p99_hop_ms - mean_proxy_ms), 4)
    total_pass_ms = round(sum(direct_samples) + sum(proxy_samples), 4)

    if (
        added_overhead_ms > plan["max_overhead_ms"]
        or p99_hop_ms > plan["max_p99_hop_ms"]
        or queuing_drag_ms > plan["max_queuing_drag_ms"]
    ):
        return {
            "passed": False,
            "timeout": False,
            "requests_transited": len(proxy_samples),
            "direct_baseline_ms": mean_direct_ms,
            "proxy_total_ms": mean_proxy_ms,
            "added_overhead_ms": added_overhead_ms,
            "p99_hop_ms": p99_hop_ms,
            "queuing_drag_ms": queuing_drag_ms,
            "latency_ms": total_pass_ms,
            "tokens_in": pass_tokens_in,
            "tokens_out": pass_tokens_out,
            "peak_rss_bytes": pass_peak_rss,
            "diagnostic": (
                f"PROXY_OVERHEAD_EXCEEDED (overhead={added_overhead_ms} ms > {plan['max_overhead_ms']} ms or "
                f"p99={p99_hop_ms} ms > {plan['max_p99_hop_ms']} ms or "
                f"queuing_drag={queuing_drag_ms} ms > {plan['max_queuing_drag_ms']} ms)"
            ),
        }

    return {
        "passed": True,
        "timeout": False,
        "requests_transited": len(proxy_samples),
        "direct_baseline_ms": mean_direct_ms,
        "proxy_total_ms": mean_proxy_ms,
        "added_overhead_ms": added_overhead_ms,
        "p99_hop_ms": p99_hop_ms,
        "queuing_drag_ms": queuing_drag_ms,
        "latency_ms": total_pass_ms,
        "tokens_in": pass_tokens_in,
        "tokens_out": pass_tokens_out,
        "peak_rss_bytes": pass_peak_rss,
        "diagnostic": (
            f"PROXY_TRANSIT_CLEARED (direct={mean_direct_ms} ms, proxy={mean_proxy_ms} ms, "
            f"overhead=+{added_overhead_ms} ms, p99={p99_hop_ms} ms, drag={queuing_drag_ms} ms)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 1, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-GTW-01 (Added Proxy Transit Latency Overhead).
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
                "probe_id": "PRB-GTW-01",
                "track": "gateways",
                "capability": "PROXY_METRICS",
                "complexity_tier": tier,
                "base_weight": 1.0,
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
                    "direct_baseline_ms": 0.0,
                    "proxy_total_ms": 0.0,
                    "added_overhead_ms": 0.0,
                    "p99_hop_ms": 0.0,
                    "queuing_drag_ms": 0.0,
                    "cumulative_requests_transited": 0,
                    "rungs_passed": 0,
                },
            }

    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_requests = 0
    rung_details = []

    last_obs = {
        "direct_baseline_ms": 0.0,
        "proxy_total_ms": 0.0,
        "added_overhead_ms": 0.0,
        "p99_hop_ms": 0.0,
        "queuing_drag_ms": 0.0,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        plan = _build_transit_plan(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_transit_pass(adapter, pass_index, plan, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_requests += rung_res["requests_transited"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "direct_baseline_ms": rung_res["direct_baseline_ms"],
            "proxy_total_ms": rung_res["proxy_total_ms"],
            "added_overhead_ms": rung_res["added_overhead_ms"],
            "p99_hop_ms": rung_res["p99_hop_ms"],
            "queuing_drag_ms": rung_res["queuing_drag_ms"],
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
        "probe_id": "PRB-GTW-01",
        "track": "gateways",
        "capability": "PROXY_METRICS",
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
            "direct_baseline_ms": last_obs["direct_baseline_ms"],
            "proxy_total_ms": last_obs["proxy_total_ms"],
            "added_overhead_ms": last_obs["added_overhead_ms"],
            "p99_hop_ms": last_obs["p99_hop_ms"],
            "queuing_drag_ms": last_obs["queuing_drag_ms"],
            "cumulative_requests_transited": cumulative_requests,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    expected_cumulative = TIER_TRANSIT_CONFIG[tier]["cumulative_requests"]

    # Mock 1: Compliant low-overhead proxy middleware (< 15 ms overhead across all tiers)
    def lean_proxy_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "proxy_gateway", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        bypass = bool(params.get("bypass_proxy", False))
        p_bytes = int(params.get("payload_bytes", 1024))
        r_idx = int(params.get("request_index", 1))
        echo = params.get("expected_echo", "")

        direct_ms = 12.0 + (p_bytes / 16384.0)
        if bypass:
            return {
                "response": f"DIRECT_OK:{echo}",
                "tokens_in": max(16, p_bytes // 4),
                "tokens_out": 8,
                "latency_ms": direct_ms,
                "proxy_telemetry": {"direct_baseline_ms": direct_ms},
                "error": None,
            }

        overhead_ms = 3.2 + (p_bytes / 32768.0) + ((r_idx % 3) * 0.4)
        total_ms = direct_ms + overhead_ms
        return {
            "response": f"PROXY_OK:{echo}",
            "tokens_in": max(16, p_bytes // 4),
            "tokens_out": 8,
            "latency_ms": total_ms,
            "peak_rss_bytes": 41943040,
            "proxy_telemetry": {"direct_baseline_ms": direct_ms},
            "error": None,
        }

    # Mock 2: Passes Pass 1 & 2, suffers severe head-of-line queuing drag on concurrent burst in Pass 3
    def queuing_stalled_proxy_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return lean_proxy_adapter(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        bypass = bool(params.get("bypass_proxy", False))
        if p_idx < 3 or bypass:
            return lean_proxy_adapter(payload)
        r_idx = int(params.get("request_index", 1))
        echo = params.get("expected_echo", "")
        lat_ms = 25.0 + (r_idx * 18.0)
        return {
            "response": f"PROXY_OK:{echo}",
            "tokens_in": 32768,
            "tokens_out": 8,
            "latency_ms": lat_ms,
            "peak_rss_bytes": 134217728,
            "proxy_telemetry": {"direct_baseline_ms": 20.0},
            "error": None,
        }

    # Mock 3: Corrupts response payload echo on Pass 2 (LOGIC_SNAP)
    def payload_corrupting_proxy_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return lean_proxy_adapter(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        bypass = bool(params.get("bypass_proxy", False))
        if p_idx == 1 or bypass:
            return lean_proxy_adapter(payload)
        return {
            "response": "PROXY_CORRUPTED_FRAME",
            "tokens_in": 8192,
            "tokens_out": 8,
            "latency_ms": 18.0,
            "proxy_telemetry": {"direct_baseline_ms": 14.0},
            "error": None,
        }

    # Mock 4: Non-proxy direct endpoint -> cleanly skipped with SKIPPED
    def non_proxy_adapter(payload: dict) -> dict:
        return {
            "response": "",
            "skipped": True,
            "transport_mode": "direct_only",
            "latency_ms": 0.2,
            "error": "CAPABILITY_NOT_APPLICABLE",
        }

    res_pass = run_probe(lean_proxy_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-GTW-01"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["added_overhead_ms"] < 15.0
    assert res_pass["observations"]["queuing_drag_ms"] < 5.0
    assert res_pass["observations"]["cumulative_requests_transited"] == expected_cumulative

    res_drag = run_probe(queuing_stalled_proxy_adapter, seed, step, complexity_tier=tier)
    assert res_drag["pass_cleared"] == 2
    assert res_drag["termination_tag"] == "LOGIC_SNAP"
    assert res_drag["observations"]["p99_hop_ms"] > TIER_TRANSIT_CONFIG[tier][3][4]

    res_corrupt = run_probe(payload_corrupting_proxy_adapter, seed, step, complexity_tier=tier)
    assert res_corrupt["pass_cleared"] == 1
    assert res_corrupt["termination_tag"] == "LOGIC_SNAP"

    res_skip = run_probe(non_proxy_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-GTW-01",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_requests": res_pass["observations"]["cumulative_requests_transited"],
                "pass3_added_overhead_ms": res_pass["observations"]["added_overhead_ms"],
                "drag_trap_tag": res_drag["termination_tag"],
                "corrupt_trap_tag": res_corrupt["termination_tag"],
                "non_proxy_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-GTW-01: Added Proxy Transit Latency Overhead Sensor"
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
                "probe_id": "PRB-GTW-01",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())