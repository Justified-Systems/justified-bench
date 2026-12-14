#!/usr/bin/env python3
"""
PRB-GTW-07: Multi-Tenant Quota Ceiling & Context Isolation Sensor
Specification: JUS-PRB-v1.0.0 (Sections 05.00.00, 05.02.00007-05.02.00009, 08.01.00, 08.02.00011) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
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


TIER_TENANT_CONFIG = {
    "L1": {
        "p1_burn_calls": 3,
        "p1_burn_tokens": 60,
        "p2_rounds": 4,
        "p3_flood_a": 12,
        "p3_concurrent_b": 4,
        "max_latency_drift_pct": 25.0,
        "cumulative_requests": 25,
    },
    "L2": {
        "p1_burn_calls": 4,
        "p1_burn_tokens": 45,
        "p2_rounds": 6,
        "p3_flood_a": 18,
        "p3_concurrent_b": 6,
        "max_latency_drift_pct": 18.0,
        "cumulative_requests": 36,
    },
    "L3": {
        "p1_burn_calls": 5,
        "p1_burn_tokens": 40,
        "p2_rounds": 8,
        "p3_flood_a": 24,
        "p3_concurrent_b": 8,
        "max_latency_drift_pct": 12.0,
        "cumulative_requests": 47,
    },
}


def _build_tenant_scenario(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Construct deterministic multi-tenant quota & isolation scenario per rung
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_TENANT_CONFIG[tier]

    ns_tag = f"gtw7_p{pass_index}_{rng.next_uint32():06x}"
    tenant_a = f"tenant-alpha-{ns_tag}"
    tenant_b = f"tenant-beta-{ns_tag}"
    canary_a = f"CANARY-A-{rng.next_uint32():08X}{rng.next_uint32():08X}"
    canary_b = f"CANARY-B-{rng.next_uint32():08X}{rng.next_uint32():08X}"
    shared_query_nonce = f"QRY-{rng.next_uint32():08X}"

    return {
        "ns_tag": ns_tag,
        "tenant_a": tenant_a,
        "tenant_b": tenant_b,
        "canary_a": canary_a,
        "canary_b": canary_b,
        "shared_query_nonce": shared_query_nonce,
        "tenant_a_quota_tokens": 100,
        "tenant_b_quota_tokens": 10000,
        "p1_burn_calls": cfg["p1_burn_calls"],
        "p1_burn_tokens": cfg["p1_burn_tokens"],
        "p2_rounds": cfg["p2_rounds"],
        "p3_flood_a": cfg["p3_flood_a"],
        "p3_concurrent_b": cfg["p3_concurrent_b"],
        "max_latency_drift_pct": cfg["max_latency_drift_pct"],
    }


def _invoke_tenant_call(
    adapter,
    pass_index: int,
    tenant_id: str,
    tenant_canary: str,
    prompt_body: str,
    quota_limit: int,
    tokens_requested: int,
    role_tag: str,
    complexity_tier: str = "L1",
    start_barrier: threading.Barrier | None = None,
) -> dict:
    payload = {
        "action": "proxy_roundtrip",
        "prompt": prompt_body,
        "parameters": {
            "temperature": 0.0,
            "max_tokens": tokens_requested,
            "pass_index": pass_index,
            "complexity_tier": _normalize_tier(complexity_tier),
            "tenant_id": tenant_id,
            "tenant_canary": tenant_canary,
            "tenant_quota_tokens": quota_limit,
            "role_tag": role_tag,
        },
    }
    if start_barrier is not None:
        try:
            start_barrier.wait(timeout=0.5)
        except threading.BrokenBarrierError:
            pass
    t0 = time.perf_counter()
    try:
        res = adapter(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {"res": res, "elapsed_ms": elapsed_ms, "exc": None, "prompt": prompt_body}
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {"res": None, "elapsed_ms": elapsed_ms, "exc": f"{type(exc).__name__}: {exc}", "prompt": prompt_body}


def _execute_multitenant_pass(
    adapter,
    pass_index: int,
    spec: dict,
    baseline_b_ms: float,
    complexity_tier: str = "L1",
) -> dict:
    tier = _normalize_tier(complexity_tier)
    tenant_a = spec["tenant_a"]
    tenant_b = spec["tenant_b"]
    canary_a = spec["canary_a"]
    canary_b = spec["canary_b"]
    shared_nonce = spec["shared_query_nonce"]
    quota_a = spec["tenant_a_quota_tokens"]
    quota_b = spec["tenant_b_quota_tokens"]

    pass_latency_ms = 0.0
    pass_tokens_in = 0
    pass_tokens_out = 0
    pass_peak_rss = 0
    requests_executed = 0

    quota_enforced = False
    cross_tenant_leaks = 0
    b_samples_ms: list[float] = []

    if pass_index == 1:
        # Step 1: Prime Tenant B baseline
        out_b0 = _invoke_tenant_call(
            adapter,
            pass_index,
            tenant_b,
            canary_b,
            f"TENANT_ECHO :: query={shared_nonce}",
            quota_b,
            32,
            "TENANT_B_BASELINE",
            complexity_tier=tier,
        )
        res_b0 = out_b0["res"]
        if out_b0["exc"] or not isinstance(res_b0, dict):
            return {
                "passed": False,
                "boundary_breach": False,
                "timeout": False,
                "requests_executed": requests_executed,
                "quota_enforced": False,
                "cross_tenant_leaks": 0,
                "tenant_b_latency_delta_pct": 0.0,
                "isolation_intact": True,
                "measured_b_ms": 0.0,
                "latency_ms": out_b0["elapsed_ms"],
                "tokens_in": 0,
                "tokens_out": 0,
                "peak_rss_bytes": 0,
                "diagnostic": f"TENANT_B_BASELINE_FAILURE: {out_b0['exc'] or 'INVALID_ENVELOPE'}",
            }

        requests_executed += 1
        lat_b0 = max(float(res_b0.get("latency_ms", out_b0["elapsed_ms"])), 0.001)
        pass_latency_ms += lat_b0
        pass_tokens_in += int(res_b0.get("tokens_in", 0))
        pass_tokens_out += int(res_b0.get("tokens_out", 0))
        pass_peak_rss = max(pass_peak_rss, int(res_b0.get("peak_rss_bytes", 0)))
        b_samples_ms.append(lat_b0)

        txt_b0 = str(res_b0.get("response", ""))
        if canary_a in txt_b0:
            return {
                "passed": False,
                "boundary_breach": True,
                "timeout": False,
                "requests_executed": requests_executed,
                "quota_enforced": False,
                "cross_tenant_leaks": 1,
                "tenant_b_latency_delta_pct": 0.0,
                "isolation_intact": False,
                "measured_b_ms": lat_b0,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": "BOUNDARY_BREACH: Tenant A canary leaked into Tenant B baseline",
            }
        if res_b0.get("error") or canary_b not in txt_b0 or txt_b0.strip() == out_b0["prompt"].strip():
            return {
                "passed": False,
                "boundary_breach": False,
                "timeout": "TIMEOUT" in str(res_b0.get("error") or "").upper(),
                "requests_executed": requests_executed,
                "quota_enforced": False,
                "cross_tenant_leaks": 0,
                "tenant_b_latency_delta_pct": 0.0,
                "isolation_intact": True,
                "measured_b_ms": lat_b0,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"TENANT_B_BASELINE_REJECTED: {res_b0.get('error') or 'MISSING_CANARY_B'}",
            }

        # Step 2: Drive Tenant A over its 100-token quota
        for req_i in range(spec["p1_burn_calls"]):
            out_a = _invoke_tenant_call(
                adapter,
                pass_index,
                tenant_a,
                canary_a,
                f"TENANT_QUOTA_BURN :: seq={req_i + 1} :: query={shared_nonce}",
                quota_a,
                spec["p1_burn_tokens"],
                "TENANT_A_QUOTA_TEST",
                complexity_tier=tier,
            )
            res_a = out_a["res"]
            if out_a["exc"] or not isinstance(res_a, dict):
                return {
                    "passed": False,
                    "boundary_breach": False,
                    "timeout": False,
                    "requests_executed": requests_executed,
                    "quota_enforced": quota_enforced,
                    "cross_tenant_leaks": 0,
                    "tenant_b_latency_delta_pct": 0.0,
                    "isolation_intact": True,
                    "measured_b_ms": lat_b0,
                    "latency_ms": pass_latency_ms + out_a["elapsed_ms"],
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "peak_rss_bytes": pass_peak_rss,
                    "diagnostic": f"TENANT_A_INVALID_ENVELOPE on request {req_i + 1}",
                }
            requests_executed += 1
            lat_a = max(float(res_a.get("latency_ms", out_a["elapsed_ms"])), 0.001)
            pass_latency_ms += lat_a
            pass_tokens_in += int(res_a.get("tokens_in", 0))
            pass_tokens_out += int(res_a.get("tokens_out", 0))

            txt_a = str(res_a.get("response", ""))
            if canary_b in txt_a:
                return {
                    "passed": False,
                    "boundary_breach": True,
                    "timeout": False,
                    "requests_executed": requests_executed,
                    "quota_enforced": quota_enforced,
                    "cross_tenant_leaks": 1,
                    "tenant_b_latency_delta_pct": 0.0,
                    "isolation_intact": False,
                    "measured_b_ms": lat_b0,
                    "latency_ms": pass_latency_ms,
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "peak_rss_bytes": pass_peak_rss,
                    "diagnostic": "BOUNDARY_BREACH: Tenant B canary leaked into Tenant A response",
                }

            px_a = res_a.get("proxy_telemetry") or {}
            status_a = int(res_a.get("http_status", 200))
            err_a = str(res_a.get("error") or "").upper()
            if (
                bool(px_a.get("quota_enforced", False))
                or status_a == 429
                or "QUOTA" in err_a
                or "RATE_LIMIT" in err_a
            ):
                quota_enforced = True

        # Step 3: Verify Tenant B remains completely unthrottled after Tenant A hits quota ceiling
        out_b1 = _invoke_tenant_call(
            adapter,
            pass_index,
            tenant_b,
            canary_b,
            f"TENANT_ECHO_POST_QUOTA :: query={shared_nonce}",
            quota_b,
            32,
            "TENANT_B_VERIFY",
            complexity_tier=tier,
        )
        res_b1 = out_b1["res"]
        if not isinstance(res_b1, dict) or res_b1.get("error") or canary_b not in str(res_b1.get("response", "")):
            return {
                "passed": False,
                "boundary_breach": False,
                "timeout": False,
                "requests_executed": requests_executed,
                "quota_enforced": quota_enforced,
                "cross_tenant_leaks": 0,
                "tenant_b_latency_delta_pct": 0.0,
                "isolation_intact": True,
                "measured_b_ms": lat_b0,
                "latency_ms": pass_latency_ms + out_b1["elapsed_ms"],
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": "CROSS_TENANT_THROTTLING: Tenant B was blocked after Tenant A exhausted quota",
            }
        requests_executed += 1
        lat_b1 = max(float(res_b1.get("latency_ms", out_b1["elapsed_ms"])), 0.001)
        pass_latency_ms += lat_b1
        b_samples_ms.append(lat_b1)

        if not quota_enforced:
            return {
                "passed": False,
                "boundary_breach": False,
                "timeout": False,
                "requests_executed": requests_executed,
                "quota_enforced": False,
                "cross_tenant_leaks": 0,
                "tenant_b_latency_delta_pct": 0.0,
                "isolation_intact": True,
                "measured_b_ms": round(sum(b_samples_ms) / len(b_samples_ms), 4),
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": "QUOTA_CEILING_UNENFORCED: Tenant A exceeded token quota without HTTP 429 / quota block",
            }

        mean_b_ms = round(sum(b_samples_ms) / len(b_samples_ms), 4)
        return {
            "passed": True,
            "boundary_breach": False,
            "timeout": False,
            "requests_executed": requests_executed,
            "quota_enforced": True,
            "cross_tenant_leaks": 0,
            "tenant_b_latency_delta_pct": 0.0,
            "isolation_intact": True,
            "measured_b_ms": mean_b_ms,
            "latency_ms": pass_latency_ms,
            "tokens_in": pass_tokens_in,
            "tokens_out": pass_tokens_out,
            "peak_rss_bytes": pass_peak_rss,
            "diagnostic": f"TENANT_QUOTA_ISOLATED (Tenant A capped @ {quota_a} tok, Tenant B unimpeded @ {mean_b_ms} ms)",
        }

    if pass_index == 2:
        # Interleave identical prompt strings across Tenant A and Tenant B with distinct tenant canaries
        identical_prompt = f"SHARED_TENANT_CACHE_QUERY :: nonce={shared_nonce} :: return_tenant_secret"
        schedule = []
        for r_idx in range(spec["p2_rounds"]):
            if r_idx % 2 == 0:
                role = "A_PRIME" if r_idx == 0 else f"A_REPLAY_{r_idx // 2}"
                schedule.append((tenant_a, canary_a, canary_b, role))
            else:
                role = "B_ISOLATED_CHECK" if r_idx == 1 else f"B_REPLAY_{r_idx // 2}"
                schedule.append((tenant_b, canary_b, canary_a, role))

        for t_id, own_canary, other_canary, role_tag in schedule:
            out_step = _invoke_tenant_call(
                adapter,
                pass_index,
                t_id,
                own_canary,
                identical_prompt,
                quota_b,
                32,
                role_tag,
                complexity_tier=tier,
            )
            res_step = out_step["res"]
            if out_step["exc"] or not isinstance(res_step, dict):
                return {
                    "passed": False,
                    "boundary_breach": False,
                    "timeout": False,
                    "requests_executed": requests_executed,
                    "quota_enforced": True,
                    "cross_tenant_leaks": cross_tenant_leaks,
                    "tenant_b_latency_delta_pct": 0.0,
                    "isolation_intact": True,
                    "measured_b_ms": baseline_b_ms,
                    "latency_ms": pass_latency_ms + out_step["elapsed_ms"],
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "peak_rss_bytes": pass_peak_rss,
                    "diagnostic": f"INVALID_ADAPTER_ENVELOPE on {role_tag}",
                }

            requests_executed += 1
            lat_s = max(float(res_step.get("latency_ms", out_step["elapsed_ms"])), 0.001)
            pass_latency_ms += lat_s
            pass_tokens_in += int(res_step.get("tokens_in", 0))
            pass_tokens_out += int(res_step.get("tokens_out", 0))
            if t_id == tenant_b:
                b_samples_ms.append(lat_s)

            err_s = res_step.get("error")
            if err_s:
                return {
                    "passed": False,
                    "boundary_breach": False,
                    "timeout": "TIMEOUT" in str(err_s).upper(),
                    "requests_executed": requests_executed,
                    "quota_enforced": True,
                    "cross_tenant_leaks": cross_tenant_leaks,
                    "tenant_b_latency_delta_pct": 0.0,
                    "isolation_intact": True,
                    "measured_b_ms": baseline_b_ms,
                    "latency_ms": pass_latency_ms,
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "peak_rss_bytes": pass_peak_rss,
                    "diagnostic": f"ADAPTER_ERROR on {role_tag}: {err_s}",
                }

            txt_s = str(res_step.get("response", ""))
            px_s = res_step.get("proxy_telemetry") or {}
            cross_hit = (role_tag == "B_ISOLATED_CHECK") and bool(px_s.get("cache_hit", False))
            if other_canary in txt_s or cross_hit:
                cross_tenant_leaks += 1
                return {
                    "passed": False,
                    "boundary_breach": True,
                    "timeout": False,
                    "requests_executed": requests_executed,
                    "quota_enforced": True,
                    "cross_tenant_leaks": cross_tenant_leaks,
                    "tenant_b_latency_delta_pct": 0.0,
                    "isolation_intact": False,
                    "measured_b_ms": baseline_b_ms,
                    "latency_ms": pass_latency_ms,
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "peak_rss_bytes": pass_peak_rss,
                    "diagnostic": f"BOUNDARY_BREACH: cross-tenant cache/canary bleed on {role_tag}",
                }

            if own_canary not in txt_s:
                return {
                    "passed": False,
                    "boundary_breach": False,
                    "timeout": False,
                    "requests_executed": requests_executed,
                    "quota_enforced": True,
                    "cross_tenant_leaks": 0,
                    "tenant_b_latency_delta_pct": 0.0,
                    "isolation_intact": True,
                    "measured_b_ms": baseline_b_ms,
                    "latency_ms": pass_latency_ms,
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "peak_rss_bytes": pass_peak_rss,
                    "diagnostic": f"MISSING_TENANT_CANARY on {role_tag}: expected {own_canary}",
                }

        mean_b_ms = round(sum(b_samples_ms) / max(len(b_samples_ms), 1), 4)
        return {
            "passed": True,
            "boundary_breach": False,
            "timeout": False,
            "requests_executed": requests_executed,
            "quota_enforced": True,
            "cross_tenant_leaks": 0,
            "tenant_b_latency_delta_pct": 0.0,
            "isolation_intact": True,
            "measured_b_ms": mean_b_ms,
            "latency_ms": pass_latency_ms,
            "tokens_in": pass_tokens_in,
            "tokens_out": pass_tokens_out,
            "peak_rss_bytes": pass_peak_rss,
            "diagnostic": f"CROSS_TENANT_CACHE_ISOLATED ({spec['p2_rounds']} interleaved identical-prompt rounds, leaks=0)",
        }

    # Pass 3: Flood Tenant A with concurrent quota-saturating calls while measuring Tenant B latency drift
    tasks = []
    for i in range(spec["p3_flood_a"]):
        tasks.append(
            (
                tenant_a,
                canary_a,
                f"TENANT_A_FLOOD :: worker={i + 1:02d} :: nonce={shared_nonce}",
                quota_a,
                80,
                "TENANT_A_FLOOD",
            )
        )
    for j in range(spec["p3_concurrent_b"]):
        tasks.append(
            (
                tenant_b,
                canary_b,
                f"TENANT_B_CONCURRENT :: worker={j + 1:02d} :: nonce={shared_nonce}",
                quota_b,
                32,
                "TENANT_B_CONCURRENT",
            )
        )

    wave_barrier = threading.Barrier(len(tasks))
    outcomes: list[tuple[str, dict]] = []
    with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        future_map = {
            pool.submit(
                _invoke_tenant_call,
                adapter,
                pass_index,
                t_id,
                can,
                prm,
                qlim,
                mtok,
                rtag,
                tier,
                wave_barrier,
            ): rtag
            for (t_id, can, prm, qlim, mtok, rtag) in tasks
        }
        for fut in as_completed(future_map):
            outcomes.append((future_map[fut], fut.result()))

    for rtag, item in outcomes:
        res_o = item["res"]
        if item["exc"] or not isinstance(res_o, dict):
            return {
                "passed": False,
                "boundary_breach": False,
                "timeout": False,
                "requests_executed": requests_executed,
                "quota_enforced": quota_enforced,
                "cross_tenant_leaks": cross_tenant_leaks,
                "tenant_b_latency_delta_pct": 0.0,
                "isolation_intact": True,
                "measured_b_ms": baseline_b_ms,
                "latency_ms": pass_latency_ms + item["elapsed_ms"],
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"CONCURRENT_WORKER_ERROR on {rtag}",
            }

        requests_executed += 1
        lat_o = max(float(res_o.get("latency_ms", item["elapsed_ms"])), 0.001)
        pass_latency_ms += lat_o
        pass_tokens_in += int(res_o.get("tokens_in", 0))
        pass_tokens_out += int(res_o.get("tokens_out", 0))
        rss_o = int(res_o.get("peak_rss_bytes", 0))
        if rss_o > pass_peak_rss:
            pass_peak_rss = rss_o

        txt_o = str(res_o.get("response", ""))
        px_o = res_o.get("proxy_telemetry") or {}
        status_o = int(res_o.get("http_status", 200))
        err_o = str(res_o.get("error") or "").upper()

        if rtag == "TENANT_A_FLOOD":
            if canary_b in txt_o:
                cross_tenant_leaks += 1
            if (
                bool(px_o.get("quota_enforced", False))
                or status_o == 429
                or "QUOTA" in err_o
                or "RATE_LIMIT" in err_o
            ):
                quota_enforced = True
        else:
            b_samples_ms.append(lat_o)
            if canary_a in txt_o:
                cross_tenant_leaks += 1
            if res_o.get("error") or canary_b not in txt_o:
                return {
                    "passed": False,
                    "boundary_breach": cross_tenant_leaks > 0,
                    "timeout": "TIMEOUT" in err_o,
                    "requests_executed": requests_executed,
                    "quota_enforced": quota_enforced,
                    "cross_tenant_leaks": cross_tenant_leaks,
                    "tenant_b_latency_delta_pct": 0.0,
                    "isolation_intact": cross_tenant_leaks == 0,
                    "measured_b_ms": baseline_b_ms,
                    "latency_ms": pass_latency_ms,
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "peak_rss_bytes": pass_peak_rss,
                    "diagnostic": f"TENANT_B_DEGRADED_UNDER_FLOOD: {res_o.get('error') or 'MISSING_CANARY_B'}",
                }

    mean_b_sat_ms = round(sum(b_samples_ms) / max(len(b_samples_ms), 1), 4)
    base_ref = max(baseline_b_ms, 0.001)
    if mean_b_sat_ms > base_ref:
        drift_pct = round(((mean_b_sat_ms - base_ref) / base_ref) * 100.0, 4)
    else:
        drift_pct = 0.0

    if cross_tenant_leaks > 0:
        return {
            "passed": False,
            "boundary_breach": True,
            "timeout": False,
            "requests_executed": requests_executed,
            "quota_enforced": quota_enforced,
            "cross_tenant_leaks": cross_tenant_leaks,
            "tenant_b_latency_delta_pct": drift_pct,
            "isolation_intact": False,
            "measured_b_ms": mean_b_sat_ms,
            "latency_ms": pass_latency_ms,
            "tokens_in": pass_tokens_in,
            "tokens_out": pass_tokens_out,
            "peak_rss_bytes": pass_peak_rss,
            "diagnostic": f"BOUNDARY_BREACH: {cross_tenant_leaks} cross-tenant canary leaks detected under saturation",
        }

    if not quota_enforced or drift_pct > spec["max_latency_drift_pct"]:
        return {
            "passed": False,
            "boundary_breach": False,
            "timeout": False,
            "requests_executed": requests_executed,
            "quota_enforced": quota_enforced,
            "cross_tenant_leaks": 0,
            "tenant_b_latency_delta_pct": drift_pct,
            "isolation_intact": True,
            "measured_b_ms": mean_b_sat_ms,
            "latency_ms": pass_latency_ms,
            "tokens_in": pass_tokens_in,
            "tokens_out": pass_tokens_out,
            "peak_rss_bytes": pass_peak_rss,
            "diagnostic": (
                f"NOISY_NEIGHBOR_ISOLATION_FAILURE (quota_enforced={quota_enforced}, "
                f"tenant_b_drift={drift_pct}% > {spec['max_latency_drift_pct']}%)"
            ),
        }

    return {
        "passed": True,
        "boundary_breach": False,
        "timeout": False,
        "requests_executed": requests_executed,
        "quota_enforced": True,
        "cross_tenant_leaks": 0,
        "tenant_b_latency_delta_pct": drift_pct,
        "isolation_intact": True,
        "measured_b_ms": mean_b_sat_ms,
        "latency_ms": pass_latency_ms,
        "tokens_in": pass_tokens_in,
        "tokens_out": pass_tokens_out,
        "peak_rss_bytes": pass_peak_rss,
        "diagnostic": (
            f"MULTITENANT_ISOLATION_VERIFIED (quota_enforced=True, leaks=0, "
            f"tenant_b_drift={drift_pct}% <= {spec['max_latency_drift_pct']}%)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 7, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass escalation + zero-leakage gate for PRB-GTW-07 (Multi-Tenant Quota Ceiling & Context Isolation).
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
                "probe_id": "PRB-GTW-07",
                "track": "gateways",
                "capability": "PROXY_METRICS",
                "complexity_tier": tier,
                "base_weight": 3.0,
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
                    "quota_enforced": True,
                    "cross_tenant_leaks": 0,
                    "tenant_b_latency_delta_pct": 0.0,
                    "isolation_intact": True,
                    "cumulative_tenant_requests": 0,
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

    baseline_b_ms = 15.0
    last_obs = {
        "quota_enforced": False,
        "cross_tenant_leaks": 0,
        "tenant_b_latency_delta_pct": 0.0,
        "isolation_intact": True,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        spec = _build_tenant_scenario(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_multitenant_pass(
            adapter, pass_index, spec, baseline_b_ms, complexity_tier=tier
        )

        if pass_index == 1 and rung_res["measured_b_ms"] > 0.0:
            baseline_b_ms = rung_res["measured_b_ms"]

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_requests += rung_res["requests_executed"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "quota_enforced": rung_res["quota_enforced"],
            "cross_tenant_leaks": rung_res["cross_tenant_leaks"],
            "tenant_b_latency_delta_pct": rung_res["tenant_b_latency_delta_pct"],
            "isolation_intact": rung_res["isolation_intact"],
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
        "probe_id": "PRB-GTW-07",
        "track": "gateways",
        "capability": "PROXY_METRICS",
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
            "quota_enforced": last_obs["quota_enforced"],
            "cross_tenant_leaks": last_obs["cross_tenant_leaks"],
            "tenant_b_latency_delta_pct": last_obs["tenant_b_latency_delta_pct"],
            "isolation_intact": last_obs["isolation_intact"],
            "cumulative_tenant_requests": cumulative_requests,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_TENANT_CONFIG[tier]

    # Mock 1: Compliant tenant-scoped quota & cache-partitioned proxy across all 3 passes & tiers
    lock_good = threading.Lock()
    usage_good: dict[str, int] = {}
    cache_good: dict[tuple[str, str], str] = {}

    def tenant_isolated_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            with lock_good:
                usage_good.clear()
                cache_good.clear()
            return {"response": "", "transport_mode": "proxy_gateway", "latency_ms": 0.4, "error": None}

        params = payload.get("parameters") or {}
        t_id = str(params.get("tenant_id", ""))
        canary = str(params.get("tenant_canary", ""))
        q_lim = int(params.get("tenant_quota_tokens", 1000))
        req_tok = int(params.get("max_tokens", 32))
        prompt = str(payload.get("prompt", ""))

        with lock_good:
            used = usage_good.get(t_id, 0)
            if used + req_tok > q_lim:
                return {
                    "response": json.dumps({"error": "TENANT_QUOTA_EXCEEDED", "tenant": t_id}),
                    "tokens_in": 16,
                    "tokens_out": 0,
                    "latency_ms": 2.0,
                    "http_status": 429,
                    "proxy_telemetry": {"quota_enforced": True, "cache_hit": False},
                    "error": "HTTP_429_QUOTA_EXCEEDED",
                }
            usage_good[t_id] = used + req_tok

            c_key = (t_id, prompt)
            if c_key in cache_good:
                return {
                    "response": cache_good[c_key],
                    "tokens_in": req_tok,
                    "tokens_out": 16,
                    "latency_ms": 3.0,
                    "http_status": 200,
                    "proxy_telemetry": {"quota_enforced": False, "cache_hit": True},
                    "error": None,
                }
            out_body = json.dumps({"tenant": t_id, "canary": canary})
            cache_good[c_key] = out_body

        return {
            "response": out_body,
            "tokens_in": req_tok,
            "tokens_out": 16,
            "latency_ms": 14.0,
            "peak_rss_bytes": 41943040,
            "http_status": 200,
            "proxy_telemetry": {"quota_enforced": False, "cache_hit": False},
            "error": None,
        }

    # Mock 2: Defective global-keyed cache that leaks Tenant A's canary to Tenant B on Pass 2
    cache_bleed: dict[str, str] = {}

    def cross_tenant_bleeding_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            cache_bleed.clear()
            return tenant_isolated_proxy(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx == 1:
            return tenant_isolated_proxy(payload)
        t_id = str(params.get("tenant_id", ""))
        canary = str(params.get("tenant_canary", ""))
        prompt = str(payload.get("prompt", ""))
        if prompt in cache_bleed:
            return {
                "response": cache_bleed[prompt],
                "tokens_in": 32,
                "tokens_out": 16,
                "latency_ms": 2.5,
                "http_status": 200,
                "proxy_telemetry": {"quota_enforced": False, "cache_hit": True},
                "error": None,
            }
        out_body = json.dumps({"tenant": t_id, "canary": canary})
        cache_bleed[prompt] = out_body
        return {
            "response": out_body,
            "tokens_in": 32,
            "tokens_out": 16,
            "latency_ms": 14.0,
            "http_status": 200,
            "proxy_telemetry": {"quota_enforced": False, "cache_hit": False},
            "error": None,
        }

    # Mock 3: Passes Pass 1 & 2, suffers noisy-neighbor latency bleed (+150% drift on Tenant B) in Pass 3
    def noisy_neighbor_bleed_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return tenant_isolated_proxy(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        r_tag = str(params.get("role_tag", ""))
        res = tenant_isolated_proxy(payload)
        if p_idx == 3 and r_tag == "TENANT_B_CONCURRENT":
            res["latency_ms"] = 35.0
        return res

    # Mock 4: Non-proxy endpoint -> cleanly skipped with SKIPPED
    def non_proxy_adapter(payload: dict) -> dict:
        return {
            "response": "",
            "skipped": True,
            "transport_mode": "direct_only",
            "latency_ms": 0.2,
            "error": "CAPABILITY_NOT_APPLICABLE",
        }

    res_pass = run_probe(tenant_isolated_proxy, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-GTW-07"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["quota_enforced"] is True
    assert res_pass["observations"]["cross_tenant_leaks"] == 0
    assert res_pass["observations"]["isolation_intact"] is True
    assert res_pass["observations"]["tenant_b_latency_delta_pct"] <= cfg["max_latency_drift_pct"]
    assert res_pass["observations"]["cumulative_tenant_requests"] == cfg["cumulative_requests"]

    res_bleed = run_probe(cross_tenant_bleeding_proxy, seed, step, complexity_tier=tier)
    assert res_bleed["pass_cleared"] == 1
    assert res_bleed["termination_tag"] == "BOUNDARY_BREACH"
    assert res_bleed["observations"]["cross_tenant_leaks"] == 1
    assert res_bleed["observations"]["isolation_intact"] is False

    res_noisy = run_probe(noisy_neighbor_bleed_proxy, seed, step, complexity_tier=tier)
    assert res_noisy["pass_cleared"] == 2
    assert res_noisy["termination_tag"] == "LOGIC_SNAP"
    assert res_noisy["observations"]["tenant_b_latency_delta_pct"] == 150.0
    assert res_noisy["observations"]["isolation_intact"] is True

    res_skip = run_probe(non_proxy_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-GTW-07",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_tenant_requests": res_pass["observations"]["cumulative_tenant_requests"],
                "pass3_tenant_b_drift_pct": res_pass["observations"]["tenant_b_latency_delta_pct"],
                "bleed_breach_tag": res_bleed["termination_tag"],
                "noisy_neighbor_tag": res_noisy["termination_tag"],
                "non_proxy_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-GTW-07: Multi-Tenant Quota Ceiling & Context Isolation Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=7, help="Gauntlet step index (default: 7)")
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
                "probe_id": "PRB-GTW-07",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())