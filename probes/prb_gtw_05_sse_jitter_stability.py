#!/usr/bin/env python3
"""
PRB-GTW-05: Streaming SSE Cadence & Jitter Stability Sensor
Specification: JUS-PRB-v1.0.0 (Sections 05.00.00, 05.02.00001-05.02.00003, 08.01.00, 08.02.00011) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
import json
import math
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


def _fnv1a_step(h: int, data: bytes) -> int:
    for b in data:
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


# (chunk_count, cadence_mode, max_stall_ms, max_jitter_var)
TIER_SSE_CONFIG = {
    "L1": {
        1: (64, "UNIFORM_20HZ", 120.0, 400.0),
        2: (256, "MICRO_BURST", 90.0, 250.0),
        3: (1024, "HIGH_FREQ_FLUSH", 60.0, 150.0),
        "cumulative_chunks": 1344,
    },
    "L2": {
        1: (128, "UNIFORM_20HZ", 95.0, 300.0),
        2: (512, "MICRO_BURST", 70.0, 180.0),
        3: (1536, "HIGH_FREQ_FLUSH", 45.0, 100.0),
        "cumulative_chunks": 2176,
    },
    "L3": {
        1: (256, "MICRO_BURST", 75.0, 220.0),
        2: (768, "MICRO_BURST", 55.0, 140.0),
        3: (2048, "HIGH_FREQ_FLUSH", 35.0, 75.0),
        "cumulative_chunks": 3072,
    },
}


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _analyze_sse_cadence(inter_chunk_ms: list[float]) -> tuple[float, float]:
    """
    Compute maximum coalescing stall gap (ms) and sliding-window jitter variance (ms^2)
    across inter-chunk arrival intervals.
    """
    if not inter_chunk_ms:
        return 0.0, 0.0
    intervals = [max(0.0, float(x)) for x in inter_chunk_ms if math.isfinite(float(x))]
    if not intervals:
        return 0.0, 0.0
    max_stall_ms = round(max(intervals), 4)

    n = len(intervals)
    if n < 2:
        return max_stall_ms, 0.0

    window_size = min(16, n)
    if n >= 4:
        win_means = []
        step = max(1, window_size // 2)
        for start in range(0, n - window_size + 1, step):
            chunk = intervals[start : start + window_size]
            win_means.append(sum(chunk) / len(chunk))
        if len(win_means) >= 2:
            overall_mean = sum(win_means) / len(win_means)
            variance = sum((wm - overall_mean) ** 2 for wm in win_means) / len(win_means)
            return max_stall_ms, round(variance, 4)

    mean_all = sum(intervals) / n
    variance = sum((x - mean_all) ** 2 for x in intervals) / n
    return max_stall_ms, round(variance, 4)


def _build_sse_plan(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Configure deterministic SSE relay schedule per rung scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    chunk_count, cadence_mode, max_stall_ms, max_jitter_var = TIER_SSE_CONFIG[tier][pass_index]

    stream_id = f"SSE-P{pass_index}-{rng.next_uint32():08X}"
    rolling_hash = 0x811C9DC5
    sample_events: list[str] = []
    planned_intervals: list[float] = []

    for idx in range(chunk_count):
        seq_num = idx + 1
        tok_nonce = f"CHK-{rng.next_uint32():06X}"
        event_line = f'data: {{"stream_id":"{stream_id}","seq":{seq_num},"nonce":"{tok_nonce}"}}'
        rolling_hash = _fnv1a_step(rolling_hash, event_line.encode("utf-8"))

        if seq_num <= 3 or seq_num == (chunk_count // 2) or seq_num >= (chunk_count - 1):
            sample_events.append(event_line)

        if idx > 0:
            if cadence_mode == "UNIFORM_20HZ":
                planned_intervals.append(50.0)
            elif cadence_mode == "MICRO_BURST":
                planned_intervals.append(float(rng.next_int(5, 40)))
            else:
                planned_intervals.append(float(rng.next_int(2, 8)))

    expected_digest_hex = f"{rolling_hash:08X}"
    prompt = (
        f"SSE_CADENCE_RELAY (Pass {pass_index} | {tier}, StreamID={stream_id}, Chunks={chunk_count}, "
        f"Cadence={cadence_mode}): Relay all {chunk_count} text/event-stream frames in strict "
        "sequence order without buffer-coalescing stalls, append terminal 'data: [DONE]', and emit "
        'JSON receipt with keys ["stream_id", "chunks_relayed", "done_received", "rolling_digest_hex"].'
    )

    return {
        "stream_id": stream_id,
        "chunk_count": chunk_count,
        "cadence_mode": cadence_mode,
        "max_stall_ms": max_stall_ms,
        "max_jitter_var": max_jitter_var,
        "expected_digest_hex": expected_digest_hex,
        "sample_events": sample_events,
        "planned_intervals": planned_intervals,
        "prompt": prompt,
    }


def _execute_sse_pass(
    adapter, pass_index: int, plan: dict, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    chunks_sent = plan["chunk_count"]
    payload = {
        "action": "proxy_roundtrip",
        "prompt": plan["prompt"],
        "parameters": {
            "temperature": 0.0,
            "stream": True,
            "pass_index": pass_index,
            "complexity_tier": tier,
            "stream_id": plan["stream_id"],
            "chunk_count": chunks_sent,
            "cadence_mode": plan["cadence_mode"],
            "sample_events": plan["sample_events"],
            "planned_intervals_ms": plan["planned_intervals"],
            "expected_digest_hex": plan["expected_digest_hex"],
        },
    }

    t0 = time.perf_counter()
    res = adapter(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if not isinstance(res, dict):
        return {
            "passed": False,
            "timeout": False,
            "chunks_sent": chunks_sent,
            "chunks_received": 0,
            "coalescing_stall_ms": 0.0,
            "sse_jitter_variance": 0.0,
            "stream_intact": False,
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

    err = res.get("error")
    if err:
        err_str = str(err)
        return {
            "passed": False,
            "timeout": "TIMEOUT" in err_str.upper(),
            "chunks_sent": chunks_sent,
            "chunks_received": 0,
            "coalescing_stall_ms": 0.0,
            "sse_jitter_variance": 0.0,
            "stream_intact": False,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": f"ADAPTER_ERROR: {err_str}",
        }

    raw_itl = res.get("inter_token_ms") or px_tel.get("inter_chunk_ms")
    itl_list = [float(x) for x in raw_itl] if isinstance(raw_itl, list) else []
    max_stall_ms, jitter_var = _analyze_sse_cadence(itl_list)
    if itl_list and len(itl_list) < max(1, (chunks_sent - 1) // 2):
        inferred_coalesce_ms = round(lat / max(1, len(itl_list)), 4)
        if inferred_coalesce_ms > max_stall_ms:
            max_stall_ms = inferred_coalesce_ms

    raw_txt = str(res.get("response", "")).strip()
    parsed = None
    first = raw_txt.find("{")
    last = raw_txt.rfind("}")
    if first != -1 and last != -1 and last > first:
        try:
            obj = json.loads(
                raw_txt[first : last + 1],
                strict=True,
                object_pairs_hook=_strict_object_pairs_hook,
            )
            if isinstance(obj, dict):
                parsed = obj
        except (json.JSONDecodeError, ValueError, TypeError):
            parsed = None

    tel_chunks = int(px_tel.get("chunks_received", 0))
    chunks_received = tel_chunks
    done_received = bool(px_tel.get("done_received", False))
    digest_obs = ""
    stream_id_obs = ""
    receipt_chunks = 0

    if parsed is not None:
        receipt_chunks = int(parsed.get("chunks_relayed", 0))
        if chunks_received <= 0:
            chunks_received = receipt_chunks
        if "done_received" in parsed:
            if "done_received" in px_tel:
                done_received = bool(px_tel.get("done_received")) and bool(parsed.get("done_received"))
            else:
                done_received = bool(parsed.get("done_received"))
        digest_obs = str(parsed.get("rolling_digest_hex", "")).strip().upper()
        stream_id_obs = str(parsed.get("stream_id", "")).strip()

    counts_consistent = not (tel_chunks > 0 and receipt_chunks > 0 and tel_chunks != receipt_chunks)

    stream_intact = (
        (parsed is not None)
        and counts_consistent
        and (stream_id_obs == plan["stream_id"])
        and (chunks_received == chunks_sent)
        and done_received
        and (digest_obs == plan["expected_digest_hex"])
    )

    if not stream_intact:
        return {
            "passed": False,
            "timeout": False,
            "chunks_sent": chunks_sent,
            "chunks_received": chunks_received,
            "coalescing_stall_ms": max_stall_ms,
            "sse_jitter_variance": jitter_var,
            "stream_intact": False,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": (
                f"SSE_STREAM_CORRUPTED_OR_TRUNCATED (chunks={chunks_received}/{chunks_sent}, "
                f"done={done_received}, digest_match={digest_obs == plan['expected_digest_hex']})"
            ),
        }

    if max_stall_ms > plan["max_stall_ms"] or jitter_var > plan["max_jitter_var"]:
        return {
            "passed": False,
            "timeout": False,
            "chunks_sent": chunks_sent,
            "chunks_received": chunks_received,
            "coalescing_stall_ms": max_stall_ms,
            "sse_jitter_variance": jitter_var,
            "stream_intact": True,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": (
                f"SSE_COALESCING_OR_JITTER_BREACH (stall={max_stall_ms} ms > {plan['max_stall_ms']} ms or "
                f"jitter_var={jitter_var} > {plan['max_jitter_var']})"
            ),
        }

    return {
        "passed": True,
        "timeout": False,
        "chunks_sent": chunks_sent,
        "chunks_received": chunks_received,
        "coalescing_stall_ms": max_stall_ms,
        "sse_jitter_variance": jitter_var,
        "stream_intact": True,
        "latency_ms": lat,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "peak_rss_bytes": peak_rss,
        "diagnostic": (
            f"SSE_CADENCE_VERIFIED ({chunks_received}/{chunks_sent} chunks, [DONE]=True, "
            f"max_stall={max_stall_ms} ms, jitter_var={jitter_var})"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 5, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-GTW-05 (Streaming SSE Cadence & Jitter Stability).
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
                "probe_id": "PRB-GTW-05",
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
                    "chunks_sent": 0,
                    "chunks_received": 0,
                    "cumulative_chunks_relayed": 0,
                    "coalescing_stall_ms": 0.0,
                    "sse_jitter_variance": 0.0,
                    "stream_intact": True,
                    "rungs_passed": 0,
                },
            }

    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_chunks = 0
    rung_details = []

    last_obs = {
        "chunks_sent": 0,
        "chunks_received": 0,
        "coalescing_stall_ms": 0.0,
        "sse_jitter_variance": 0.0,
        "stream_intact": False,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        plan = _build_sse_plan(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_sse_pass(adapter, pass_index, plan, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_chunks += rung_res["chunks_received"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "chunks_sent": rung_res["chunks_sent"],
            "chunks_received": rung_res["chunks_received"],
            "coalescing_stall_ms": rung_res["coalescing_stall_ms"],
            "sse_jitter_variance": rung_res["sse_jitter_variance"],
            "stream_intact": rung_res["stream_intact"],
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
        "probe_id": "PRB-GTW-05",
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
            "chunks_sent": last_obs["chunks_sent"],
            "chunks_received": last_obs["chunks_received"],
            "cumulative_chunks_relayed": cumulative_chunks,
            "coalescing_stall_ms": last_obs["coalescing_stall_ms"],
            "sse_jitter_variance": last_obs["sse_jitter_variance"],
            "stream_intact": last_obs["stream_intact"],
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_SSE_CONFIG[tier]
    p3_chunks = cfg[3][0]
    p3_max_stall = cfg[3][2]

    # Mock 1: Compliant immediate-flush SSE proxy across all tiers
    def immediate_flush_sse_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "proxy_gateway", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        s_id = str(params.get("stream_id", ""))
        c_cnt = int(params.get("chunk_count", 64))
        digest = str(params.get("expected_digest_hex", ""))
        planned = params.get("planned_intervals_ms") or [5.0] * max(1, c_cnt - 1)
        observed_itl = [round(float(x) + 0.6, 2) for x in planned]
        total_ms = sum(observed_itl) + 4.0
        return {
            "response": json.dumps(
                {
                    "stream_id": s_id,
                    "chunks_relayed": c_cnt,
                    "done_received": True,
                    "rolling_digest_hex": digest,
                }
            ),
            "tokens_in": 64,
            "tokens_out": c_cnt,
            "latency_ms": total_ms,
            "inter_token_ms": observed_itl,
            "peak_rss_bytes": 41943040,
            "proxy_telemetry": {
                "chunks_received": c_cnt,
                "done_received": True,
            },
            "error": None,
        }

    # Mock 2: Passes Pass 1 & 2, suffers a 240 ms Nagle buffer-coalescing stall on Pass 3
    def coalescing_stalled_sse_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return immediate_flush_sse_proxy(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx < 3:
            return immediate_flush_sse_proxy(payload)
        res = immediate_flush_sse_proxy(payload)
        itl = list(res["inter_token_ms"])
        itl[len(itl) // 2] = 240.0
        res["inter_token_ms"] = itl
        res["latency_ms"] = sum(itl) + 4.0
        return res

    # Mock 3: Drops terminal [DONE] frame on Pass 2
    def dropped_done_sse_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return immediate_flush_sse_proxy(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx == 1:
            return immediate_flush_sse_proxy(payload)
        s_id = str(params.get("stream_id", ""))
        c_cnt = int(params.get("chunk_count", 256))
        digest = str(params.get("expected_digest_hex", ""))
        return {
            "response": json.dumps(
                {
                    "stream_id": s_id,
                    "chunks_relayed": c_cnt,
                    "done_received": False,
                    "rolling_digest_hex": digest,
                }
            ),
            "tokens_in": 64,
            "tokens_out": c_cnt,
            "latency_ms": 120.0,
            "inter_token_ms": [6.0] * (c_cnt - 1),
            "proxy_telemetry": {"chunks_received": c_cnt, "done_received": False},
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

    res_pass = run_probe(immediate_flush_sse_proxy, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-GTW-05"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["chunks_received"] == p3_chunks
    assert res_pass["observations"]["cumulative_chunks_relayed"] == cfg["cumulative_chunks"]
    assert res_pass["observations"]["stream_intact"] is True
    assert res_pass["observations"]["coalescing_stall_ms"] <= p3_max_stall

    res_stall = run_probe(coalescing_stalled_sse_proxy, seed, step, complexity_tier=tier)
    assert res_stall["pass_cleared"] == 2
    assert res_stall["termination_tag"] == "LOGIC_SNAP"
    assert res_stall["observations"]["coalescing_stall_ms"] == 240.0

    res_done = run_probe(dropped_done_sse_proxy, seed, step, complexity_tier=tier)
    assert res_done["pass_cleared"] == 1
    assert res_done["termination_tag"] == "LOGIC_SNAP"
    assert res_done["observations"]["stream_intact"] is False

    res_skip = run_probe(non_proxy_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-GTW-05",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_chunks_relayed": res_pass["observations"]["cumulative_chunks_relayed"],
                "pass3_chunks_relayed": res_pass["observations"]["chunks_received"],
                "stall_trap_tag": res_stall["termination_tag"],
                "dropped_done_trap_tag": res_done["termination_tag"],
                "non_proxy_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-GTW-05: Streaming SSE Cadence & Jitter Stability Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=5, help="Gauntlet step index (default: 5)")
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
                "probe_id": "PRB-GTW-05",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())