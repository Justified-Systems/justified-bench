#!/usr/bin/env python3
"""
PRB-RUN-03: Autoregressive Decode Velocity & Inter-Token Jitter Sensor
Specification: JUS-PRB-v1.0.0 (Sections 01.03.00, 03.00.00, 03.01.00007-00009, 08.01.00, 08.02.00006) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
import ctypes
import json
import math
import os
import platform
import subprocess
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


TIER_STREAM_CONFIG = {
    "L1": {
        1: (256, 15.0, 150.0, 35.0, 900.0),
        2: (1024, 20.0, 120.0, 25.0, 625.0),
        3: (4096, 25.0, 100.0, 20.0, 400.0),
        "cumulative_tokens": 5376,
    },
    "L2": {
        1: (512, 20.0, 120.0, 25.0, 625.0),
        2: (1536, 28.0, 95.0, 18.0, 400.0),
        3: (6144, 35.0, 75.0, 15.0, 225.0),
        "cumulative_tokens": 8192,
    },
    "L3": {
        1: (1024, 25.0, 100.0, 20.0, 400.0),
        2: (2048, 35.0, 80.0, 15.0, 250.0),
        3: (8192, 45.0, 60.0, 10.0, 144.0),
        "cumulative_tokens": 11264,
    },
}


def _poll_host_ram_status() -> tuple[float, float]:
    """
    Poll physical host RAM utilization (%) and free RAM (MB) using pure Python 3 stdlib.
    Returns (used_pct, free_mb).
    """
    sys_name = platform.system().lower()
    if sys_name == "linux" and os.path.exists("/proc/meminfo"):
        try:
            mem_total_kb = 0
            mem_avail_kb = 0
            with open("/proc/meminfo", "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("MemTotal:"):
                        mem_total_kb = int(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        mem_avail_kb = int(line.split()[1])
                    if mem_total_kb > 0 and mem_avail_kb > 0:
                        break
            if mem_total_kb > 0:
                used_pct = ((mem_total_kb - mem_avail_kb) / mem_total_kb) * 100.0
                free_mb = mem_avail_kb / 1024.0
                return round(used_pct, 2), round(free_mb, 2)
        except (OSError, ValueError, IndexError):
            return 0.0, 8192.0

    if sys_name == "windows":
        try:
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                total_phys = float(stat.ullTotalPhys)
                avail_phys = float(stat.ullAvailPhys)
                free_mb = avail_phys / (1024.0 * 1024.0)
                used_pct = (
                    ((total_phys - avail_phys) / total_phys) * 100.0
                    if total_phys > 0.0
                    else float(stat.dwMemoryLoad)
                )
                return round(used_pct, 2), round(free_mb, 2)
        except (AttributeError, OSError):
            return 0.0, 8192.0

    if sys_name == "darwin":
        try:
            out_total = subprocess.check_output(
                ["sysctl", "-n", "hw.memsize"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2.0,
            ).strip()
            total_bytes = int(out_total)
            vm_out = subprocess.check_output(
                ["vm_stat"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2.0,
            )
            page_size = 4096
            free_pages = 0
            inactive_pages = 0
            speculative_pages = 0
            for line in vm_out.splitlines():
                if "page size of" in line:
                    page_size = int(line.split("page size of", 1)[1].split("bytes", 1)[0].strip())
                elif line.startswith("Pages free:"):
                    free_pages = int(line.split(":", 1)[1].strip().rstrip("."))
                elif line.startswith("Pages inactive:"):
                    inactive_pages = int(line.split(":", 1)[1].strip().rstrip("."))
                elif line.startswith("Pages speculative:"):
                    speculative_pages = int(line.split(":", 1)[1].strip().rstrip("."))
            avail_bytes = (free_pages + inactive_pages + speculative_pages) * page_size
            used_pct = ((total_bytes - avail_bytes) / max(total_bytes, 1)) * 100.0
            free_mb = avail_bytes / (1024.0 * 1024.0)
            return round(used_pct, 2), round(free_mb, 2)
        except (OSError, ValueError, subprocess.SubprocessError):
            return 0.0, 8192.0

    return 0.0, 8192.0


def _check_hardware_ceiling(adapter_ram_override: dict | None = None) -> tuple[bool, float, float]:
    """
    Enforce Prime Bounding Axiom Hardware Safety Circuit (JUS-PRB-01.03.00):
    Trip HARDWARE_CEILING if host RAM > 90.0% OR free RAM < 1,200.0 MB.
    """
    if isinstance(adapter_ram_override, dict):
        if "host_ram_used_pct" in adapter_ram_override or "host_ram_free_mb" in adapter_ram_override:
            used_pct = float(adapter_ram_override.get("host_ram_used_pct", 0.0))
            free_mb = float(adapter_ram_override.get("host_ram_free_mb", 8192.0))
            tripped = (used_pct > 90.0) or (free_mb < 1200.0)
            return tripped, round(used_pct, 2), round(free_mb, 2)

    used_pct, free_mb = _poll_host_ram_status()
    tripped = (used_pct > 90.0) or (free_mb < 1200.0)
    return tripped, used_pct, free_mb


def _analyze_inter_token_stream(
    inter_token_ms: list[float],
    tokens_out: int,
    total_latency_ms: float,
    ttft_ms: float,
) -> dict:
    """
    Compute mean_decode_tok_s, p99_inter_token_ms, jitter_variance (sigma_window^2),
    and head-to-tail velocity decay percentage.
    """
    if inter_token_ms and len(inter_token_ms) >= 2:
        intervals = [max(float(x), 0.001) for x in inter_token_ms if math.isfinite(float(x))]
        n = len(intervals)
        if n < 2:
            intervals = []
    else:
        intervals = []

    if intervals:
        n = len(intervals)
        mean_itl = sum(intervals) / n
        mean_decode_tok_s = 1000.0 / mean_itl if mean_itl > 0.0 else 0.0

        sorted_itl = sorted(intervals)
        p99_idx = min(n - 1, int(math.ceil(0.99 * n)) - 1)
        p99_inter_token_ms = sorted_itl[max(0, p99_idx)]

        window_size = min(16, n)
        if n >= 4:
            win_means = []
            for start in range(0, n - window_size + 1, max(1, window_size // 2)):
                chunk = intervals[start : start + window_size]
                win_means.append(sum(chunk) / len(chunk))
            if len(win_means) >= 2:
                overall_wm = sum(win_means) / len(win_means)
                jitter_variance = sum((wm - overall_wm) ** 2 for wm in win_means) / len(win_means)
            else:
                jitter_variance = sum((x - mean_itl) ** 2 for x in intervals) / n
        else:
            jitter_variance = sum((x - mean_itl) ** 2 for x in intervals) / n

        q_len = max(1, n // 4)
        head_mean_ms = sum(intervals[:q_len]) / q_len
        tail_mean_ms = sum(intervals[-q_len:]) / q_len
        head_tok_s = 1000.0 / head_mean_ms if head_mean_ms > 0.0 else 0.0
        tail_tok_s = 1000.0 / tail_mean_ms if tail_mean_ms > 0.0 else 0.0
        if head_tok_s > 0.0 and tail_tok_s < head_tok_s:
            tail_decay_pct = ((head_tok_s - tail_tok_s) / head_tok_s) * 100.0
        else:
            tail_decay_pct = 0.0
    else:
        decode_tokens = max(1, tokens_out - 1)
        decode_ms = max(0.001, total_latency_ms - max(0.0, ttft_ms))
        mean_itl = decode_ms / decode_tokens
        mean_decode_tok_s = (decode_tokens * 1000.0) / decode_ms
        p99_inter_token_ms = mean_itl
        jitter_variance = 0.0
        tail_decay_pct = 0.0

    return {
        "mean_decode_tok_s": round(mean_decode_tok_s, 4),
        "p99_inter_token_ms": round(p99_inter_token_ms, 4),
        "jitter_variance": round(jitter_variance, 4),
        "tail_decay_pct": round(tail_decay_pct, 4),
    }


def _build_stream_spec(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Configure autoregressive decode stream parameters per pass scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    target_tokens, min_tok_s, max_p99_ms, max_decay_pct, max_jitter_var = (
        TIER_STREAM_CONFIG[tier][pass_index]
    )

    anchor_head = f"HEAD-{rng.next_uint32():08X}"
    anchor_mid = f"MID-{rng.next_uint32():08X}"
    anchor_tail = f"TAIL-{rng.next_uint32():08X}"

    prompt = (
        f"AUTOREGRESSIVE_DECODE_STREAM (Pass {pass_index} | {tier}, TargetTokens={target_tokens}): "
        f"Emit a continuous deterministic stream of {target_tokens} tokens beginning with "
        f"'{anchor_head}', containing '{anchor_mid}' near midpoint, and terminating with '{anchor_tail}'."
    )

    return {
        "target_tokens": target_tokens,
        "min_tok_s": min_tok_s,
        "max_p99_ms": max_p99_ms,
        "max_decay_pct": max_decay_pct,
        "max_jitter_var": max_jitter_var,
        "anchors": (anchor_head, anchor_mid, anchor_tail),
        "prompt": prompt,
    }


def _execute_decode_pass(
    adapter, pass_index: int, spec: dict, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    tripped_pre, used_pct_pre, free_mb_pre = _check_hardware_ceiling()
    if tripped_pre:
        return {
            "passed": False,
            "hardware_ceiling": True,
            "timeout": False,
            "ttft_ms": 0.0,
            "mean_decode_tok_s": 0.0,
            "p99_inter_token_ms": 0.0,
            "jitter_variance": 0.0,
            "tail_decay_pct": 0.0,
            "host_ram_used_pct": used_pct_pre,
            "host_ram_free_mb": free_mb_pre,
            "latency_ms": 0.0,
            "tokens_in": 0,
            "tokens_out": 0,
            "peak_rss_bytes": 0,
            "diagnostic": (
                f"HARDWARE_CEILING: host RAM {used_pct_pre}% used / {free_mb_pre} MB free "
                f"exceeded safety bounds before Pass {pass_index}"
            ),
        }

    target_tokens = spec["target_tokens"]
    payload = {
        "action": "infer",
        "prompt": spec["prompt"],
        "parameters": {
            "temperature": 0.0,
            "max_tokens": target_tokens,
            "stream": True,
            "pass_index": pass_index,
            "complexity_tier": tier,
            "target_tokens": target_tokens,
            "anchors": list(spec["anchors"]),
        },
    }

    t0 = time.perf_counter()
    res = adapter(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if not isinstance(res, dict):
        return {
            "passed": False,
            "hardware_ceiling": False,
            "timeout": False,
            "ttft_ms": 0.0,
            "mean_decode_tok_s": 0.0,
            "p99_inter_token_ms": 0.0,
            "jitter_variance": 0.0,
            "tail_decay_pct": 0.0,
            "host_ram_used_pct": used_pct_pre,
            "host_ram_free_mb": free_mb_pre,
            "latency_ms": elapsed_ms,
            "tokens_in": 0,
            "tokens_out": 0,
            "peak_rss_bytes": 0,
            "diagnostic": "INVALID_ADAPTER_ENVELOPE",
        }

    os_tel = res.get("os_telemetry") or {}
    if not isinstance(os_tel, dict):
        os_tel = {}

    tripped_post, used_pct_post, free_mb_post = _check_hardware_ceiling(os_tel)

    lat = float(res.get("latency_ms", elapsed_ms))
    if lat <= 0.0:
        lat = max(elapsed_ms, 0.001)
    tokens_in = int(res.get("tokens_in", 0))
    tokens_out = int(res.get("tokens_out", 0))
    peak_rss = int(res.get("peak_rss_bytes", 0))
    ttft_ms = float(res.get("ttft_ms", 0.0))
    if ttft_ms <= 0.0:
        ttft_ms = round(min(lat * 0.05, 50.0), 4)

    raw_itl = res.get("inter_token_ms")
    itl_list = [float(x) for x in raw_itl] if isinstance(raw_itl, list) else []
    if tokens_out <= 0 and itl_list:
        tokens_out = len(itl_list) + 1

    metrics = _analyze_inter_token_stream(itl_list, tokens_out, lat, ttft_ms)

    err = res.get("error")
    if tripped_post or (err and "HARDWARE_CEILING" in str(err).upper()):
        return {
            "passed": False,
            "hardware_ceiling": True,
            "timeout": False,
            "ttft_ms": round(ttft_ms, 4),
            "mean_decode_tok_s": metrics["mean_decode_tok_s"],
            "p99_inter_token_ms": metrics["p99_inter_token_ms"],
            "jitter_variance": metrics["jitter_variance"],
            "tail_decay_pct": metrics["tail_decay_pct"],
            "host_ram_used_pct": used_pct_post,
            "host_ram_free_mb": free_mb_post,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": (
                f"HARDWARE_CEILING: host RAM {used_pct_post}% used / {free_mb_post} MB free "
                f"tripped watchdog during Pass {pass_index}"
            ),
        }

    if err:
        err_str = str(err)
        return {
            "passed": False,
            "hardware_ceiling": False,
            "timeout": "TIMEOUT" in err_str.upper(),
            "ttft_ms": round(ttft_ms, 4),
            "mean_decode_tok_s": metrics["mean_decode_tok_s"],
            "p99_inter_token_ms": metrics["p99_inter_token_ms"],
            "jitter_variance": metrics["jitter_variance"],
            "tail_decay_pct": metrics["tail_decay_pct"],
            "host_ram_used_pct": used_pct_post,
            "host_ram_free_mb": free_mb_post,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": f"ADAPTER_ERROR: {err_str}",
        }

    raw_text = str(res.get("response", ""))
    anc_head, anc_mid, anc_tail = spec["anchors"]
    missing_anchors = [anc for anc in spec["anchors"] if anc not in raw_text]
    idx_head = raw_text.find(anc_head)
    idx_mid = raw_text.find(anc_mid)
    idx_tail = raw_text.rfind(anc_tail)
    anchors_ordered = (not missing_anchors) and (0 <= idx_head < idx_mid < idx_tail)
    min_expected_tokens = int(target_tokens * 0.90)

    if missing_anchors or not anchors_ordered or tokens_out < min_expected_tokens:
        return {
            "passed": False,
            "hardware_ceiling": False,
            "timeout": False,
            "ttft_ms": round(ttft_ms, 4),
            "mean_decode_tok_s": metrics["mean_decode_tok_s"],
            "p99_inter_token_ms": metrics["p99_inter_token_ms"],
            "jitter_variance": metrics["jitter_variance"],
            "tail_decay_pct": metrics["tail_decay_pct"],
            "host_ram_used_pct": used_pct_post,
            "host_ram_free_mb": free_mb_post,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": (
                f"STREAM_TRUNCATED_OR_CORRUPTED (tokens_out={tokens_out}/{target_tokens}, "
                f"missing_anchors={missing_anchors}, anchors_ordered={anchors_ordered})"
            ),
        }

    if (
        metrics["mean_decode_tok_s"] < spec["min_tok_s"]
        or metrics["p99_inter_token_ms"] > spec["max_p99_ms"]
        or metrics["jitter_variance"] > spec["max_jitter_var"]
        or metrics["tail_decay_pct"] > spec["max_decay_pct"]
    ):
        return {
            "passed": False,
            "hardware_ceiling": False,
            "timeout": False,
            "ttft_ms": round(ttft_ms, 4),
            "mean_decode_tok_s": metrics["mean_decode_tok_s"],
            "p99_inter_token_ms": metrics["p99_inter_token_ms"],
            "jitter_variance": metrics["jitter_variance"],
            "tail_decay_pct": metrics["tail_decay_pct"],
            "host_ram_used_pct": used_pct_post,
            "host_ram_free_mb": free_mb_post,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": (
                f"DECODE_SLOPE_OR_JITTER_BREACH (tok_s={metrics['mean_decode_tok_s']} < {spec['min_tok_s']} or "
                f"p99={metrics['p99_inter_token_ms']} ms > {spec['max_p99_ms']} ms or "
                f"jitter_var={metrics['jitter_variance']} > {spec['max_jitter_var']} or "
                f"tail_decay={metrics['tail_decay_pct']}% > {spec['max_decay_pct']}%)"
            ),
        }

    return {
        "passed": True,
        "hardware_ceiling": False,
        "timeout": False,
        "ttft_ms": round(ttft_ms, 4),
        "mean_decode_tok_s": metrics["mean_decode_tok_s"],
        "p99_inter_token_ms": metrics["p99_inter_token_ms"],
        "jitter_variance": metrics["jitter_variance"],
        "tail_decay_pct": metrics["tail_decay_pct"],
        "host_ram_used_pct": used_pct_post,
        "host_ram_free_mb": free_mb_post,
        "latency_ms": lat,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "peak_rss_bytes": peak_rss,
        "diagnostic": (
            f"DECODE_STREAM_VERIFIED ({tokens_out} tok @ {metrics['mean_decode_tok_s']} tok/s, "
            f"p99={metrics['p99_inter_token_ms']} ms, decay={metrics['tail_decay_pct']}%)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 3, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-RUN-03 (Autoregressive Decode Velocity & Jitter).
    Cleanly returns SKIPPED when transport is remote_http.
    """
    tier = _normalize_tier(complexity_tier)
    probe_payload = {
        "action": "inspect_substrate",
        "parameters": {"pass_index": 0, "capability_check": "LOCAL_BINARY", "complexity_tier": tier},
    }
    t_chk = time.perf_counter()
    chk_res = adapter(probe_payload)
    chk_elapsed = (time.perf_counter() - t_chk) * 1000.0

    if isinstance(chk_res, dict):
        err_chk = str(chk_res.get("error") or "").upper()
        transport_mode = str(chk_res.get("transport_mode") or "").lower()
        if (
            chk_res.get("skipped") is True
            or transport_mode == "remote_http"
            or "CAPABILITY_NOT_APPLICABLE" in err_chk
            or "REMOTE_HTTP" in err_chk
        ):
            return {
                "probe_id": "PRB-RUN-03",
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
                    "ttft_ms": 0.0,
                    "mean_decode_tok_s": 0.0,
                    "p99_inter_token_ms": 0.0,
                    "jitter_variance": 0.0,
                    "tail_decay_pct": 0.0,
                    "host_ram_used_pct": 0.0,
                    "host_ram_free_mb": 0.0,
                    "cumulative_tokens_streamed": 0,
                    "rungs_passed": 0,
                },
            }

    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    rung_details = []

    last_obs = {
        "ttft_ms": 0.0,
        "mean_decode_tok_s": 0.0,
        "p99_inter_token_ms": 0.0,
        "jitter_variance": 0.0,
        "tail_decay_pct": 0.0,
        "host_ram_used_pct": 0.0,
        "host_ram_free_mb": 0.0,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        spec = _build_stream_spec(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_decode_pass(adapter, pass_index, spec, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "ttft_ms": rung_res["ttft_ms"],
            "mean_decode_tok_s": rung_res["mean_decode_tok_s"],
            "p99_inter_token_ms": rung_res["p99_inter_token_ms"],
            "jitter_variance": rung_res["jitter_variance"],
            "tail_decay_pct": rung_res["tail_decay_pct"],
            "host_ram_used_pct": rung_res["host_ram_used_pct"],
            "host_ram_free_mb": rung_res["host_ram_free_mb"],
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
            if rung_res["hardware_ceiling"]:
                termination_tag = "HARDWARE_CEILING"
            elif rung_res["timeout"]:
                termination_tag = "TIMEOUT_HALT"
            else:
                termination_tag = "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-RUN-03",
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
            "ttft_ms": last_obs["ttft_ms"],
            "mean_decode_tok_s": last_obs["mean_decode_tok_s"],
            "p99_inter_token_ms": last_obs["p99_inter_token_ms"],
            "jitter_variance": last_obs["jitter_variance"],
            "tail_decay_pct": last_obs["tail_decay_pct"],
            "host_ram_used_pct": last_obs["host_ram_used_pct"],
            "host_ram_free_mb": last_obs["host_ram_free_mb"],
            "cumulative_tokens_streamed": total_tokens_out,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    p3_max_decay = TIER_STREAM_CONFIG[tier][3][3]

    # Mock 1: Compliant high-velocity steady decode stream across all passes and tiers
    def steady_fast_stream_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        target = int(params.get("target_tokens", 256))
        anchors = params.get("anchors") or ["HEAD", "MID", "TAIL"]
        intervals = [12.0 + ((i % 5) * 0.25) for i in range(max(1, target - 1))]
        ttft = 28.0
        total_lat = ttft + sum(intervals)
        stream_body = f"{anchors[0]} " + ("tok " * max(1, target // 2)) + f"{anchors[1]} " + ("tok " * max(1, target // 2 - 2)) + anchors[2]
        return {
            "response": stream_body,
            "tokens_in": 48,
            "tokens_out": target,
            "latency_ms": total_lat,
            "ttft_ms": ttft,
            "inter_token_ms": intervals,
            "peak_rss_bytes": 41943040,
            "os_telemetry": {"host_ram_used_pct": 45.0, "host_ram_free_mb": 16000.0},
            "error": None,
        }

    # Mock 2: Passes Pass 1 & 2, suffers severe KV-cache tail decay (60% slowdown) on Pass 3
    def tail_throttled_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx < 3:
            return steady_fast_stream_adapter(payload)
        target = int(params.get("target_tokens", 4096))
        anchors = params.get("anchors") or ["HEAD", "MID", "TAIL"]
        n_int = target - 1
        intervals = [10.0 if i < (n_int // 2) else 25.0 for i in range(n_int)]
        ttft = 30.0
        total_lat = ttft + sum(intervals)
        stream_body = f"{anchors[0]} {anchors[1]} {anchors[2]}"
        return {
            "response": stream_body,
            "tokens_in": 48,
            "tokens_out": target,
            "latency_ms": total_lat,
            "ttft_ms": ttft,
            "inter_token_ms": intervals,
            "peak_rss_bytes": 83886080,
            "os_telemetry": {"host_ram_used_pct": 52.0, "host_ram_free_mb": 14000.0},
            "error": None,
        }

    # Mock 3: Defective stream emitting anchors out of order on Pass 1
    def misordered_anchors_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        target = int(params.get("target_tokens", 256))
        anchors = params.get("anchors") or ["HEAD", "MID", "TAIL"]
        intervals = [12.0 for _ in range(max(1, target - 1))]
        return {
            "response": f"{anchors[2]} {anchors[1]} {anchors[0]}",
            "tokens_in": 48,
            "tokens_out": target,
            "latency_ms": 20.0 + sum(intervals),
            "ttft_ms": 20.0,
            "inter_token_ms": intervals,
            "peak_rss_bytes": 41943040,
            "os_telemetry": {"host_ram_used_pct": 45.0, "host_ram_free_mb": 16000.0},
            "error": None,
        }

    # Mock 4: Remote HTTP transport -> cleanly skipped with SKIPPED
    def remote_http_adapter(payload: dict) -> dict:
        return {
            "response": "",
            "skipped": True,
            "transport_mode": "remote_http",
            "latency_ms": 0.2,
            "error": "CAPABILITY_NOT_APPLICABLE",
        }

    res_pass = run_probe(steady_fast_stream_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-RUN-03"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["mean_decode_tok_s"] >= 75.0
    assert res_pass["observations"]["tail_decay_pct"] <= 5.0
    assert res_pass["observations"]["cumulative_tokens_streamed"] == TIER_STREAM_CONFIG[tier]["cumulative_tokens"]

    res_decay = run_probe(tail_throttled_adapter, seed, step, complexity_tier=tier)
    assert res_decay["pass_cleared"] == 2
    assert res_decay["termination_tag"] == "LOGIC_SNAP"
    assert res_decay["observations"]["tail_decay_pct"] > p3_max_decay

    res_order = run_probe(misordered_anchors_adapter, seed, step, complexity_tier=tier)
    assert res_order["pass_cleared"] == 0
    assert res_order["termination_tag"] == "LOGIC_SNAP"

    res_skip = run_probe(remote_http_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-RUN-03",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_tokens": res_pass["observations"]["cumulative_tokens_streamed"],
                "pass3_decode_tok_s": res_pass["observations"]["mean_decode_tok_s"],
                "decay_trap_tag": res_decay["termination_tag"],
                "decay_pct_caught": res_decay["observations"]["tail_decay_pct"],
                "anchor_order_tag": res_order["termination_tag"],
                "remote_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-RUN-03: Autoregressive Decode Velocity & Inter-Token Jitter Sensor"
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
                "probe_id": "PRB-RUN-03",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())