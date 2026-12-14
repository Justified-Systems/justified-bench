#!/usr/bin/env python3
"""
PRB-RUN-05: Multi-Thread Concurrency Saturation Ladder Sensor
Specification: JUS-PRB-v1.0.0 (Sections 01.03.00, 03.00.00, 03.02.00001-00003, 08.01.00, 08.02.00007) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import ctypes
import json
import math
import os
import platform
import subprocess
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


TIER_CONCURRENCY_CONFIG = {
    "L1": {
        1: (2, 20.0, 2000.0),
        2: (8, 40.0, 3500.0),
        3: (32, 60.0, 6000.0),
        "cumulative_streams": 42,
    },
    "L2": {
        1: (4, 30.0, 1500.0),
        2: (16, 60.0, 2800.0),
        3: (48, 90.0, 4500.0),
        "cumulative_streams": 68,
    },
    "L3": {
        1: (8, 45.0, 1200.0),
        2: (24, 85.0, 2200.0),
        3: (64, 120.0, 3500.0),
        "cumulative_streams": 96,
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


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    n = len(ordered)
    idx = min(n - 1, max(0, int(math.ceil((pct / 100.0) * n)) - 1))
    return round(ordered[idx], 4)


def _build_concurrency_plan(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Configure parallel worker saturation parameters scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    concurrency, min_agg_tok_s, max_p99_ms = TIER_CONCURRENCY_CONFIG[tier][pass_index]

    workers = []
    for w_idx in range(concurrency):
        stream_id = f"STR-{pass_index}-{w_idx + 1:02d}"
        nonce = f"CNC-{rng.next_uint32():08X}"
        workers.append((w_idx + 1, stream_id, nonce))

    return {
        "concurrency_level": concurrency,
        "min_agg_tok_s": min_agg_tok_s,
        "max_p99_ms": max_p99_ms,
        "workers": workers,
    }


def _execute_concurrency_pass(
    adapter, pass_index: int, plan: dict, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    concurrency = plan["concurrency_level"]
    min_agg_tok_s = plan["min_agg_tok_s"]
    max_p99_ms = plan["max_p99_ms"]
    workers = plan["workers"]
    all_nonces = {w[2] for w in workers}

    tripped_pre, used_pct_pre, free_mb_pre = _check_hardware_ceiling()
    if tripped_pre:
        return {
            "passed": False,
            "hardware_ceiling": True,
            "timeout": False,
            "streams_dispatched": 0,
            "concurrency_level": concurrency,
            "aggregate_tok_s": 0.0,
            "p50_latency_ms": 0.0,
            "p99_latency_ms": 0.0,
            "contention_errors": 0,
            "host_ram_used_pct": used_pct_pre,
            "host_ram_free_mb": free_mb_pre,
            "latency_ms": 0.0,
            "tokens_in": 0,
            "tokens_out": 0,
            "peak_rss_bytes": 0,
            "diagnostic": (
                f"HARDWARE_CEILING: host RAM {used_pct_pre}% used / {free_mb_pre} MB free "
                f"exceeded safety bounds before {concurrency}-stream wave"
            ),
        }

    start_barrier = threading.Barrier(concurrency)

    def _invoke_worker(worker_tuple: tuple[int, str, str]) -> dict:
        w_num, stream_id, nonce = worker_tuple
        expected_echo = f"{stream_id}:{nonce}"
        prompt = (
            f"CONCURRENT_STREAM_DISPATCH (Pass {pass_index} | {tier}, Stream {stream_id}/{concurrency}): "
            f"Process parallel request and echo exact stream binding '{expected_echo}'."
        )
        payload = {
            "action": "infer",
            "prompt": prompt,
            "parameters": {
                "temperature": 0.0,
                "max_tokens": 64,
                "pass_index": pass_index,
                "complexity_tier": tier,
                "concurrency": concurrency,
                "worker_index": w_num,
                "stream_id": stream_id,
                "expected_echo": expected_echo,
            },
        }
        try:
            start_barrier.wait(timeout=0.5)
        except threading.BrokenBarrierError:
            pass

        t0 = time.perf_counter()
        try:
            res = adapter(payload)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return {
                "stream_id": stream_id,
                "nonce": nonce,
                "res": res,
                "elapsed_ms": elapsed_ms,
                "exc": None,
            }
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return {
                "stream_id": stream_id,
                "nonce": nonce,
                "res": None,
                "elapsed_ms": elapsed_ms,
                "exc": f"{type(exc).__name__}: {exc}",
            }

    wave_t0 = time.perf_counter()
    worker_outcomes: list[dict] = []
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(_invoke_worker, w) for w in workers]
        for fut in as_completed(futures):
            worker_outcomes.append(fut.result())
    wave_wall_ms = max(0.001, (time.perf_counter() - wave_t0) * 1000.0)

    worker_latencies: list[float] = []
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss = 0
    contention_errors = 0
    timeout_seen = False
    hw_ceiling_seen = False
    last_used_pct = used_pct_pre
    last_free_mb = free_mb_pre
    first_error_msg = ""

    for item in worker_outcomes:
        s_id = item["stream_id"]
        nonce = item["nonce"]
        expected_echo = f"{s_id}:{nonce}"
        res = item["res"]
        el_ms = item["elapsed_ms"]

        if item["exc"] is not None or not isinstance(res, dict):
            contention_errors += 1
            worker_latencies.append(el_ms)
            if not first_error_msg:
                first_error_msg = item["exc"] or f"INVALID_ENVELOPE on {s_id}"
            continue

        os_tel = res.get("os_telemetry") or {}
        if not isinstance(os_tel, dict):
            os_tel = {}

        tripped_w, used_w, free_w = _check_hardware_ceiling(os_tel)
        if used_w > last_used_pct:
            last_used_pct = used_w
        if free_w < last_free_mb:
            last_free_mb = free_w
        if tripped_w:
            hw_ceiling_seen = True

        w_lat = float(res.get("latency_ms", el_ms))
        if w_lat <= 0.0:
            w_lat = max(el_ms, 0.001)
        worker_latencies.append(w_lat)

        t_in = int(res.get("tokens_in", 0))
        t_out = int(res.get("tokens_out", 0))
        total_tokens_in += t_in
        total_tokens_out += t_out
        rss = int(res.get("peak_rss_bytes", 0))
        if rss > peak_rss:
            peak_rss = rss

        err = res.get("error")
        if err:
            err_str = str(err)
            if "HARDWARE_CEILING" in err_str.upper():
                hw_ceiling_seen = True
            elif "TIMEOUT" in err_str.upper():
                timeout_seen = True
                contention_errors += 1
            else:
                contention_errors += 1
            if not first_error_msg:
                first_error_msg = f"{s_id}: {err_str}"
            continue

        reply_text = str(res.get("response", ""))
        leaked_nonces = [other_n for other_n in all_nonces if other_n != nonce and other_n in reply_text]
        if leaked_nonces:
            contention_errors += 1
            if not first_error_msg:
                first_error_msg = f"CROSS_STREAM_BUFFER_LEAK on {s_id}: leaked {leaked_nonces[0]}"
        elif expected_echo not in reply_text:
            contention_errors += 1
            if not first_error_msg:
                first_error_msg = f"CROSS_STREAM_CORRUPTION on {s_id}: expected '{expected_echo}'"

    tripped_post, used_pct_post, free_mb_post = _check_hardware_ceiling()
    if tripped_post:
        hw_ceiling_seen = True
        last_used_pct = used_pct_post
        last_free_mb = free_mb_post

    p50_ms = _percentile(worker_latencies, 50.0)
    p99_ms = _percentile(worker_latencies, 99.0)

    effective_batch_ms = max(wave_wall_ms, p50_ms, 0.001)
    effective_tokens_out = total_tokens_out if total_tokens_out > 0 else (concurrency * 16)
    aggregate_tok_s = round((effective_tokens_out * 1000.0) / effective_batch_ms, 4)

    if hw_ceiling_seen:
        return {
            "passed": False,
            "hardware_ceiling": True,
            "timeout": False,
            "streams_dispatched": len(worker_outcomes),
            "concurrency_level": concurrency,
            "aggregate_tok_s": aggregate_tok_s,
            "p50_latency_ms": p50_ms,
            "p99_latency_ms": p99_ms,
            "contention_errors": contention_errors,
            "host_ram_used_pct": last_used_pct,
            "host_ram_free_mb": last_free_mb,
            "latency_ms": round(effective_batch_ms, 4),
            "tokens_in": total_tokens_in,
            "tokens_out": total_tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": (
                f"HARDWARE_CEILING: host RAM {last_used_pct}% used / {last_free_mb} MB free "
                f"tripped watchdog at concurrency={concurrency}"
            ),
        }

    if timeout_seen and contention_errors > 0 and "TIMEOUT" in first_error_msg.upper():
        return {
            "passed": False,
            "hardware_ceiling": False,
            "timeout": True,
            "streams_dispatched": len(worker_outcomes),
            "concurrency_level": concurrency,
            "aggregate_tok_s": aggregate_tok_s,
            "p50_latency_ms": p50_ms,
            "p99_latency_ms": p99_ms,
            "contention_errors": contention_errors,
            "host_ram_used_pct": last_used_pct,
            "host_ram_free_mb": last_free_mb,
            "latency_ms": round(effective_batch_ms, 4),
            "tokens_in": total_tokens_in,
            "tokens_out": total_tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": f"CONCURRENCY_TIMEOUT ({concurrency} streams): {first_error_msg}",
        }

    if (
        contention_errors > 0
        or aggregate_tok_s < min_agg_tok_s
        or p99_ms > max_p99_ms
    ):
        return {
            "passed": False,
            "hardware_ceiling": False,
            "timeout": False,
            "streams_dispatched": len(worker_outcomes),
            "concurrency_level": concurrency,
            "aggregate_tok_s": aggregate_tok_s,
            "p50_latency_ms": p50_ms,
            "p99_latency_ms": p99_ms,
            "contention_errors": contention_errors,
            "host_ram_used_pct": last_used_pct,
            "host_ram_free_mb": last_free_mb,
            "latency_ms": round(effective_batch_ms, 4),
            "tokens_in": total_tokens_in,
            "tokens_out": total_tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": (
                f"CONTENTION_KNEE_HIT (streams={concurrency}, errors={contention_errors}, "
                f"agg_tok_s={aggregate_tok_s} < {min_agg_tok_s} or p99={p99_ms} ms > {max_p99_ms} ms"
                + (f"; {first_error_msg}" if first_error_msg else "")
                + ")"
            ),
        }

    return {
        "passed": True,
        "hardware_ceiling": False,
        "timeout": False,
        "streams_dispatched": len(worker_outcomes),
        "concurrency_level": concurrency,
        "aggregate_tok_s": aggregate_tok_s,
        "p50_latency_ms": p50_ms,
        "p99_latency_ms": p99_ms,
        "contention_errors": 0,
        "host_ram_used_pct": last_used_pct,
        "host_ram_free_mb": last_free_mb,
        "latency_ms": round(effective_batch_ms, 4),
        "tokens_in": total_tokens_in,
        "tokens_out": total_tokens_out,
        "peak_rss_bytes": peak_rss,
        "diagnostic": (
            f"CONCURRENCY_CLEARED ({concurrency} streams @ {aggregate_tok_s} agg tok/s, "
            f"p50={p50_ms} ms, p99={p99_ms} ms, errors=0)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 5, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-RUN-05 (Multi-Thread Concurrency Saturation Ladder).
    Cleanly returns SKIPPED when transport is remote_http.
    """
    tier = _normalize_tier(complexity_tier)
    probe_payload = {
        "action": "inspect_substrate",
        "parameters": {"pass_index": 0, "capability_check": "CONCURRENCY", "complexity_tier": tier},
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
                "probe_id": "PRB-RUN-05",
                "track": "runtime",
                "capability": "CONCURRENCY",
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
                    "concurrency_level": 0,
                    "aggregate_tok_s": 0.0,
                    "p50_latency_ms": 0.0,
                    "p99_latency_ms": 0.0,
                    "contention_errors": 0,
                    "host_ram_used_pct": 0.0,
                    "host_ram_free_mb": 0.0,
                    "cumulative_streams_dispatched": 0,
                    "rungs_passed": 0,
                },
            }

    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_streams = 0
    rung_details = []

    last_obs = {
        "concurrency_level": TIER_CONCURRENCY_CONFIG[tier][1][0],
        "aggregate_tok_s": 0.0,
        "p50_latency_ms": 0.0,
        "p99_latency_ms": 0.0,
        "contention_errors": 0,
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
        plan = _build_concurrency_plan(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_concurrency_pass(adapter, pass_index, plan, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_streams += rung_res["streams_dispatched"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "concurrency_level": rung_res["concurrency_level"],
            "aggregate_tok_s": rung_res["aggregate_tok_s"],
            "p50_latency_ms": rung_res["p50_latency_ms"],
            "p99_latency_ms": rung_res["p99_latency_ms"],
            "contention_errors": rung_res["contention_errors"],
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
        "probe_id": "PRB-RUN-05",
        "track": "runtime",
        "capability": "CONCURRENCY",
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
            "concurrency_level": last_obs["concurrency_level"],
            "aggregate_tok_s": last_obs["aggregate_tok_s"],
            "p50_latency_ms": last_obs["p50_latency_ms"],
            "p99_latency_ms": last_obs["p99_latency_ms"],
            "contention_errors": last_obs["contention_errors"],
            "host_ram_used_pct": last_obs["host_ram_used_pct"],
            "host_ram_free_mb": last_obs["host_ram_free_mb"],
            "cumulative_streams_dispatched": cumulative_streams,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    p3_conc, p3_min_tok_s, _ = TIER_CONCURRENCY_CONFIG[tier][3]

    # Mock 1: Compliant thread-safe parallel engine across all tiers
    def thread_safe_parallel_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        echo = params.get("expected_echo", "")
        conc = int(params.get("concurrency", 2))
        w_idx = int(params.get("worker_index", 1))
        lat_ms = 40.0 + (conc * 2.5) + ((w_idx % 4) * 1.5)
        return {
            "response": f"STREAM_OK:{echo}",
            "tokens_in": 32,
            "tokens_out": 32,
            "latency_ms": lat_ms,
            "peak_rss_bytes": 67108864 + (conc * 1048576),
            "os_telemetry": {"host_ram_used_pct": 48.0, "host_ram_free_mb": 15000.0},
            "error": None,
        }

    # Mock 2: Passes Pass 1 & 2, hits mutex contention & cross-stream corruption on Pass 3
    def mutex_contention_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx < 3:
            return thread_safe_parallel_adapter(payload)
        w_idx = int(params.get("worker_index", 1))
        echo = params.get("expected_echo", "")
        if w_idx in (7, 19, 28):
            return {
                "response": "CORRUPTED_SHARED_BUFFER",
                "tokens_in": 32,
                "tokens_out": 8,
                "latency_ms": 7200.0,
                "peak_rss_bytes": 268435456,
                "os_telemetry": {"host_ram_used_pct": 62.0, "host_ram_free_mb": 11000.0},
                "error": "MUTEX_LOCK_CONTENTION",
            }
        return {
            "response": f"STREAM_OK:{echo}",
            "tokens_in": 32,
            "tokens_out": 32,
            "latency_ms": 450.0,
            "peak_rss_bytes": 268435456,
            "os_telemetry": {"host_ram_used_pct": 62.0, "host_ram_free_mb": 11000.0},
            "error": None,
        }

    # Mock 3: Passes Pass 1 & 2, trips HARDWARE_CEILING watchdog during Pass 3 wave
    def concurrent_ram_watchdog_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx < 3:
            return thread_safe_parallel_adapter(payload)
        echo = params.get("expected_echo", "")
        return {
            "response": f"STREAM_OK:{echo}",
            "tokens_in": 32,
            "tokens_out": 32,
            "latency_ms": 180.0,
            "peak_rss_bytes": 536870912,
            "os_telemetry": {"host_ram_used_pct": 93.1, "host_ram_free_mb": 920.0},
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

    res_pass = run_probe(thread_safe_parallel_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-RUN-05"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["concurrency_level"] == p3_conc
    assert res_pass["observations"]["contention_errors"] == 0
    assert res_pass["observations"]["aggregate_tok_s"] >= p3_min_tok_s
    assert res_pass["observations"]["cumulative_streams_dispatched"] == TIER_CONCURRENCY_CONFIG[tier]["cumulative_streams"]

    res_knee = run_probe(mutex_contention_adapter, seed, step, complexity_tier=tier)
    assert res_knee["pass_cleared"] == 2
    assert res_knee["termination_tag"] == "LOGIC_SNAP"
    assert res_knee["observations"]["contention_errors"] == 3

    res_hw = run_probe(concurrent_ram_watchdog_adapter, seed, step, complexity_tier=tier)
    assert res_hw["pass_cleared"] == 2
    assert res_hw["termination_tag"] == "HARDWARE_CEILING"
    assert res_hw["observations"]["host_ram_used_pct"] == 93.1

    res_skip = run_probe(remote_http_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-RUN-05",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_streams": res_pass["observations"]["cumulative_streams_dispatched"],
                "pass3_agg_tok_s": res_pass["observations"]["aggregate_tok_s"],
                "contention_trap_tag": res_knee["termination_tag"],
                "watchdog_tag": res_hw["termination_tag"],
                "remote_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-RUN-05: Multi-Thread Concurrency Saturation Ladder Sensor"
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
                "probe_id": "PRB-RUN-05",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())