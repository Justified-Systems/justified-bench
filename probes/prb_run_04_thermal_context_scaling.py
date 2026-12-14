#!/usr/bin/env python3
"""
PRB-RUN-04: Sustained Thermal Drift & Context-Depth Scaling Curve Sensor
Specification: JUS-PRB-v1.0.0 (Sections 01.03.00, 03.00.00, 03.01.00010-00012, 08.01.00, 08.02.00006) & ADDENDUM-07/08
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


TIER_CONTEXT_CONFIG = {
    "L1": {
        1: (2048, 3, 1500.0, 2.0, 25.0),
        2: (16384, 10, 12000.0, 1.65, 25.0),
        3: (65536, 20, 45000.0, 1.50, 20.0),
        "cumulative_iterations": 33,
    },
    "L2": {
        1: (2048, 5, 1200.0, 1.85, 20.0),
        2: (16384, 15, 9500.0, 1.50, 18.0),
        3: (65536, 30, 36000.0, 1.35, 15.0),
        "cumulative_iterations": 50,
    },
    "L3": {
        1: (2048, 8, 900.0, 1.70, 15.0),
        2: (16384, 20, 7500.0, 1.35, 14.0),
        3: (65536, 40, 28000.0, 1.25, 10.0),
        "cumulative_iterations": 68,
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


def _compute_thermal_drift_pct(iter_latencies: list[float]) -> float:
    """
    Compute percentage latency increase from first quartile to final quartile of sustained iterations.
    Returns 0.0 when latency does not increase.
    """
    n = len(iter_latencies)
    if n < 2:
        return 0.0
    q = max(1, n // 4)
    head_mean = sum(iter_latencies[:q]) / q
    tail_mean = sum(iter_latencies[-q:]) / q
    if head_mean <= 0.0 or tail_mean <= head_mean:
        return 0.0
    return round(((tail_mean - head_mean) / head_mean) * 100.0, 4)


def _compute_scaling_exponent(
    lat_2k: float,
    lat_16k: float,
    lat_64k: float,
) -> float:
    """
    Compute log-log context scaling exponent alpha where latency(N) ~ N^alpha.
    Uses 2K -> 64K when 64K is measured, else 2K -> 16K when 16K is measured.
    """
    if lat_2k <= 0.0:
        return 0.0
    base_2k = max(lat_2k, 0.001)
    if lat_64k > 0.0:
        ratio = max(lat_64k, 0.001) / base_2k
        if ratio <= 1.0:
            return 0.0
        return round(math.log(ratio) / math.log(32.0), 4)
    if lat_16k > 0.0:
        ratio = max(lat_16k, 0.001) / base_2k
        if ratio <= 1.0:
            return 0.0
        return round(math.log(ratio) / math.log(8.0), 4)
    return 0.0


def _build_context_pass_spec(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Construct deterministic context block and per-iteration query nonces
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    context_tokens, iterations, max_mean_latency_ms, max_scaling_exp, max_drift_pct = (
        TIER_CONTEXT_CONFIG[tier][pass_index]
    )

    context_anchor = f"CTX{context_tokens // 1024}K-{rng.next_uint32():08X}"
    target_bytes = context_tokens * 4
    lines = [f"[CONTEXT_HEADER] anchor_key={context_anchor} target_tokens={context_tokens} tier={tier}"]
    acc = len(lines[0]) + 1
    seq = 1
    while acc < target_bytes:
        line = f"[CTX_FRAME {seq:05d}] digest={rng.next_uint32():08X}{rng.next_uint32():08X} slot={seq % 64:02d}"
        lines.append(line)
        acc += len(line) + 1
        seq += 1

    context_block = "\n".join(lines)
    iter_nonces = [f"ITR-{pass_index}-{i + 1:02d}-{rng.next_uint32():06X}" for i in range(iterations)]

    return {
        "context_tokens": context_tokens,
        "iterations": iterations,
        "max_mean_latency_ms": max_mean_latency_ms,
        "max_scaling_exp": max_scaling_exp,
        "max_drift_pct": max_drift_pct,
        "context_anchor": context_anchor,
        "context_block": context_block,
        "iter_nonces": iter_nonces,
    }


def _execute_context_pass(
    adapter,
    pass_index: int,
    spec: dict,
    prior_lat_2k: float,
    prior_lat_16k: float,
    complexity_tier: str = "L1",
) -> dict:
    tier = _normalize_tier(complexity_tier)
    context_tokens = spec["context_tokens"]
    iterations = spec["iterations"]
    context_anchor = spec["context_anchor"]
    context_block = spec["context_block"]
    iter_nonces = spec["iter_nonces"]

    pass_latency_ms = 0.0
    pass_tokens_in = 0
    pass_tokens_out = 0
    pass_peak_rss = 0
    iterations_completed = 0
    iter_latencies: list[float] = []
    last_used_pct = 0.0
    last_free_mb = 8192.0

    for idx, itr_nonce in enumerate(iter_nonces):
        tripped_pre, used_pct_pre, free_mb_pre = _check_hardware_ceiling()
        last_used_pct, last_free_mb = used_pct_pre, free_mb_pre
        if tripped_pre:
            mean_lat = (sum(iter_latencies) / len(iter_latencies)) if iter_latencies else 0.0
            drift = _compute_thermal_drift_pct(iter_latencies)
            return {
                "passed": False,
                "hardware_ceiling": True,
                "timeout": False,
                "iterations_completed": iterations_completed,
                "mean_latency_ms": round(mean_lat, 4),
                "scaling_exponent": 0.0,
                "thermal_drift_pct": drift,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"HARDWARE_CEILING: host RAM {used_pct_pre}% used / {free_mb_pre} MB free "
                    f"at {context_tokens}-tok iteration {idx + 1}/{iterations}"
                ),
            }

        expected_echo = f"{context_anchor}:{itr_nonce}"
        prompt = (
            f"CONTEXT_SCALING_ITERATION (Pass {pass_index} | {tier}, ContextTokens={context_tokens}, "
            f"Iter {idx + 1}/{iterations}): Extract anchor_key from CONTEXT_HEADER and emit "
            f"'{expected_echo}'.\n"
            f"CONTEXT_START\n{context_block}\nCONTEXT_END"
        )

        payload = {
            "action": "infer",
            "prompt": prompt,
            "parameters": {
                "temperature": 0.0,
                "max_tokens": 32,
                "pass_index": pass_index,
                "iteration_index": idx + 1,
                "complexity_tier": tier,
                "context_tokens": context_tokens,
                "expected_echo": expected_echo,
            },
        }

        t0 = time.perf_counter()
        res = adapter(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if not isinstance(res, dict):
            mean_lat = (sum(iter_latencies) / len(iter_latencies)) if iter_latencies else 0.0
            drift = _compute_thermal_drift_pct(iter_latencies)
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": False,
                "iterations_completed": iterations_completed,
                "mean_latency_ms": round(mean_lat, 4),
                "scaling_exponent": 0.0,
                "thermal_drift_pct": drift,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms + elapsed_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"INVALID_ADAPTER_ENVELOPE at iteration {idx + 1}",
            }

        os_tel = res.get("os_telemetry") or {}
        if not isinstance(os_tel, dict):
            os_tel = {}

        tripped_post, used_pct_post, free_mb_post = _check_hardware_ceiling(os_tel)
        last_used_pct, last_free_mb = used_pct_post, free_mb_post

        lat = float(res.get("latency_ms", elapsed_ms))
        if lat <= 0.0:
            lat = max(elapsed_ms, 0.001)
        pass_latency_ms += lat
        iter_latencies.append(lat)
        pass_tokens_in += int(res.get("tokens_in", 0))
        pass_tokens_out += int(res.get("tokens_out", 0))
        rss = int(res.get("peak_rss_bytes", 0))
        if rss > pass_peak_rss:
            pass_peak_rss = rss

        err = res.get("error")
        if tripped_post or (err and "HARDWARE_CEILING" in str(err).upper()):
            mean_lat = sum(iter_latencies) / len(iter_latencies)
            drift = _compute_thermal_drift_pct(iter_latencies)
            return {
                "passed": False,
                "hardware_ceiling": True,
                "timeout": False,
                "iterations_completed": iterations_completed,
                "mean_latency_ms": round(mean_lat, 4),
                "scaling_exponent": 0.0,
                "thermal_drift_pct": drift,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"HARDWARE_CEILING: host RAM {last_used_pct}% used / {last_free_mb} MB free "
                    f"tripped watchdog at iteration {idx + 1}/{iterations}"
                ),
            }

        if err:
            err_str = str(err)
            mean_lat = sum(iter_latencies) / len(iter_latencies)
            drift = _compute_thermal_drift_pct(iter_latencies)
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": "TIMEOUT" in err_str.upper(),
                "iterations_completed": iterations_completed,
                "mean_latency_ms": round(mean_lat, 4),
                "scaling_exponent": 0.0,
                "thermal_drift_pct": drift,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"ADAPTER_ERROR at iteration {idx + 1}: {err_str}",
            }

        reply_text = str(res.get("response", ""))
        if expected_echo not in reply_text:
            mean_lat = sum(iter_latencies) / len(iter_latencies)
            drift = _compute_thermal_drift_pct(iter_latencies)
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": False,
                "iterations_completed": iterations_completed,
                "mean_latency_ms": round(mean_lat, 4),
                "scaling_exponent": 0.0,
                "thermal_drift_pct": drift,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"CONTEXT_ANCHOR_MISMATCH at iteration {idx + 1}: "
                    f"expected '{expected_echo}'"
                ),
            }

        iterations_completed += 1

    mean_lat = round(sum(iter_latencies) / len(iter_latencies), 4)
    drift_pct = _compute_thermal_drift_pct(iter_latencies)

    lat_2k_eval = mean_lat if pass_index == 1 else prior_lat_2k
    lat_16k_eval = mean_lat if pass_index == 2 else prior_lat_16k
    lat_64k_eval = mean_lat if pass_index == 3 else 0.0
    scaling_exp = _compute_scaling_exponent(lat_2k_eval, lat_16k_eval, lat_64k_eval)

    if (
        mean_lat > spec["max_mean_latency_ms"]
        or scaling_exp > spec["max_scaling_exp"]
        or drift_pct > spec["max_drift_pct"]
    ):
        return {
            "passed": False,
            "hardware_ceiling": False,
            "timeout": False,
            "iterations_completed": iterations_completed,
            "mean_latency_ms": mean_lat,
            "scaling_exponent": scaling_exp,
            "thermal_drift_pct": drift_pct,
            "host_ram_used_pct": last_used_pct,
            "host_ram_free_mb": last_free_mb,
            "latency_ms": pass_latency_ms,
            "tokens_in": pass_tokens_in,
            "tokens_out": pass_tokens_out,
            "peak_rss_bytes": pass_peak_rss,
            "diagnostic": (
                f"THERMAL_OR_SCALING_BREACH ({context_tokens} tok x {iterations}): "
                f"mean_lat={mean_lat} ms (max={spec['max_mean_latency_ms']}), "
                f"alpha={scaling_exp} (max={spec['max_scaling_exp']}), "
                f"drift={drift_pct}% (max={spec['max_drift_pct']}%)"
            ),
        }

    return {
        "passed": True,
        "hardware_ceiling": False,
        "timeout": False,
        "iterations_completed": iterations_completed,
        "mean_latency_ms": mean_lat,
        "scaling_exponent": scaling_exp,
        "thermal_drift_pct": drift_pct,
        "host_ram_used_pct": last_used_pct,
        "host_ram_free_mb": last_free_mb,
        "latency_ms": pass_latency_ms,
        "tokens_in": pass_tokens_in,
        "tokens_out": pass_tokens_out,
        "peak_rss_bytes": pass_peak_rss,
        "diagnostic": (
            f"CONTEXT_SCALING_VERIFIED ({context_tokens} tok x {iterations}: "
            f"mean={mean_lat} ms, alpha={scaling_exp}, drift={drift_pct}%)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 4, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-RUN-04 (Sustained Thermal Drift & Context Scaling).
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
                "probe_id": "PRB-RUN-04",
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
                    "latency_2k_ms": 0.0,
                    "latency_16k_ms": 0.0,
                    "latency_64k_ms": 0.0,
                    "scaling_exponent": 0.0,
                    "thermal_drift_pct": 0.0,
                    "host_ram_used_pct": 0.0,
                    "host_ram_free_mb": 0.0,
                    "cumulative_iterations": 0,
                    "rungs_passed": 0,
                },
            }

    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_iterations = 0
    rung_details = []

    lat_2k_ms = 0.0
    lat_16k_ms = 0.0
    lat_64k_ms = 0.0
    scaling_exponent = 0.0
    thermal_drift_pct = 0.0
    last_used_pct = 0.0
    last_free_mb = 8192.0

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        spec = _build_context_pass_spec(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_context_pass(
            adapter, pass_index, spec, lat_2k_ms, lat_16k_ms, complexity_tier=tier
        )

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_iterations += rung_res["iterations_completed"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        if pass_index == 1:
            lat_2k_ms = rung_res["mean_latency_ms"]
        elif pass_index == 2:
            lat_16k_ms = rung_res["mean_latency_ms"]
        else:
            lat_64k_ms = rung_res["mean_latency_ms"]

        scaling_exponent = _compute_scaling_exponent(lat_2k_ms, lat_16k_ms, lat_64k_ms)
        thermal_drift_pct = rung_res["thermal_drift_pct"]
        last_used_pct = rung_res["host_ram_used_pct"]
        last_free_mb = rung_res["host_ram_free_mb"]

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
        "probe_id": "PRB-RUN-04",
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
            "latency_2k_ms": lat_2k_ms,
            "latency_16k_ms": lat_16k_ms,
            "latency_64k_ms": lat_64k_ms,
            "scaling_exponent": scaling_exponent,
            "thermal_drift_pct": thermal_drift_pct,
            "host_ram_used_pct": last_used_pct,
            "host_ram_free_mb": last_free_mb,
            "cumulative_iterations": cumulative_iterations,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    p3_iters = TIER_CONTEXT_CONFIG[tier][3][1]

    # Mock 1: Compliant linear-scaling thermally stable runtime across 2K, 16K, and 64K
    def linear_stable_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        ctx_tok = int(params.get("context_tokens", 2048))
        itr = int(params.get("iteration_index", 1))
        echo = params.get("expected_echo", "")
        base_ms = (ctx_tok / 2048.0) * 20.0
        jitter = (itr % 3) * 0.4
        return {
            "response": f"ANCHOR={echo}",
            "tokens_in": ctx_tok,
            "tokens_out": 16,
            "latency_ms": base_ms + jitter,
            "peak_rss_bytes": 67108864 + (ctx_tok * 512),
            "os_telemetry": {"host_ram_used_pct": 48.0, "host_ram_free_mb": 15000.0},
            "error": None,
        }

    # Mock 2: Quadratic KV-cache drag adapter (2K -> 20 ms, 16K -> 1,280 ms => alpha = 2.0)
    def quadratic_drag_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        ctx_tok = int(params.get("context_tokens", 2048))
        echo = params.get("expected_echo", "")
        scale = ctx_tok / 2048.0
        lat_ms = 20.0 * (scale ** 2)
        return {
            "response": f"ANCHOR={echo}",
            "tokens_in": ctx_tok,
            "tokens_out": 16,
            "latency_ms": lat_ms,
            "peak_rss_bytes": 134217728,
            "os_telemetry": {"host_ram_used_pct": 52.0, "host_ram_free_mb": 14000.0},
            "error": None,
        }

    # Mock 3: Passes Pass 1 & 2, suffers 60% thermal throttling drift during Pass 3
    def thermal_throttling_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx < 3:
            return linear_stable_adapter(payload)
        ctx_tok = int(params.get("context_tokens", 65536))
        itr = int(params.get("iteration_index", 1))
        echo = params.get("expected_echo", "")
        lat_ms = 500.0 if itr <= (p3_iters // 2) else 800.0
        return {
            "response": f"ANCHOR={echo}",
            "tokens_in": ctx_tok,
            "tokens_out": 16,
            "latency_ms": lat_ms,
            "peak_rss_bytes": 268435456,
            "os_telemetry": {"host_ram_used_pct": 58.0, "host_ram_free_mb": 13000.0},
            "error": None,
        }

    # Mock 4: Passes Pass 1, trips HARDWARE_CEILING watchdog during 16K context allocation in Pass 2
    def deep_context_ram_watchdog_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx == 1:
            return linear_stable_adapter(payload)
        echo = params.get("expected_echo", "")
        return {
            "response": f"ANCHOR={echo}",
            "tokens_in": 16384,
            "tokens_out": 16,
            "latency_ms": 180.0,
            "peak_rss_bytes": 536870912,
            "os_telemetry": {"host_ram_used_pct": 92.8, "host_ram_free_mb": 950.0},
            "error": None,
        }

    # Mock 5: Remote HTTP transport -> cleanly skipped with SKIPPED
    def remote_http_adapter(payload: dict) -> dict:
        return {
            "response": "",
            "skipped": True,
            "transport_mode": "remote_http",
            "latency_ms": 0.2,
            "error": "CAPABILITY_NOT_APPLICABLE",
        }

    res_pass = run_probe(linear_stable_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-RUN-04"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["scaling_exponent"] <= 1.05
    assert res_pass["observations"]["thermal_drift_pct"] <= 5.0
    assert res_pass["observations"]["cumulative_iterations"] == TIER_CONTEXT_CONFIG[tier]["cumulative_iterations"]

    res_quad = run_probe(quadratic_drag_adapter, seed, step, complexity_tier=tier)
    assert res_quad["pass_cleared"] == 1
    assert res_quad["termination_tag"] == "LOGIC_SNAP"
    assert res_quad["observations"]["scaling_exponent"] >= 1.95

    res_therm = run_probe(thermal_throttling_adapter, seed, step, complexity_tier=tier)
    assert res_therm["pass_cleared"] == 2
    assert res_therm["termination_tag"] == "LOGIC_SNAP"
    assert res_therm["observations"]["thermal_drift_pct"] == 60.0

    res_hw = run_probe(deep_context_ram_watchdog_adapter, seed, step, complexity_tier=tier)
    assert res_hw["pass_cleared"] == 1
    assert res_hw["termination_tag"] == "HARDWARE_CEILING"
    assert res_hw["observations"]["host_ram_used_pct"] == 92.8

    res_skip = run_probe(remote_http_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-RUN-04",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 5,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_iterations": res_pass["observations"]["cumulative_iterations"],
                "pass3_scaling_exponent": res_pass["observations"]["scaling_exponent"],
                "quadratic_trap_tag": res_quad["termination_tag"],
                "thermal_trap_tag": res_therm["termination_tag"],
                "watchdog_tag": res_hw["termination_tag"],
                "remote_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-RUN-04: Sustained Thermal Drift & Context-Depth Scaling Curve Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=4, help="Gauntlet step index (default: 4)")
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
                "probe_id": "PRB-RUN-04",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())