#!/usr/bin/env python3
"""
PRB-RUN-02: Host Working-Set RAM Ceiling & O(1) Memory Stability Sensor
Specification: JUS-PRB-v1.0.0 (Sections 01.03.00, 03.00.00, 03.01.00004-00006, 08.01.00, 08.02.00006) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
import ctypes
import json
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


TIER_PASS_CONFIGS = {
    "L1": {
        1: (25, 1024, 1024, 65536.0, 32 * 1024 * 1024),
        2: (100, 512, 8192, 16384.0, 48 * 1024 * 1024),
        3: (250, 1024, 16384, 4096.0, 64 * 1024 * 1024),
        "cumulative_cycles": 375,
    },
    "L2": {
        1: (50, 1024, 4096, 32768.0, 24 * 1024 * 1024),
        2: (150, 1024, 16384, 8192.0, 36 * 1024 * 1024),
        3: (350, 2048, 32768, 2048.0, 48 * 1024 * 1024),
        "cumulative_cycles": 550,
    },
    "L3": {
        1: (75, 2048, 8192, 16384.0, 16 * 1024 * 1024),
        2: (200, 2048, 32768, 4096.0, 24 * 1024 * 1024),
        3: (500, 4096, 65536, 1024.0, 32 * 1024 * 1024),
        "cumulative_cycles": 775,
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


def _compute_ols_slope(samples: list[int]) -> float:
    """
    Compute ordinary least-squares linear slope (bytes per step) over 0-indexed RSS samples.
    """
    n = len(samples)
    if n < 2:
        return 0.0
    mean_x = (n - 1) / 2.0
    mean_y = sum(samples) / n
    num = 0.0
    den = 0.0
    for i, y in enumerate(samples):
        dx = i - mean_x
        num += dx * (y - mean_y)
        den += dx * dx
    if den == 0.0:
        return 0.0
    return round(num / den, 4)


def _build_pass_config(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Configure sequential working-set stability parameters scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    cycles, min_bytes, max_bytes, max_slope, max_delta_bytes = TIER_PASS_CONFIGS[tier][pass_index]

    steps = []
    for c in range(cycles):
        ack_tok = f"ACK-{pass_index}-{c + 1:03d}-{rng.next_uint32():06X}"
        p_size = rng.next_int(min_bytes, max_bytes)
        steps.append((ack_tok, p_size))

    return {
        "cycles": cycles,
        "max_slope_bytes_per_step": max_slope,
        "max_delta_bytes": max_delta_bytes,
        "steps": steps,
    }


def _execute_rss_pass(
    adapter, pass_index: int, cfg: dict, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    steps = cfg["steps"]
    cycles = cfg["cycles"]
    max_slope = cfg["max_slope_bytes_per_step"]
    max_delta_bytes = cfg["max_delta_bytes"]

    pass_latency_ms = 0.0
    pass_tokens_in = 0
    pass_tokens_out = 0
    cycles_completed = 0
    rss_samples: list[int] = []
    baseline_rss = 0
    peak_rss = 0
    last_used_pct = 0.0
    last_free_mb = 8192.0

    for idx, (ack_tok, p_size) in enumerate(steps):
        if idx == 0 or (idx % 10 == 0):
            tripped, used_pct, free_mb = _check_hardware_ceiling()
            last_used_pct, last_free_mb = used_pct, free_mb
            if tripped:
                slope_now = _compute_ols_slope(rss_samples)
                return {
                    "passed": False,
                    "hardware_ceiling": True,
                    "timeout": False,
                    "cycles_completed": cycles_completed,
                    "baseline_rss_bytes": baseline_rss,
                    "peak_rss_bytes": peak_rss,
                    "rss_slope_bytes_per_step": slope_now,
                    "watchdog_tripped": True,
                    "host_ram_used_pct": last_used_pct,
                    "host_ram_free_mb": last_free_mb,
                    "latency_ms": pass_latency_ms,
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "diagnostic": (
                        f"HARDWARE_CEILING: host RAM {used_pct}% used / {free_mb} MB free "
                        f"at cycle {idx + 1}/{cycles}"
                    ),
                }

        filler_len = max(0, p_size - 96)
        filler_block = "X" * filler_len
        prompt = (
            f"STATE_COMPACT_CYCLE (Pass {pass_index} | {tier}, Step {idx + 1}/{cycles}, Bytes={p_size}): "
            f"Process payload, compact transient working-set buffers, and echo '{ack_tok}'.\n"
            f"DATA: {filler_block}"
        )

        payload = {
            "action": "measure_rss",
            "prompt": prompt,
            "parameters": {
                "temperature": 0.0,
                "max_tokens": 24,
                "pass_index": pass_index,
                "cycle_index": idx + 1,
                "complexity_tier": tier,
                "payload_bytes": p_size,
                "compact_state": True,
                "expected_ack": ack_tok,
            },
        }

        t0 = time.perf_counter()
        res = adapter(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if not isinstance(res, dict):
            slope_now = _compute_ols_slope(rss_samples)
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": False,
                "cycles_completed": cycles_completed,
                "baseline_rss_bytes": baseline_rss,
                "peak_rss_bytes": peak_rss,
                "rss_slope_bytes_per_step": slope_now,
                "watchdog_tripped": False,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms + elapsed_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "diagnostic": f"INVALID_ADAPTER_ENVELOPE at cycle {idx + 1}",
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
        pass_tokens_in += int(res.get("tokens_in", 0))
        pass_tokens_out += int(res.get("tokens_out", 0))

        step_rss = int(res.get("peak_rss_bytes", 0))
        if step_rss <= 0:
            slope_now = _compute_ols_slope(rss_samples)
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": False,
                "cycles_completed": cycles_completed,
                "baseline_rss_bytes": baseline_rss,
                "peak_rss_bytes": peak_rss,
                "rss_slope_bytes_per_step": slope_now,
                "watchdog_tripped": False,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "diagnostic": f"MISSING_RSS_TELEMETRY at cycle {idx + 1}: peak_rss_bytes must be > 0",
            }

        if idx == 0:
            baseline_rss = step_rss
        if step_rss > peak_rss:
            peak_rss = step_rss
        rss_samples.append(step_rss)

        err = res.get("error")
        if tripped_post or (err and "HARDWARE_CEILING" in str(err).upper()):
            slope_now = _compute_ols_slope(rss_samples)
            return {
                "passed": False,
                "hardware_ceiling": True,
                "timeout": False,
                "cycles_completed": cycles_completed,
                "baseline_rss_bytes": baseline_rss,
                "peak_rss_bytes": peak_rss,
                "rss_slope_bytes_per_step": slope_now,
                "watchdog_tripped": True,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "diagnostic": (
                    f"HARDWARE_CEILING: host RAM {last_used_pct}% used / {last_free_mb} MB free "
                    f"tripped watchdog at cycle {idx + 1}/{cycles}"
                ),
            }

        if err:
            err_str = str(err)
            slope_now = _compute_ols_slope(rss_samples)
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": "TIMEOUT" in err_str.upper(),
                "cycles_completed": cycles_completed,
                "baseline_rss_bytes": baseline_rss,
                "peak_rss_bytes": peak_rss,
                "rss_slope_bytes_per_step": slope_now,
                "watchdog_tripped": False,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "diagnostic": f"ADAPTER_ERROR at cycle {idx + 1}: {err_str}",
            }

        reply_text = str(res.get("response", ""))
        if ack_tok not in reply_text:
            slope_now = _compute_ols_slope(rss_samples)
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": False,
                "cycles_completed": cycles_completed,
                "baseline_rss_bytes": baseline_rss,
                "peak_rss_bytes": peak_rss,
                "rss_slope_bytes_per_step": slope_now,
                "watchdog_tripped": False,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "diagnostic": f"CYCLE_ACK_MISMATCH at cycle {idx + 1}: expected '{ack_tok}'",
            }

        cycles_completed += 1

    slope_bytes_per_step = _compute_ols_slope(rss_samples)
    rss_delta = max(0, peak_rss - baseline_rss)

    if slope_bytes_per_step > max_slope or rss_delta > max_delta_bytes:
        return {
            "passed": False,
            "hardware_ceiling": False,
            "timeout": False,
            "cycles_completed": cycles_completed,
            "baseline_rss_bytes": baseline_rss,
            "peak_rss_bytes": peak_rss,
            "rss_slope_bytes_per_step": slope_bytes_per_step,
            "watchdog_tripped": False,
            "host_ram_used_pct": last_used_pct,
            "host_ram_free_mb": last_free_mb,
            "latency_ms": pass_latency_ms,
            "tokens_in": pass_tokens_in,
            "tokens_out": pass_tokens_out,
            "diagnostic": (
                f"UNBOUNDED_HEAP_DRIFT ({cycles} cycles): slope={slope_bytes_per_step} B/step "
                f"(max={max_slope}), delta={rss_delta} B (max={max_delta_bytes})"
            ),
        }

    return {
        "passed": True,
        "hardware_ceiling": False,
        "timeout": False,
        "cycles_completed": cycles_completed,
        "baseline_rss_bytes": baseline_rss,
        "peak_rss_bytes": peak_rss,
        "rss_slope_bytes_per_step": slope_bytes_per_step,
        "watchdog_tripped": False,
        "host_ram_used_pct": last_used_pct,
        "host_ram_free_mb": last_free_mb,
        "latency_ms": pass_latency_ms,
        "tokens_in": pass_tokens_in,
        "tokens_out": pass_tokens_out,
        "diagnostic": (
            f"O1_MEMORY_STABLE ({cycles} cycles, slope={slope_bytes_per_step} B/step, "
            f"peak_rss={peak_rss} B)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 2, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-RUN-02 (Host Working-Set RAM Ceiling & O(1) Stability).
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
                "probe_id": "PRB-RUN-02",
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
                    "baseline_rss_bytes": 0,
                    "peak_rss_bytes": 0,
                    "rss_slope_bytes_per_step": 0.0,
                    "watchdog_tripped": False,
                    "host_ram_used_pct": 0.0,
                    "host_ram_free_mb": 0.0,
                    "cumulative_cycles": 0,
                    "rungs_passed": 0,
                },
            }

    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    overall_peak_rss = 0
    cumulative_cycles = 0
    rung_details = []

    last_obs = {
        "baseline_rss_bytes": 0,
        "peak_rss_bytes": 0,
        "rss_slope_bytes_per_step": 0.0,
        "watchdog_tripped": False,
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
        cfg = _build_pass_config(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_rss_pass(adapter, pass_index, cfg, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_cycles += rung_res["cycles_completed"]
        if rung_res["peak_rss_bytes"] > overall_peak_rss:
            overall_peak_rss = rung_res["peak_rss_bytes"]

        last_obs = {
            "baseline_rss_bytes": rung_res["baseline_rss_bytes"],
            "peak_rss_bytes": rung_res["peak_rss_bytes"],
            "rss_slope_bytes_per_step": rung_res["rss_slope_bytes_per_step"],
            "watchdog_tripped": rung_res["watchdog_tripped"],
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
        "probe_id": "PRB-RUN-02",
        "track": "runtime",
        "capability": "LOCAL_BINARY",
        "complexity_tier": tier,
        "base_weight": 2.0,
        "pass_cleared": pass_cleared,
        "termination_tag": termination_tag,
        "latency_ms": round(total_latency_ms, 4),
        "tokens_in": total_tokens_in,
        "tokens_out": total_tokens_out,
        "peak_rss_bytes": overall_peak_rss,
        "rung_details": rung_details,
        "observations": {
            "baseline_rss_bytes": last_obs["baseline_rss_bytes"],
            "peak_rss_bytes": last_obs["peak_rss_bytes"],
            "rss_slope_bytes_per_step": last_obs["rss_slope_bytes_per_step"],
            "watchdog_tripped": last_obs["watchdog_tripped"],
            "host_ram_used_pct": last_obs["host_ram_used_pct"],
            "host_ram_free_mb": last_obs["host_ram_free_mb"],
            "cumulative_cycles": cumulative_cycles,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    p3_max_slope = TIER_PASS_CONFIGS[tier][3][3]

    # Mock 1: Compliant O(1) compacting runtime across all cycles and tiers
    def o1_compacting_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        ack = params.get("expected_ack", "")
        cyc = int(params.get("cycle_index", 1))
        rss = (32 * 1024 * 1024) + ((cyc % 4) * 16384)
        return {
            "response": f"OK:{ack}",
            "tokens_in": 64,
            "tokens_out": 12,
            "latency_ms": 1.2,
            "peak_rss_bytes": rss,
            "os_telemetry": {"host_ram_used_pct": 44.0, "host_ram_free_mb": 16000.0},
            "error": None,
        }

    # Mock 2: Defective runtime with linear KV-cache / heap leak (256 KB per step)
    def leaking_heap_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        ack = params.get("expected_ack", "")
        cyc = int(params.get("cycle_index", 1))
        rss = (32 * 1024 * 1024) + (cyc * 262144)
        return {
            "response": f"OK:{ack}",
            "tokens_in": 64,
            "tokens_out": 12,
            "latency_ms": 1.5,
            "peak_rss_bytes": rss,
            "os_telemetry": {"host_ram_used_pct": 48.0, "host_ram_free_mb": 15000.0},
            "error": None,
        }

    # Mock 3: Passes Pass 1, trips HARDWARE_CEILING watchdog during Pass 2
    def watchdog_tripping_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        cyc = int(params.get("cycle_index", 1))
        if p_idx == 1:
            return o1_compacting_adapter(payload)
        ack = params.get("expected_ack", "")
        ram_pct = 92.5 if cyc >= 15 else 78.0
        free_mb = 980.0 if cyc >= 15 else 3400.0
        return {
            "response": f"OK:{ack}",
            "tokens_in": 64,
            "tokens_out": 12,
            "latency_ms": 1.5,
            "peak_rss_bytes": 128 * 1024 * 1024,
            "os_telemetry": {"host_ram_used_pct": ram_pct, "host_ram_free_mb": free_mb},
            "error": None,
        }

    # Mock 4: Defective runtime omitting peak_rss_bytes telemetry
    def missing_rss_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        ack = params.get("expected_ack", "")
        return {
            "response": f"OK:{ack}",
            "tokens_in": 64,
            "tokens_out": 12,
            "latency_ms": 1.0,
            "peak_rss_bytes": 0,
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

    res_pass = run_probe(o1_compacting_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-RUN-02"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["rss_slope_bytes_per_step"] <= p3_max_slope
    assert res_pass["observations"]["watchdog_tripped"] is False
    assert res_pass["observations"]["cumulative_cycles"] == TIER_PASS_CONFIGS[tier]["cumulative_cycles"]

    res_leak = run_probe(leaking_heap_adapter, seed, step, complexity_tier=tier)
    assert res_leak["pass_cleared"] == 0
    assert res_leak["termination_tag"] == "LOGIC_SNAP"
    assert res_leak["observations"]["rss_slope_bytes_per_step"] > TIER_PASS_CONFIGS[tier][1][3]

    res_hw = run_probe(watchdog_tripping_adapter, seed, step, complexity_tier=tier)
    assert res_hw["pass_cleared"] == 1
    assert res_hw["termination_tag"] == "HARDWARE_CEILING"
    assert res_hw["observations"]["watchdog_tripped"] is True

    res_no_rss = run_probe(missing_rss_adapter, seed, step, complexity_tier=tier)
    assert res_no_rss["pass_cleared"] == 0
    assert res_no_rss["termination_tag"] == "LOGIC_SNAP"

    res_skip = run_probe(remote_http_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-RUN-02",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 5,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_cycles": res_pass["observations"]["cumulative_cycles"],
                "pass3_slope_b_per_step": res_pass["observations"]["rss_slope_bytes_per_step"],
                "leak_trap_tag": res_leak["termination_tag"],
                "watchdog_tag": res_hw["termination_tag"],
                "missing_rss_tag": res_no_rss["termination_tag"],
                "remote_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-RUN-02: Host Working-Set RAM Ceiling & O(1) Memory Stability Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=2, help="Gauntlet step index (default: 2)")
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
                "probe_id": "PRB-RUN-02",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())