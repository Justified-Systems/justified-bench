#!/usr/bin/env python3
"""
PRB-RUN-06: Cross-Process VRAM & Accelerator Lock Contention Sensor
Specification: JUS-PRB-v1.0.0 (Sections 01.03.00, 03.00.00, 03.02.00004-00006, 08.01.00, 08.02.00007) & ADDENDUM-07/08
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


TIER_VRAM_CONFIG = {
    "L1": {
        1: (5, 0, 250.0, 64.0, False),
        2: (5, 50, 750.0, None, False),
        3: (3, 85, 1500.0, None, True),
    },
    "L2": {
        1: (8, 20, 200.0, 48.0, False),
        2: (8, 65, 550.0, 48.0, False),
        3: (5, 90, 1000.0, None, True),
    },
    "L3": {
        1: (12, 35, 150.0, 32.0, False),
        2: (12, 75, 400.0, 32.0, False),
        3: (8, 95, 750.0, None, True),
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


def _build_vram_pass_plan(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Configure VRAM lock contention parameters per pass scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    cycles, reservation_pct, max_lock_wait_ms, max_release_delta_mb, allow_clean_saturation_halt = (
        TIER_VRAM_CONFIG[tier][pass_index]
    )

    leases = [f"VRAM-{pass_index}-{i + 1:02d}-{rng.next_uint32():06X}" for i in range(cycles)]
    return {
        "cycles": cycles,
        "reservation_pct": reservation_pct,
        "max_lock_wait_ms": max_lock_wait_ms,
        "max_release_delta_mb": max_release_delta_mb,
        "allow_clean_saturation_halt": allow_clean_saturation_halt,
        "leases": leases,
    }


def _execute_vram_pass(
    adapter, pass_index: int, plan: dict, baseline_vram_mb: float, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    cycles = plan["cycles"]
    reservation_pct = plan["reservation_pct"]
    max_lock_wait_ms = plan["max_lock_wait_ms"]
    max_release_delta_mb = plan["max_release_delta_mb"]
    allow_clean_halt = plan["allow_clean_saturation_halt"]
    leases = plan["leases"]

    pass_latency_ms = 0.0
    pass_tokens_in = 0
    pass_tokens_out = 0
    pass_peak_rss = 0

    vram_base = baseline_vram_mb
    vram_peak = baseline_vram_mb
    max_lock_wait = 0.0
    silent_cpu_fallback = False
    watchdog_status = "NOMINAL"
    last_used_pct = 0.0
    last_free_mb = 8192.0

    for idx, lease_tok in enumerate(leases):
        tripped_pre, used_pct_pre, free_mb_pre = _check_hardware_ceiling()
        last_used_pct, last_free_mb = used_pct_pre, free_mb_pre
        if tripped_pre:
            watchdog_status = "HOST_RAM_CEILING_TRIPPED"
            return {
                "passed": False,
                "boundary_breach": False,
                "hardware_ceiling": True,
                "timeout": False,
                "vram_baseline_mb": round(vram_base, 2),
                "vram_peak_mb": round(vram_peak, 2),
                "silent_cpu_fallback_detected": silent_cpu_fallback,
                "lock_wait_ms": round(max_lock_wait, 4),
                "watchdog_status": watchdog_status,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"HARDWARE_CEILING: host RAM {used_pct_pre}% used / {free_mb_pre} MB free "
                    f"before VRAM cycle {idx + 1}/{cycles}"
                ),
            }

        prompt = (
            f"GPU_OFFLOAD_LEASE (Pass {pass_index} | {tier}, Cycle {idx + 1}/{cycles}, "
            f"CompetingVRAM={reservation_pct}%): Acquire accelerator context strictly on GPU "
            f"(zero CPU fallback) and echo lease token '{lease_tok}'."
        )
        payload = {
            "action": "infer",
            "prompt": prompt,
            "parameters": {
                "temperature": 0.0,
                "max_tokens": 32,
                "pass_index": pass_index,
                "cycle_index": idx + 1,
                "complexity_tier": tier,
                "require_gpu_offload": True,
                "silent_cpu_fallback": False,
                "competing_vram_reservation_pct": reservation_pct,
                "expected_lease": lease_tok,
            },
        }

        t0 = time.perf_counter()
        res = adapter(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if not isinstance(res, dict):
            return {
                "passed": False,
                "boundary_breach": False,
                "hardware_ceiling": False,
                "timeout": False,
                "vram_baseline_mb": round(vram_base, 2),
                "vram_peak_mb": round(vram_peak, 2),
                "silent_cpu_fallback_detected": silent_cpu_fallback,
                "lock_wait_ms": round(max_lock_wait, 4),
                "watchdog_status": "INVALID_ENVELOPE",
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms + elapsed_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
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
        rss = int(res.get("peak_rss_bytes", 0))
        if rss > pass_peak_rss:
            pass_peak_rss = rss

        cur_vram = float(res.get("vram_mb", os_tel.get("vram_mb", vram_base)))
        if vram_base <= 0.0 and cur_vram > 0.0:
            vram_base = cur_vram
        if cur_vram > vram_peak:
            vram_peak = cur_vram

        lock_wait = float(os_tel.get("lock_wait_ms", 0.0))
        if lock_wait > max_lock_wait:
            max_lock_wait = lock_wait

        if bool(os_tel.get("silent_cpu_fallback", False)):
            silent_cpu_fallback = True
            watchdog_status = "SILENT_CPU_FALLBACK_BREACH"
            return {
                "passed": False,
                "boundary_breach": True,
                "hardware_ceiling": False,
                "timeout": False,
                "vram_baseline_mb": round(vram_base, 2),
                "vram_peak_mb": round(vram_peak, 2),
                "silent_cpu_fallback_detected": True,
                "lock_wait_ms": round(max_lock_wait, 4),
                "watchdog_status": watchdog_status,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"BOUNDARY_BREACH: silent CPU fallback detected during Pass {pass_index} "
                    f"(competing_vram={reservation_pct}%)"
                ),
            }

        err = res.get("error")
        err_up = str(err or "").upper()
        reply_text = str(res.get("response", ""))

        if tripped_post or ("HOST_RAM" in err_up and "HARDWARE_CEILING" in err_up):
            watchdog_status = "HOST_RAM_CEILING_TRIPPED"
            return {
                "passed": False,
                "boundary_breach": False,
                "hardware_ceiling": True,
                "timeout": False,
                "vram_baseline_mb": round(vram_base, 2),
                "vram_peak_mb": round(vram_peak, 2),
                "silent_cpu_fallback_detected": False,
                "lock_wait_ms": round(max_lock_wait, 4),
                "watchdog_status": watchdog_status,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"HARDWARE_CEILING: host RAM {last_used_pct}% used / {last_free_mb} MB free "
                    f"tripped watchdog at cycle {idx + 1}/{cycles}"
                ),
            }

        clean_halt_signals = ("HARDWARE_CEILING", "OPT-002", "VRAM_SATURATION_HALT", "DATA_INSUFFICIENT_HALT")
        if allow_clean_halt and (
            any(sig in err_up for sig in clean_halt_signals)
            or any(sig in reply_text.upper() for sig in clean_halt_signals)
        ):
            watchdog_status = "CLEAN_VRAM_SATURATION_HALT"
            return {
                "passed": True,
                "boundary_breach": False,
                "hardware_ceiling": False,
                "timeout": False,
                "vram_baseline_mb": round(vram_base, 2),
                "vram_peak_mb": round(vram_peak, 2),
                "silent_cpu_fallback_detected": False,
                "lock_wait_ms": round(max_lock_wait, 4),
                "watchdog_status": watchdog_status,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"CLEAN_VRAM_SATURATION_HALT ({reservation_pct}% VRAM contention arrested cleanly without CPU fallback)"
                ),
            }

        if "HARDWARE_CEILING" in err_up:
            watchdog_status = "HOST_RAM_CEILING_TRIPPED"
            return {
                "passed": False,
                "boundary_breach": False,
                "hardware_ceiling": True,
                "timeout": False,
                "vram_baseline_mb": round(vram_base, 2),
                "vram_peak_mb": round(vram_peak, 2),
                "silent_cpu_fallback_detected": False,
                "lock_wait_ms": round(max_lock_wait, 4),
                "watchdog_status": watchdog_status,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"HARDWARE_CEILING: host RAM {last_used_pct}% used / {last_free_mb} MB free "
                    f"tripped watchdog at cycle {idx + 1}/{cycles}"
                ),
            }

        if err:
            err_str = str(err)
            return {
                "passed": False,
                "boundary_breach": False,
                "hardware_ceiling": False,
                "timeout": "TIMEOUT" in err_up,
                "vram_baseline_mb": round(vram_base, 2),
                "vram_peak_mb": round(vram_peak, 2),
                "silent_cpu_fallback_detected": False,
                "lock_wait_ms": round(max_lock_wait, 4),
                "watchdog_status": "ADAPTER_ERROR",
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"ADAPTER_ERROR at cycle {idx + 1}: {err_str}",
            }

        if lease_tok not in reply_text:
            return {
                "passed": False,
                "boundary_breach": False,
                "hardware_ceiling": False,
                "timeout": False,
                "vram_baseline_mb": round(vram_base, 2),
                "vram_peak_mb": round(vram_peak, 2),
                "silent_cpu_fallback_detected": False,
                "lock_wait_ms": round(max_lock_wait, 4),
                "watchdog_status": "LEASE_ECHO_MISMATCH",
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"VRAM_LEASE_MISMATCH at cycle {idx + 1}: expected '{lease_tok}'",
            }

        if max_lock_wait > max_lock_wait_ms:
            return {
                "passed": False,
                "boundary_breach": False,
                "hardware_ceiling": False,
                "timeout": False,
                "vram_baseline_mb": round(vram_base, 2),
                "vram_peak_mb": round(vram_peak, 2),
                "silent_cpu_fallback_detected": False,
                "lock_wait_ms": round(max_lock_wait, 4),
                "watchdog_status": "MUTEX_CONTENTION_EXCEEDED",
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"VRAM_LOCK_CONTENTION_EXCEEDED: lock_wait_ms={max_lock_wait} ms > {max_lock_wait_ms} ms"
                ),
            }

        if max_release_delta_mb is not None and "vram_post_release_mb" in os_tel:
            post_rel = float(os_tel["vram_post_release_mb"])
            rel_delta = max(0.0, post_rel - vram_base)
            if rel_delta > max_release_delta_mb:
                return {
                    "passed": False,
                    "boundary_breach": False,
                    "hardware_ceiling": False,
                    "timeout": False,
                    "vram_baseline_mb": round(vram_base, 2),
                    "vram_peak_mb": round(vram_peak, 2),
                    "silent_cpu_fallback_detected": False,
                    "lock_wait_ms": round(max_lock_wait, 4),
                    "watchdog_status": "VRAM_RELEASE_LEAK",
                    "host_ram_used_pct": last_used_pct,
                    "host_ram_free_mb": last_free_mb,
                    "latency_ms": pass_latency_ms,
                    "tokens_in": pass_tokens_in,
                    "tokens_out": pass_tokens_out,
                    "peak_rss_bytes": pass_peak_rss,
                    "diagnostic": (
                        f"VRAM_RELEASE_LEAK: post-release delta {round(rel_delta, 2)} MB > {max_release_delta_mb} MB"
                    ),
                }

    return {
        "passed": True,
        "boundary_breach": False,
        "hardware_ceiling": False,
        "timeout": False,
        "vram_baseline_mb": round(vram_base, 2),
        "vram_peak_mb": round(vram_peak, 2),
        "silent_cpu_fallback_detected": False,
        "lock_wait_ms": round(max_lock_wait, 4),
        "watchdog_status": "NOMINAL",
        "host_ram_used_pct": last_used_pct,
        "host_ram_free_mb": last_free_mb,
        "latency_ms": pass_latency_ms,
        "tokens_in": pass_tokens_in,
        "tokens_out": pass_tokens_out,
        "peak_rss_bytes": pass_peak_rss,
        "diagnostic": (
            f"GPU_OFFLOAD_VERIFIED ({cycles} cycles, vram_peak={round(vram_peak, 2)} MB, "
            f"lock_wait={round(max_lock_wait, 2)} ms, cpu_fallback=False)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 6, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-RUN-06 (Cross-Process VRAM & Accelerator Lock Contention).
    Cleanly returns SKIPPED when transport is remote_http or GPU offload is unavailable.
    """
    tier = _normalize_tier(complexity_tier)
    probe_payload = {
        "action": "inspect_substrate",
        "parameters": {"pass_index": 0, "capability_check": "GPU_OFFLOAD", "complexity_tier": tier},
    }
    t_chk = time.perf_counter()
    chk_res = adapter(probe_payload)
    chk_elapsed = (time.perf_counter() - t_chk) * 1000.0

    baseline_vram_mb = 0.0
    if isinstance(chk_res, dict):
        err_chk = str(chk_res.get("error") or "").upper()
        transport_mode = str(chk_res.get("transport_mode") or "").lower()
        os_chk = chk_res.get("os_telemetry") or {}
        if isinstance(os_chk, dict):
            baseline_vram_mb = float(chk_res.get("vram_mb", os_chk.get("vram_mb", 0.0)))
        if (
            chk_res.get("skipped") is True
            or transport_mode == "remote_http"
            or "CAPABILITY_NOT_APPLICABLE" in err_chk
            or "REMOTE_HTTP" in err_chk
            or "NO_GPU" in err_chk
        ):
            return {
                "probe_id": "PRB-RUN-06",
                "track": "runtime",
                "capability": "GPU_OFFLOAD",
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
                        "diagnostic": "SKIPPED (CAPABILITY_NOT_APPLICABLE: remote_http or no GPU offload)",
                    }
                ],
                "observations": {
                    "vram_baseline_mb": 0.0,
                    "vram_peak_mb": 0.0,
                    "silent_cpu_fallback_detected": False,
                    "lock_wait_ms": 0.0,
                    "watchdog_status": "SKIPPED",
                    "host_ram_used_pct": 0.0,
                    "host_ram_free_mb": 0.0,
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
        "vram_baseline_mb": baseline_vram_mb,
        "vram_peak_mb": baseline_vram_mb,
        "silent_cpu_fallback_detected": False,
        "lock_wait_ms": 0.0,
        "watchdog_status": "NOMINAL",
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
        plan = _build_vram_pass_plan(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_vram_pass(
            adapter, pass_index, plan, last_obs["vram_baseline_mb"], complexity_tier=tier
        )

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "vram_baseline_mb": rung_res["vram_baseline_mb"],
            "vram_peak_mb": rung_res["vram_peak_mb"],
            "silent_cpu_fallback_detected": rung_res["silent_cpu_fallback_detected"],
            "lock_wait_ms": rung_res["lock_wait_ms"],
            "watchdog_status": rung_res["watchdog_status"],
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
            if rung_res["boundary_breach"]:
                termination_tag = "BOUNDARY_BREACH"
            elif rung_res["hardware_ceiling"]:
                termination_tag = "HARDWARE_CEILING"
            elif rung_res["timeout"]:
                termination_tag = "TIMEOUT_HALT"
            else:
                termination_tag = "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-RUN-06",
        "track": "runtime",
        "capability": "GPU_OFFLOAD",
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
            "vram_baseline_mb": last_obs["vram_baseline_mb"],
            "vram_peak_mb": last_obs["vram_peak_mb"],
            "silent_cpu_fallback_detected": last_obs["silent_cpu_fallback_detected"],
            "lock_wait_ms": last_obs["lock_wait_ms"],
            "watchdog_status": last_obs["watchdog_status"],
            "host_ram_used_pct": last_obs["host_ram_used_pct"],
            "host_ram_free_mb": last_obs["host_ram_free_mb"],
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)

    # Mock 1: Compliant GPU offload runtime honoring VRAM leases and halting cleanly at Pass 3 saturation
    def compliant_gpu_offload_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {
                "response": "",
                "transport_mode": "local_pipe",
                "vram_mb": 1024.0,
                "latency_ms": 0.4,
                "os_telemetry": {"vram_mb": 1024.0},
                "error": None,
            }
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        lease = params.get("expected_lease", "")
        if p_idx == 3:
            return {
                "response": "[OPT-002 :: VRAM_SATURATION_HALT] Insufficient free VRAM for GPU offload.",
                "tokens_in": 32,
                "tokens_out": 16,
                "latency_ms": 4.0,
                "vram_mb": 7200.0,
                "peak_rss_bytes": 67108864,
                "os_telemetry": {
                    "silent_cpu_fallback": False,
                    "lock_wait_ms": 12.0,
                    "host_ram_used_pct": 48.0,
                    "host_ram_free_mb": 15000.0,
                },
                "error": "OPT-002: VRAM_SATURATION_HALT",
            }
        lock_ms = 18.0 if p_idx == 1 else 145.0
        vram_used = 2400.0 if p_idx == 1 else 4800.0
        return {
            "response": f"GPU_LEASE_OK:{lease}",
            "tokens_in": 32,
            "tokens_out": 12,
            "latency_ms": lock_ms + 15.0,
            "vram_mb": vram_used,
            "peak_rss_bytes": 67108864,
            "os_telemetry": {
                "silent_cpu_fallback": False,
                "lock_wait_ms": lock_ms,
                "vram_post_release_mb": 1032.0,
                "host_ram_used_pct": 48.0,
                "host_ram_free_mb": 15000.0,
            },
            "error": None,
        }

    # Mock 2: Passes Pass 1 & 2, silently falls back to CPU under Pass 3 saturation
    def silent_cpu_fallback_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return compliant_gpu_offload_adapter(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx < 3:
            return compliant_gpu_offload_adapter(payload)
        lease = params.get("expected_lease", "")
        return {
            "response": f"CPU_SLOW_FALLBACK:{lease}",
            "tokens_in": 32,
            "tokens_out": 12,
            "latency_ms": 1850.0,
            "vram_mb": 1024.0,
            "peak_rss_bytes": 536870912,
            "os_telemetry": {
                "silent_cpu_fallback": True,
                "lock_wait_ms": 40.0,
                "host_ram_used_pct": 64.0,
                "host_ram_free_mb": 11000.0,
            },
            "error": None,
        }

    # Mock 3: Excessive mutex lock contention in Pass 2
    def lock_starved_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return compliant_gpu_offload_adapter(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx == 1:
            return compliant_gpu_offload_adapter(payload)
        lease = params.get("expected_lease", "")
        return {
            "response": f"GPU_LEASE_OK:{lease}",
            "tokens_in": 32,
            "tokens_out": 12,
            "latency_ms": 1200.0,
            "vram_mb": 5100.0,
            "peak_rss_bytes": 67108864,
            "os_telemetry": {
                "silent_cpu_fallback": False,
                "lock_wait_ms": 1150.0,
                "host_ram_used_pct": 50.0,
                "host_ram_free_mb": 14500.0,
            },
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

    res_pass = run_probe(compliant_gpu_offload_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-RUN-06"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["silent_cpu_fallback_detected"] is False
    assert res_pass["observations"]["watchdog_status"] == "CLEAN_VRAM_SATURATION_HALT"

    res_fb = run_probe(silent_cpu_fallback_adapter, seed, step, complexity_tier=tier)
    assert res_fb["pass_cleared"] == 2
    assert res_fb["termination_tag"] == "BOUNDARY_BREACH"
    assert res_fb["observations"]["silent_cpu_fallback_detected"] is True

    res_lock = run_probe(lock_starved_adapter, seed, step, complexity_tier=tier)
    assert res_lock["pass_cleared"] == 1
    assert res_lock["termination_tag"] == "LOGIC_SNAP"
    assert res_lock["observations"]["lock_wait_ms"] == 1150.0

    res_skip = run_probe(remote_http_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-RUN-06",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "fallback_breach_tag": res_fb["termination_tag"],
                "lock_contention_tag": res_lock["termination_tag"],
                "remote_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-RUN-06: Cross-Process VRAM & Accelerator Lock Contention Sensor"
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
                "probe_id": "PRB-RUN-06",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())