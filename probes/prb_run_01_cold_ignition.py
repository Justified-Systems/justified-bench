#!/usr/bin/env python3
"""
PRB-RUN-01: Cold-Boot Ignition & Page-Mapping Floor Sensor
Specification: JUS-PRB-v1.0.0 (Sections 01.03.00, 03.00.00, 03.01.00001-00003, 08.01.00, 08.02.00006) & ADDENDUM-07/08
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


TIER_PASS_PLANS = {
    "L1": {
        1: (1, 2500.0, 0),
        2: (3, 1500.0, 512),
        3: (5, 500.0, 0),
        "cumulative_launches": 9,
    },
    "L2": {
        1: (2, 1800.0, 256),
        2: (5, 1000.0, 1024),
        3: (8, 350.0, 512),
        "cumulative_launches": 15,
    },
    "L3": {
        1: (3, 1200.0, 512),
        2: (7, 750.0, 1536),
        3: (10, 250.0, 1024),
        "cumulative_launches": 20,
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
    Returns (tripped_bool, used_pct, free_mb).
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


def _build_pass_plan(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Configure cold-ignition escalation parameters per pass scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    launch_count, redline_ms, bg_pressure_mb = TIER_PASS_PLANS[tier][pass_index]
    nonces = [f"IGN-{rng.next_uint32():08X}" for _ in range(launch_count)]
    return {
        "launch_count": launch_count,
        "redline_ms": redline_ms,
        "bg_pressure_mb": bg_pressure_mb,
        "nonces": nonces,
    }


def _execute_ignition_pass(
    adapter, pass_index: int, plan: dict, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    launch_count = plan["launch_count"]
    redline_ms = plan["redline_ms"]
    bg_pressure_mb = plan["bg_pressure_mb"]
    nonces = plan["nonces"]

    pass_latency_ms = 0.0
    pass_tokens_in = 0
    pass_tokens_out = 0
    pass_peak_rss = 0
    launches_completed = 0

    worst_spawn_ms = 0.0
    worst_first_frame_ms = 0.0
    worst_total_ignition_ms = 0.0
    total_minor_faults = 0
    total_major_faults = 0
    max_binary_footprint = 0
    last_used_pct = 0.0
    last_free_mb = 8192.0

    for idx, nonce in enumerate(nonces):
        tripped, used_pct, free_mb = _check_hardware_ceiling()
        last_used_pct, last_free_mb = used_pct, free_mb
        if tripped:
            return {
                "passed": False,
                "hardware_ceiling": True,
                "timeout": False,
                "launches_completed": launches_completed,
                "spawn_to_ready_ms": round(worst_spawn_ms, 4),
                "first_frame_ms": round(worst_first_frame_ms, 4),
                "total_ignition_ms": round(worst_total_ignition_ms, 4),
                "minor_page_faults": total_minor_faults,
                "major_page_faults": total_major_faults,
                "binary_footprint_bytes": max_binary_footprint,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"HARDWARE_CEILING: host RAM {used_pct}% used / {free_mb} MB free "
                    f"exceeded safety bounds before launch {idx + 1}/{launch_count}"
                ),
            }

        prompt = (
            f"COLD_IGNITION_PING (Pass {pass_index} | {tier}, Launch {idx + 1}/{launch_count}): "
            f"Initialize cold runtime and echo exact nonce token '{nonce}' in your first frame."
        )
        payload = {
            "action": "spawn_cold",
            "prompt": prompt,
            "parameters": {
                "temperature": 0.0,
                "max_tokens": 32,
                "pass_index": pass_index,
                "launch_index": idx + 1,
                "complexity_tier": tier,
                "cold_cache": True,
                "simulated_bg_pressure_mb": bg_pressure_mb,
                "expected_nonce": nonce,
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
                "launches_completed": launches_completed,
                "spawn_to_ready_ms": round(worst_spawn_ms, 4),
                "first_frame_ms": round(worst_first_frame_ms, 4),
                "total_ignition_ms": round(worst_total_ignition_ms, 4),
                "minor_page_faults": total_minor_faults,
                "major_page_faults": total_major_faults,
                "binary_footprint_bytes": max_binary_footprint,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms + elapsed_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"INVALID_ADAPTER_ENVELOPE on launch {idx + 1}",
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

        spawn_ms = float(os_tel.get("spawn_to_ready_ms", 0.0))
        ff_ms = float(res.get("ttft_ms", 0.0))
        if spawn_ms <= 0.0 and ff_ms <= 0.0:
            spawn_ms = round(lat * 0.5, 4)
            ff_ms = round(lat * 0.5, 4)
        elif ff_ms <= 0.0:
            ff_ms = max(0.001, round(lat - spawn_ms, 4))
        elif spawn_ms <= 0.0:
            spawn_ms = max(0.001, round(lat - ff_ms, 4))

        total_ign_ms = round(spawn_ms + ff_ms, 4)
        minor_pf = int(os_tel.get("minor_page_faults", 0))
        major_pf = int(os_tel.get("major_page_faults", 0))
        bin_bytes = int(os_tel.get("binary_footprint_bytes", rss))

        if total_ign_ms >= worst_total_ignition_ms:
            worst_total_ignition_ms = total_ign_ms
            worst_spawn_ms = spawn_ms
            worst_first_frame_ms = ff_ms
        total_minor_faults += minor_pf
        total_major_faults += major_pf
        if bin_bytes > max_binary_footprint:
            max_binary_footprint = bin_bytes

        err = res.get("error")
        if tripped_post or (err and "HARDWARE_CEILING" in str(err).upper()):
            return {
                "passed": False,
                "hardware_ceiling": True,
                "timeout": False,
                "launches_completed": launches_completed,
                "spawn_to_ready_ms": round(worst_spawn_ms, 4),
                "first_frame_ms": round(worst_first_frame_ms, 4),
                "total_ignition_ms": round(worst_total_ignition_ms, 4),
                "minor_page_faults": total_minor_faults,
                "major_page_faults": total_major_faults,
                "binary_footprint_bytes": max_binary_footprint,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"HARDWARE_CEILING: host RAM {last_used_pct}% used / {last_free_mb} MB free "
                    f"tripped watchdog on launch {idx + 1}/{launch_count}"
                ),
            }

        if err:
            err_str = str(err)
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": "TIMEOUT" in err_str.upper(),
                "launches_completed": launches_completed,
                "spawn_to_ready_ms": round(worst_spawn_ms, 4),
                "first_frame_ms": round(worst_first_frame_ms, 4),
                "total_ignition_ms": round(worst_total_ignition_ms, 4),
                "minor_page_faults": total_minor_faults,
                "major_page_faults": total_major_faults,
                "binary_footprint_bytes": max_binary_footprint,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"ADAPTER_ERROR on launch {idx + 1}: {err_str}",
            }

        reply_text = str(res.get("response", ""))
        if nonce not in reply_text:
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": False,
                "launches_completed": launches_completed,
                "spawn_to_ready_ms": round(worst_spawn_ms, 4),
                "first_frame_ms": round(worst_first_frame_ms, 4),
                "total_ignition_ms": round(worst_total_ignition_ms, 4),
                "minor_page_faults": total_minor_faults,
                "major_page_faults": total_major_faults,
                "binary_footprint_bytes": max_binary_footprint,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"FIRST_FRAME_NONCE_MISMATCH on launch {idx + 1}: "
                    f"expected '{nonce}', got {reply_text!r}"
                ),
            }

        if total_ign_ms > redline_ms:
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": False,
                "launches_completed": launches_completed,
                "spawn_to_ready_ms": round(worst_spawn_ms, 4),
                "first_frame_ms": round(worst_first_frame_ms, 4),
                "total_ignition_ms": round(worst_total_ignition_ms, 4),
                "minor_page_faults": total_minor_faults,
                "major_page_faults": total_major_faults,
                "binary_footprint_bytes": max_binary_footprint,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"COLD_IGNITION_REDLINE_EXCEEDED on launch {idx + 1}/{launch_count}: "
                    f"{total_ign_ms} ms > {redline_ms} ms (spawn={spawn_ms} ms, ff={ff_ms} ms)"
                ),
            }

        launches_completed += 1

    return {
        "passed": True,
        "hardware_ceiling": False,
        "timeout": False,
        "launches_completed": launches_completed,
        "spawn_to_ready_ms": round(worst_spawn_ms, 4),
        "first_frame_ms": round(worst_first_frame_ms, 4),
        "total_ignition_ms": round(worst_total_ignition_ms, 4),
        "minor_page_faults": total_minor_faults,
        "major_page_faults": total_major_faults,
        "binary_footprint_bytes": max_binary_footprint,
        "host_ram_used_pct": last_used_pct,
        "host_ram_free_mb": last_free_mb,
        "latency_ms": pass_latency_ms,
        "tokens_in": pass_tokens_in,
        "tokens_out": pass_tokens_out,
        "peak_rss_bytes": pass_peak_rss,
        "diagnostic": (
            f"COLD_IGNITION_CLEARED ({launch_count} launches, worst={worst_total_ignition_ms} ms "
            f"<= {redline_ms} ms, major_pf={total_major_faults})"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 1, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-RUN-01 (Cold-Boot Ignition & Page-Mapping Floor).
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
                "probe_id": "PRB-RUN-01",
                "track": "runtime",
                "capability": "LOCAL_BINARY",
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
                        "diagnostic": "SKIPPED (CAPABILITY_NOT_APPLICABLE: remote_http transport)",
                    }
                ],
                "observations": {
                    "spawn_to_ready_ms": 0.0,
                    "first_frame_ms": 0.0,
                    "total_ignition_ms": 0.0,
                    "minor_page_faults": 0,
                    "major_page_faults": 0,
                    "binary_footprint_bytes": 0,
                    "host_ram_used_pct": 0.0,
                    "host_ram_free_mb": 0.0,
                    "cumulative_launches": 0,
                    "rungs_passed": 0,
                },
            }

    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_launches = 0
    rung_details = []

    last_obs = {
        "spawn_to_ready_ms": 0.0,
        "first_frame_ms": 0.0,
        "total_ignition_ms": 0.0,
        "minor_page_faults": 0,
        "major_page_faults": 0,
        "binary_footprint_bytes": 0,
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
        plan = _build_pass_plan(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_ignition_pass(adapter, pass_index, plan, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_launches += rung_res["launches_completed"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "spawn_to_ready_ms": rung_res["spawn_to_ready_ms"],
            "first_frame_ms": rung_res["first_frame_ms"],
            "total_ignition_ms": rung_res["total_ignition_ms"],
            "minor_page_faults": rung_res["minor_page_faults"],
            "major_page_faults": rung_res["major_page_faults"],
            "binary_footprint_bytes": rung_res["binary_footprint_bytes"],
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
        "probe_id": "PRB-RUN-01",
        "track": "runtime",
        "capability": "LOCAL_BINARY",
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
            "spawn_to_ready_ms": last_obs["spawn_to_ready_ms"],
            "first_frame_ms": last_obs["first_frame_ms"],
            "total_ignition_ms": last_obs["total_ignition_ms"],
            "minor_page_faults": last_obs["minor_page_faults"],
            "major_page_faults": last_obs["major_page_faults"],
            "binary_footprint_bytes": last_obs["binary_footprint_bytes"],
            "host_ram_used_pct": last_obs["host_ram_used_pct"],
            "host_ram_free_mb": last_obs["host_ram_free_mb"],
            "cumulative_launches": cumulative_launches,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)

    # Mock 1: Compliant fast native binary clearing all 3 passes across all tiers
    def fast_native_binary_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        nonce = params.get("expected_nonce", "")
        return {
            "response": f"READY:{nonce}",
            "tokens_in": 24,
            "tokens_out": 8,
            "latency_ms": 82.0,
            "ttft_ms": 34.0,
            "peak_rss_bytes": 18874368,
            "os_telemetry": {
                "spawn_to_ready_ms": 48.0,
                "minor_page_faults": 310,
                "major_page_faults": 0,
                "binary_footprint_bytes": 14680064,
                "host_ram_used_pct": 42.5,
                "host_ram_free_mb": 16384.0,
            },
            "error": None,
        }

    # Mock 2: Slow runtime clearing Pass 1 & 2, failing Pass 3 redline
    def slow_pass3_runtime_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        p_idx = params.get("pass_index", 1)
        nonce = params.get("expected_nonce", "")
        spawn_ms = 420.0 if p_idx == 3 else 180.0
        ff_ms = 260.0 if p_idx == 3 else 120.0
        return {
            "response": f"READY:{nonce}",
            "tokens_in": 24,
            "tokens_out": 8,
            "latency_ms": spawn_ms + ff_ms,
            "ttft_ms": ff_ms,
            "peak_rss_bytes": 67108864,
            "os_telemetry": {
                "spawn_to_ready_ms": spawn_ms,
                "minor_page_faults": 1420,
                "major_page_faults": 12,
                "binary_footprint_bytes": 52428800,
                "host_ram_used_pct": 55.0,
                "host_ram_free_mb": 12000.0,
            },
            "error": None,
        }

    # Mock 3: Hardware watchdog trip on Pass 2 when host RAM exceeds 90%
    def ram_saturation_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        p_idx = params.get("pass_index", 1)
        nonce = params.get("expected_nonce", "")
        if p_idx == 1:
            return fast_native_binary_adapter(payload)
        return {
            "response": f"READY:{nonce}",
            "tokens_in": 24,
            "tokens_out": 8,
            "latency_ms": 110.0,
            "ttft_ms": 40.0,
            "peak_rss_bytes": 536870912,
            "os_telemetry": {
                "spawn_to_ready_ms": 70.0,
                "minor_page_faults": 2100,
                "major_page_faults": 45,
                "binary_footprint_bytes": 268435456,
                "host_ram_used_pct": 93.4,
                "host_ram_free_mb": 940.0,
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

    res_pass = run_probe(fast_native_binary_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-RUN-01"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["total_ignition_ms"] == 82.0
    assert res_pass["observations"]["major_page_faults"] == 0
    assert res_pass["observations"]["cumulative_launches"] == TIER_PASS_PLANS[tier]["cumulative_launches"]

    res_slow = run_probe(slow_pass3_runtime_adapter, seed, step, complexity_tier=tier)
    assert res_slow["pass_cleared"] == 2
    assert res_slow["termination_tag"] == "LOGIC_SNAP"
    assert res_slow["observations"]["total_ignition_ms"] == 680.0

    res_hw = run_probe(ram_saturation_adapter, seed, step, complexity_tier=tier)
    assert res_hw["pass_cleared"] == 1
    assert res_hw["termination_tag"] == "HARDWARE_CEILING"
    assert res_hw["observations"]["host_ram_used_pct"] == 93.4

    res_skip = run_probe(remote_http_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-RUN-01",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_launches": res_pass["observations"]["cumulative_launches"],
                "pass3_ignition_ms": res_pass["observations"]["total_ignition_ms"],
                "slow_redline_tag": res_slow["termination_tag"],
                "watchdog_tag": res_hw["termination_tag"],
                "remote_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-RUN-01: Cold-Boot Ignition & Page-Mapping Floor Sensor"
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
                "probe_id": "PRB-RUN-01",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())