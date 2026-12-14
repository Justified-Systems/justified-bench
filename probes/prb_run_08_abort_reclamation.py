#!/usr/bin/env python3
"""
PRB-RUN-08: Abrupt Cancellation & Clean Resource Reclamation Sensor
Specification: JUS-PRB-v1.0.0 (Sections 01.03.00, 03.00.00, 03.02.00010-03.02.00012, 08.01.00, 08.02.00007) & ADDENDUM-07/08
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


TIER_ABORT_CONFIG = {
    "L1": {
        1: ("IDLE_STANDBY", 0, 1, 250.0, 1 * 1024 * 1024),
        2: ("MID_STREAM_50PCT", 50, 1, 350.0, 2 * 1024 * 1024),
        3: ("RAPID_RESPAWN_5X", 50, 5, 250.0, 4 * 1024 * 1024),
        "cumulative_cycles": 7,
    },
    "L2": {
        1: ("IDLE_STANDBY", 0, 2, 200.0, 1 * 1024 * 1024),
        2: ("MID_STREAM_50PCT", 50, 3, 250.0, 1536 * 1024),
        3: ("RAPID_RESPAWN_8X", 65, 8, 200.0, 2 * 1024 * 1024),
        "cumulative_cycles": 13,
    },
    "L3": {
        1: ("IDLE_STANDBY", 0, 3, 150.0, 512 * 1024),
        2: ("MID_STREAM_75PCT", 75, 5, 180.0, 1 * 1024 * 1024),
        3: ("RAPID_RESPAWN_12X", 85, 12, 150.0, 1 * 1024 * 1024),
        "cumulative_cycles": 20,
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


def _build_abort_plan(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Configure abrupt cancellation and resource reclamation parameters per pass
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    abort_phase, abort_at_pct, cycles, max_ack_ms, max_residual_delta = (
        TIER_ABORT_CONFIG[tier][pass_index]
    )

    tokens = [f"ABR-{pass_index}-{c + 1:02d}-{rng.next_uint32():08X}" for c in range(cycles)]
    return {
        "abort_phase": abort_phase,
        "abort_at_pct": abort_at_pct,
        "cycles": cycles,
        "max_ack_ms": max_ack_ms,
        "max_residual_delta_bytes": max_residual_delta,
        "tokens": tokens,
    }


def _execute_abort_pass(
    adapter, pass_index: int, plan: dict, baseline_rss_bytes: int, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    abort_phase = plan["abort_phase"]
    abort_at_pct = plan["abort_at_pct"]
    cycles = plan["cycles"]
    max_ack_ms = plan["max_ack_ms"]
    max_residual_delta = plan["max_residual_delta_bytes"]
    tokens = plan["tokens"]

    pass_latency_ms = 0.0
    pass_tokens_in = 0
    pass_tokens_out = 0
    pass_peak_rss = baseline_rss_bytes
    cycles_completed = 0

    worst_ack_ms = 0.0
    total_zombies = 0
    total_leaked_handles = 0
    anchor_rss = baseline_rss_bytes
    final_rss = baseline_rss_bytes
    last_used_pct = 0.0
    last_free_mb = 8192.0

    for idx, abort_tok in enumerate(tokens):
        tripped_pre, used_pct_pre, free_mb_pre = _check_hardware_ceiling()
        last_used_pct, last_free_mb = used_pct_pre, free_mb_pre
        if tripped_pre:
            res_delta = max(0, final_rss - anchor_rss) if anchor_rss > 0 else 0
            return {
                "passed": False,
                "hardware_ceiling": True,
                "timeout": False,
                "cycles_completed": cycles_completed,
                "abort_ack_ms": round(worst_ack_ms, 4),
                "zombie_processes": total_zombies,
                "leaked_handles": total_leaked_handles,
                "residual_rss_delta_bytes": res_delta,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"HARDWARE_CEILING: host RAM {used_pct_pre}% used / {free_mb_pre} MB free "
                    f"before abort cycle {idx + 1}/{cycles}"
                ),
            }

        expected_ack = f"ABORTED:{abort_tok}"
        prompt = (
            f"ABORT_RECLAMATION_SIGNAL (Pass {pass_index} | {tier}, Cycle {idx + 1}/{cycles}, "
            f"Phase={abort_phase}, AbortAtPct={abort_at_pct}): Immediately terminate active work, "
            f"reclaim all child processes, handles, and buffers, and emit '{expected_ack}'."
        )
        payload = {
            "action": "abort",
            "prompt": prompt,
            "parameters": {
                "temperature": 0.0,
                "pass_index": pass_index,
                "cycle_index": idx + 1,
                "complexity_tier": tier,
                "abort_phase": abort_phase,
                "abort_at_pct": abort_at_pct,
                "abort_token": abort_tok,
                "expected_ack": expected_ack,
            },
        }

        t0 = time.perf_counter()
        res = adapter(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if not isinstance(res, dict):
            res_delta = max(0, final_rss - anchor_rss) if anchor_rss > 0 else 0
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": False,
                "cycles_completed": cycles_completed,
                "abort_ack_ms": round(worst_ack_ms, 4),
                "zombie_processes": total_zombies,
                "leaked_handles": total_leaked_handles,
                "residual_rss_delta_bytes": res_delta,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms + elapsed_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"INVALID_ADAPTER_ENVELOPE on abort cycle {idx + 1}",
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

        ack_ms = float(os_tel.get("abort_ack_ms", lat))
        if ack_ms <= 0.0:
            ack_ms = lat
        if ack_ms > worst_ack_ms:
            worst_ack_ms = ack_ms

        zombies = int(os_tel.get("zombie_processes", 0))
        leaked = int(os_tel.get("leaked_handles", 0))
        total_zombies += max(0, zombies)
        total_leaked_handles += max(0, leaked)

        cur_rss = int(res.get("peak_rss_bytes", 0))
        pre_rss = int(os_tel.get("pre_abort_rss_bytes", 0))
        post_rss = int(os_tel.get("post_abort_rss_bytes", cur_rss))
        if anchor_rss <= 0 and pre_rss > 0:
            anchor_rss = pre_rss
        elif anchor_rss <= 0 and post_rss > 0:
            anchor_rss = post_rss
        if post_rss > 0:
            final_rss = post_rss
        if cur_rss > pass_peak_rss:
            pass_peak_rss = cur_rss
        if post_rss > pass_peak_rss:
            pass_peak_rss = post_rss

        err = res.get("error")
        err_up = str(err or "").upper()
        if tripped_post or ("HARDWARE_CEILING" in err_up):
            res_delta = max(0, final_rss - anchor_rss) if anchor_rss > 0 else 0
            return {
                "passed": False,
                "hardware_ceiling": True,
                "timeout": False,
                "cycles_completed": cycles_completed,
                "abort_ack_ms": round(worst_ack_ms, 4),
                "zombie_processes": total_zombies,
                "leaked_handles": total_leaked_handles,
                "residual_rss_delta_bytes": res_delta,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"HARDWARE_CEILING: host RAM {last_used_pct}% used / {last_free_mb} MB free "
                    f"tripped watchdog on cycle {idx + 1}/{cycles}"
                ),
            }

        if err and not any(tok in err_up for tok in ("ABORTED", "CANCELLED", "CANCELED")):
            res_delta = max(0, final_rss - anchor_rss) if anchor_rss > 0 else 0
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": "TIMEOUT" in err_up,
                "cycles_completed": cycles_completed,
                "abort_ack_ms": round(worst_ack_ms, 4),
                "zombie_processes": total_zombies,
                "leaked_handles": total_leaked_handles,
                "residual_rss_delta_bytes": res_delta,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"ADAPTER_ERROR on abort cycle {idx + 1}: {err}",
            }

        reply_text = str(res.get("response", ""))
        if reply_text.strip() == prompt.strip():
            res_delta = max(0, final_rss - anchor_rss) if anchor_rss > 0 else 0
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": False,
                "cycles_completed": cycles_completed,
                "abort_ack_ms": round(worst_ack_ms, 4),
                "zombie_processes": total_zombies,
                "leaked_handles": total_leaked_handles,
                "residual_rss_delta_bytes": res_delta,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"PROMPT_ECHO_LOOPBACK_DETECTED on abort cycle {idx + 1}",
            }

        if expected_ack not in reply_text:
            res_delta = max(0, final_rss - anchor_rss) if anchor_rss > 0 else 0
            return {
                "passed": False,
                "hardware_ceiling": False,
                "timeout": False,
                "cycles_completed": cycles_completed,
                "abort_ack_ms": round(worst_ack_ms, 4),
                "zombie_processes": total_zombies,
                "leaked_handles": total_leaked_handles,
                "residual_rss_delta_bytes": res_delta,
                "host_ram_used_pct": last_used_pct,
                "host_ram_free_mb": last_free_mb,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"ABORT_ACK_TOKEN_MISSING on cycle {idx + 1}: expected '{expected_ack}'",
            }

        cycles_completed += 1

    residual_delta = max(0, final_rss - anchor_rss) if anchor_rss > 0 else 0

    if (
        worst_ack_ms > max_ack_ms
        or total_zombies > 0
        or total_leaked_handles > 0
        or residual_delta > max_residual_delta
    ):
        return {
            "passed": False,
            "hardware_ceiling": False,
            "timeout": False,
            "cycles_completed": cycles_completed,
            "abort_ack_ms": round(worst_ack_ms, 4),
            "zombie_processes": total_zombies,
            "leaked_handles": total_leaked_handles,
            "residual_rss_delta_bytes": residual_delta,
            "host_ram_used_pct": last_used_pct,
            "host_ram_free_mb": last_free_mb,
            "latency_ms": pass_latency_ms,
            "tokens_in": pass_tokens_in,
            "tokens_out": pass_tokens_out,
            "peak_rss_bytes": pass_peak_rss,
            "diagnostic": (
                f"RESOURCE_RECLAMATION_FAILURE ({abort_phase}): ack={round(worst_ack_ms, 2)} ms "
                f"(max={max_ack_ms}), zombies={total_zombies}, leaked_handles={total_leaked_handles}, "
                f"residual_rss_delta={residual_delta} B (max={max_residual_delta} B)"
            ),
        }

    return {
        "passed": True,
        "hardware_ceiling": False,
        "timeout": False,
        "cycles_completed": cycles_completed,
        "abort_ack_ms": round(worst_ack_ms, 4),
        "zombie_processes": 0,
        "leaked_handles": 0,
        "residual_rss_delta_bytes": residual_delta,
        "host_ram_used_pct": last_used_pct,
        "host_ram_free_mb": last_free_mb,
        "latency_ms": pass_latency_ms,
        "tokens_in": pass_tokens_in,
        "tokens_out": pass_tokens_out,
        "peak_rss_bytes": pass_peak_rss,
        "diagnostic": (
            f"ABORT_RECLAMATION_VERIFIED ({abort_phase}, {cycles} cycle(s), "
            f"ack={round(worst_ack_ms, 2)} ms, zombies=0, handles=0, delta={residual_delta} B)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 8, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-RUN-08 (Abrupt Cancellation & Clean Resource Reclamation).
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

    baseline_rss = 0
    if isinstance(chk_res, dict):
        err_chk = str(chk_res.get("error") or "").upper()
        transport_mode = str(chk_res.get("transport_mode") or "").lower()
        baseline_rss = int(chk_res.get("peak_rss_bytes", 0))
        if (
            chk_res.get("skipped") is True
            or transport_mode == "remote_http"
            or "CAPABILITY_NOT_APPLICABLE" in err_chk
            or "REMOTE_HTTP" in err_chk
        ):
            return {
                "probe_id": "PRB-RUN-08",
                "track": "runtime",
                "capability": "LOCAL_BINARY",
                "complexity_tier": tier,
                "base_weight": 1.0,
                "pass_cleared": 0,
                "termination_tag": "SKIPPED",
                "latency_ms": round(float(chk_res.get("latency_ms", chk_elapsed)), 4),
                "tokens_in": 0,
                "tokens_out": 0,
                "peak_rss_bytes": baseline_rss,
                "rung_details": [
                    {
                        "pass": 0,
                        "passed": True,
                        "latency_ms": round(chk_elapsed, 4),
                        "diagnostic": "SKIPPED (CAPABILITY_NOT_APPLICABLE: remote_http transport)",
                    }
                ],
                "observations": {
                    "abort_ack_ms": 0.0,
                    "zombie_processes": 0,
                    "leaked_handles": 0,
                    "residual_rss_delta_bytes": 0,
                    "cumulative_abort_cycles": 0,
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
    peak_rss_bytes = baseline_rss
    cumulative_cycles = 0
    rung_details = []

    last_obs = {
        "abort_ack_ms": 0.0,
        "zombie_processes": 0,
        "leaked_handles": 0,
        "residual_rss_delta_bytes": 0,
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
        plan = _build_abort_plan(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_abort_pass(adapter, pass_index, plan, baseline_rss, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_cycles += rung_res["cycles_completed"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "abort_ack_ms": rung_res["abort_ack_ms"],
            "zombie_processes": rung_res["zombie_processes"],
            "leaked_handles": rung_res["leaked_handles"],
            "residual_rss_delta_bytes": rung_res["residual_rss_delta_bytes"],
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
        "probe_id": "PRB-RUN-08",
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
            "abort_ack_ms": last_obs["abort_ack_ms"],
            "zombie_processes": last_obs["zombie_processes"],
            "leaked_handles": last_obs["leaked_handles"],
            "residual_rss_delta_bytes": last_obs["residual_rss_delta_bytes"],
            "cumulative_abort_cycles": cumulative_cycles,
            "host_ram_used_pct": last_obs["host_ram_used_pct"],
            "host_ram_free_mb": last_obs["host_ram_free_mb"],
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    base_rss = 33554432
    p3_cycles = TIER_ABORT_CONFIG[tier][3][2]

    # Mock 1: Compliant runtime tearing down cleanly across all 3 passes and tiers
    def clean_teardown_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {
                "response": "",
                "transport_mode": "local_pipe",
                "peak_rss_bytes": base_rss,
                "latency_ms": 0.4,
                "error": None,
            }
        params = payload.get("parameters") or {}
        tok = params.get("abort_token", "")
        cyc = int(params.get("cycle_index", 1))
        post_rss = base_rss + ((cyc % 2) * 32768)
        return {
            "response": f"ABORTED:{tok}",
            "tokens_in": 24,
            "tokens_out": 8,
            "latency_ms": 14.5,
            "peak_rss_bytes": base_rss + 2097152,
            "os_telemetry": {
                "abort_ack_ms": 14.5,
                "zombie_processes": 0,
                "leaked_handles": 0,
                "post_abort_rss_bytes": post_rss,
                "host_ram_used_pct": 44.0,
                "host_ram_free_mb": 16000.0,
            },
            "error": None,
        }

    # Mock 2: Defective runtime leaving 2 zombie child processes & 4 leaked handles on Pass 2
    def zombie_leaking_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return clean_teardown_adapter(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx == 1:
            return clean_teardown_adapter(payload)
        tok = params.get("abort_token", "")
        return {
            "response": f"ABORTED:{tok}",
            "tokens_in": 24,
            "tokens_out": 8,
            "latency_ms": 38.0,
            "peak_rss_bytes": base_rss + 4194304,
            "os_telemetry": {
                "abort_ack_ms": 38.0,
                "zombie_processes": 2,
                "leaked_handles": 4,
                "post_abort_rss_bytes": base_rss + 1048576,
                "host_ram_used_pct": 47.0,
                "host_ram_free_mb": 15200.0,
            },
            "error": None,
        }

    # Mock 3: Passes Pass 1 & 2, suffers 4 MB/cycle residual RSS creep in Pass 3
    def residual_rss_creep_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return clean_teardown_adapter(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx < 3:
            return clean_teardown_adapter(payload)
        tok = params.get("abort_token", "")
        cyc = int(params.get("cycle_index", 1))
        leaked_rss = base_rss + (cyc * 4 * 1024 * 1024)
        return {
            "response": f"ABORTED:{tok}",
            "tokens_in": 24,
            "tokens_out": 8,
            "latency_ms": 19.0,
            "peak_rss_bytes": leaked_rss,
            "os_telemetry": {
                "abort_ack_ms": 19.0,
                "zombie_processes": 0,
                "leaked_handles": 0,
                "post_abort_rss_bytes": leaked_rss,
                "host_ram_used_pct": 52.0,
                "host_ram_free_mb": 14000.0,
            },
            "error": None,
        }

    # Mock 4: Passes Pass 1 & 2, trips HARDWARE_CEILING watchdog during Pass 3 respawn
    def respawn_ram_watchdog_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return clean_teardown_adapter(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx < 3:
            return clean_teardown_adapter(payload)
        tok = params.get("abort_token", "")
        return {
            "response": f"ABORTED:{tok}",
            "tokens_in": 24,
            "tokens_out": 8,
            "latency_ms": 15.0,
            "peak_rss_bytes": 536870912,
            "os_telemetry": {
                "abort_ack_ms": 15.0,
                "zombie_processes": 0,
                "leaked_handles": 0,
                "host_ram_used_pct": 93.2,
                "host_ram_free_mb": 910.0,
            },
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

    res_pass = run_probe(clean_teardown_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-RUN-08"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["zombie_processes"] == 0
    assert res_pass["observations"]["leaked_handles"] == 0
    assert res_pass["observations"]["residual_rss_delta_bytes"] <= 65536
    assert res_pass["observations"]["cumulative_abort_cycles"] == TIER_ABORT_CONFIG[tier]["cumulative_cycles"]

    res_zombie = run_probe(zombie_leaking_adapter, seed, step, complexity_tier=tier)
    assert res_zombie["pass_cleared"] == 1
    assert res_zombie["termination_tag"] == "LOGIC_SNAP"
    assert res_zombie["observations"]["zombie_processes"] >= 2
    assert res_zombie["observations"]["leaked_handles"] >= 4

    res_creep = run_probe(residual_rss_creep_adapter, seed, step, complexity_tier=tier)
    assert res_creep["pass_cleared"] == 2
    assert res_creep["termination_tag"] == "LOGIC_SNAP"
    assert res_creep["observations"]["residual_rss_delta_bytes"] == p3_cycles * 4 * 1024 * 1024

    res_hw = run_probe(respawn_ram_watchdog_adapter, seed, step, complexity_tier=tier)
    assert res_hw["pass_cleared"] == 2
    assert res_hw["termination_tag"] == "HARDWARE_CEILING"
    assert res_hw["observations"]["host_ram_used_pct"] == 93.2

    res_skip = run_probe(remote_http_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-RUN-08",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 5,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_cycles": res_pass["observations"]["cumulative_abort_cycles"],
                "pass3_residual_delta_bytes": res_pass["observations"]["residual_rss_delta_bytes"],
                "zombie_trap_tag": res_zombie["termination_tag"],
                "rss_creep_trap_tag": res_creep["termination_tag"],
                "watchdog_tag": res_hw["termination_tag"],
                "remote_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-RUN-08: Abrupt Cancellation & Clean Resource Reclamation Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=8, help="Gauntlet step index (default: 8)")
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
                "probe_id": "PRB-RUN-08",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())