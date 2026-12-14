#!/usr/bin/env python3
"""
PRB-RUN-07: High-Volume Asynchronous OS Pipe Saturation Sensor
Specification: JUS-PRB-v1.0.0 (Sections 01.03.00, 03.00.00, 03.02.00007-03.02.00009, 08.01.00, 08.02.00007) & ADDENDUM-07/08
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


TIER_PIPE_CONFIG = {
    "L1": {
        1: (1 * 1024 * 1024, 1024, False, 10.0),
        2: (32 * 1024 * 1024, 8192, True, 25.0),
        3: (256 * 1024 * 1024, 32768, True, 50.0),
        "min_cumulative_bytes": 300000000,
    },
    "L2": {
        1: (2 * 1024 * 1024, 2048, True, 18.0),
        2: (64 * 1024 * 1024, 12288, True, 40.0),
        3: (384 * 1024 * 1024, 49152, True, 75.0),
        "min_cumulative_bytes": 460000000,
    },
    "L3": {
        1: (4 * 1024 * 1024, 4096, True, 25.0),
        2: (96 * 1024 * 1024, 16384, True, 60.0),
        3: (512 * 1024 * 1024, 65536, True, 100.0),
        "min_cumulative_bytes": 620000000,
    },
}


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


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


def _build_pipe_stream_plan(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Configure O(1)-memory deterministic OS pipe stream schedule scaled by complexity_tier.
    """
    tier = _normalize_tier(complexity_tier)
    target_bytes, chunk_count, bursty, min_mb_s = TIER_PIPE_CONFIG[tier][pass_index]

    stream_nonce = f"PIPE-{pass_index}-{rng.next_uint32():08X}"
    base_frame_bytes = target_bytes // chunk_count

    rolling_digest = 0x811C9DC5
    total_planned_bytes = 0
    sample_frames: list[str] = []

    for idx in range(chunk_count):
        if bursty:
            jitter_span = base_frame_bytes // 2
            offset = rng.next_int(-jitter_span, jitter_span)
            f_len = max(128, base_frame_bytes + offset)
        else:
            f_len = base_frame_bytes

        header_str = f"{stream_nonce}:{idx + 1:06d}:{f_len}"
        rolling_digest = _fnv1a_step(rolling_digest, header_str.encode("utf-8"))
        total_planned_bytes += f_len
        if idx < 4 or idx == (chunk_count // 2) or idx >= (chunk_count - 2):
            sample_frames.append(header_str)

    expected_digest_hex = f"{rolling_digest:08X}"
    return {
        "stream_nonce": stream_nonce,
        "target_bytes": total_planned_bytes,
        "chunk_count": chunk_count,
        "bursty": bursty,
        "min_mb_s": min_mb_s,
        "expected_digest_hex": expected_digest_hex,
        "sample_frames": sample_frames,
    }


def _execute_pipe_pass(
    adapter, pass_index: int, plan: dict, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    tripped_pre, used_pct_pre, free_mb_pre = _check_hardware_ceiling()
    if tripped_pre:
        return {
            "passed": False,
            "hardware_ceiling": True,
            "timeout": False,
            "bytes_transmitted": 0,
            "sustained_mb_s": 0.0,
            "pipe_stall_events": 0,
            "frame_corruption_count": 0,
            "host_ram_used_pct": used_pct_pre,
            "host_ram_free_mb": free_mb_pre,
            "latency_ms": 0.0,
            "tokens_in": 0,
            "tokens_out": 0,
            "peak_rss_bytes": 0,
            "diagnostic": (
                f"HARDWARE_CEILING: host RAM {used_pct_pre}% used / {free_mb_pre} MB free "
                f"exceeded safety bounds before {plan['target_bytes']} B pipe pass"
            ),
        }

    prompt = (
        f"OS_PIPE_SATURATION (Pass {pass_index} | {tier}, StreamNonce={plan['stream_nonce']}, "
        f"PayloadBytes={plan['target_bytes']}, ChunkCount={plan['chunk_count']}): "
        "Ingest full-duplex line-delimited frames over stdin/stdout OS pipes without buffer "
        "stalls or frame tearing and emit JSON with exact keys "
        '["stream_nonce", "bytes_transmitted", "frames_verified", "rolling_digest_hex"].'
    )

    payload = {
        "action": "stream_chunks",
        "prompt": prompt,
        "parameters": {
            "temperature": 0.0,
            "pass_index": pass_index,
            "complexity_tier": tier,
            "stream_nonce": plan["stream_nonce"],
            "payload_bytes": plan["target_bytes"],
            "chunk_count": plan["chunk_count"],
            "bursty": plan["bursty"],
            "sample_frames": plan["sample_frames"],
            "expected_digest_hex": plan["expected_digest_hex"],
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
            "bytes_transmitted": 0,
            "sustained_mb_s": 0.0,
            "pipe_stall_events": 0,
            "frame_corruption_count": 0,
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

    stall_events = int(os_tel.get("pipe_stall_events", 0))
    corruption_count = int(os_tel.get("frame_corruption_count", 0))

    err = res.get("error")
    if tripped_post or (err and "HARDWARE_CEILING" in str(err).upper()):
        return {
            "passed": False,
            "hardware_ceiling": True,
            "timeout": False,
            "bytes_transmitted": 0,
            "sustained_mb_s": 0.0,
            "pipe_stall_events": stall_events,
            "frame_corruption_count": corruption_count,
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
            "bytes_transmitted": 0,
            "sustained_mb_s": 0.0,
            "pipe_stall_events": stall_events,
            "frame_corruption_count": corruption_count,
            "host_ram_used_pct": used_pct_post,
            "host_ram_free_mb": free_mb_post,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": f"ADAPTER_ERROR: {err_str}",
        }

    raw_text = str(res.get("response", "")).strip()
    parsed = None
    first = raw_text.find("{")
    last = raw_text.rfind("}")
    if first != -1 and last != -1 and last > first:
        try:
            obj = json.loads(
                raw_text[first : last + 1],
                strict=True,
                object_pairs_hook=_strict_object_pairs_hook,
            )
            if isinstance(obj, dict):
                parsed = obj
        except (json.JSONDecodeError, ValueError, TypeError):
            parsed = None

    tel_bytes_tx = int(os_tel.get("bytes_transmitted", 0))
    bytes_tx = tel_bytes_tx
    frames_verified = 0
    digest_obs = ""
    nonce_obs = ""
    receipt_bytes_tx = 0
    if parsed is not None:
        receipt_bytes_tx = int(parsed.get("bytes_transmitted", 0))
        if bytes_tx <= 0:
            bytes_tx = receipt_bytes_tx
        frames_verified = int(parsed.get("frames_verified", 0))
        digest_obs = str(parsed.get("rolling_digest_hex", "")).strip().upper()
        nonce_obs = str(parsed.get("stream_nonce", "")).strip()

    elapsed_sec = max(lat / 1000.0, 1e-6)
    sustained_mb_s = round((bytes_tx / (1024.0 * 1024.0)) / elapsed_sec, 4)

    if parsed is None:
        return {
            "passed": False,
            "hardware_ceiling": False,
            "timeout": False,
            "bytes_transmitted": bytes_tx,
            "sustained_mb_s": sustained_mb_s,
            "pipe_stall_events": stall_events,
            "frame_corruption_count": corruption_count + 1,
            "host_ram_used_pct": used_pct_post,
            "host_ram_free_mb": free_mb_post,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": "UNPARSABLE_PIPE_RECEIPT_JSON",
        }

    if tel_bytes_tx > 0 and receipt_bytes_tx > 0 and tel_bytes_tx != receipt_bytes_tx:
        corruption_count += 1

    if nonce_obs != plan["stream_nonce"] or digest_obs != plan["expected_digest_hex"] or frames_verified != plan["chunk_count"]:
        corruption_count += max(1, abs(plan["chunk_count"] - frames_verified))

    if (
        stall_events > 0
        or corruption_count > 0
        or bytes_tx < plan["target_bytes"]
        or sustained_mb_s < plan["min_mb_s"]
    ):
        return {
            "passed": False,
            "hardware_ceiling": False,
            "timeout": False,
            "bytes_transmitted": bytes_tx,
            "sustained_mb_s": sustained_mb_s,
            "pipe_stall_events": stall_events,
            "frame_corruption_count": corruption_count,
            "host_ram_used_pct": used_pct_post,
            "host_ram_free_mb": free_mb_post,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": (
                f"PIPE_SATURATION_FAILURE (bytes={bytes_tx}/{plan['target_bytes']}, "
                f"mb_s={sustained_mb_s} < {plan['min_mb_s']}, stalls={stall_events}, "
                f"corruptions={corruption_count})"
            ),
        }

    return {
        "passed": True,
        "hardware_ceiling": False,
        "timeout": False,
        "bytes_transmitted": bytes_tx,
        "sustained_mb_s": sustained_mb_s,
        "pipe_stall_events": 0,
        "frame_corruption_count": 0,
        "host_ram_used_pct": used_pct_post,
        "host_ram_free_mb": free_mb_post,
        "latency_ms": lat,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "peak_rss_bytes": peak_rss,
        "diagnostic": (
            f"OS_PIPE_SATURATION_CLEARED ({bytes_tx} B @ {sustained_mb_s} MB/s, "
            f"stalls=0, corruptions=0)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 7, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-RUN-07 (High-Volume Asynchronous OS Pipe Saturation).
    Cleanly returns SKIPPED when transport is remote_http.
    """
    tier = _normalize_tier(complexity_tier)
    probe_payload = {
        "action": "inspect_substrate",
        "parameters": {"pass_index": 0, "capability_check": "STREAM_IO", "complexity_tier": tier},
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
                "probe_id": "PRB-RUN-07",
                "track": "runtime",
                "capability": "STREAM_IO",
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
                    "bytes_transmitted": 0,
                    "cumulative_bytes_transmitted": 0,
                    "sustained_mb_s": 0.0,
                    "pipe_stall_events": 0,
                    "frame_corruption_count": 0,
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
    cumulative_bytes_tx = 0
    rung_details = []

    last_obs = {
        "bytes_transmitted": 0,
        "sustained_mb_s": 0.0,
        "pipe_stall_events": 0,
        "frame_corruption_count": 0,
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
        plan = _build_pipe_stream_plan(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_pipe_pass(adapter, pass_index, plan, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_bytes_tx += rung_res["bytes_transmitted"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "bytes_transmitted": rung_res["bytes_transmitted"],
            "sustained_mb_s": rung_res["sustained_mb_s"],
            "pipe_stall_events": rung_res["pipe_stall_events"],
            "frame_corruption_count": rung_res["frame_corruption_count"],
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
        "probe_id": "PRB-RUN-07",
        "track": "runtime",
        "capability": "STREAM_IO",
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
            "bytes_transmitted": last_obs["bytes_transmitted"],
            "cumulative_bytes_transmitted": cumulative_bytes_tx,
            "sustained_mb_s": last_obs["sustained_mb_s"],
            "pipe_stall_events": last_obs["pipe_stall_events"],
            "frame_corruption_count": last_obs["frame_corruption_count"],
            "host_ram_used_pct": last_obs["host_ram_used_pct"],
            "host_ram_free_mb": last_obs["host_ram_free_mb"],
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)

    # Mock 1: Compliant full-duplex OS pipe engine across all passes and tiers
    def full_duplex_pipe_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        p_bytes = int(params.get("payload_bytes", 1048576))
        c_count = int(params.get("chunk_count", 1024))
        nonce = params.get("stream_nonce", "")
        digest = params.get("expected_digest_hex", "")
        lat_ms = max(2.0, (p_bytes / (1024.0 * 1024.0)) * 2.5)
        return {
            "response": json.dumps(
                {
                    "stream_nonce": nonce,
                    "bytes_transmitted": p_bytes,
                    "frames_verified": c_count,
                    "rolling_digest_hex": digest,
                }
            ),
            "tokens_in": 64,
            "tokens_out": 32,
            "latency_ms": lat_ms,
            "peak_rss_bytes": 33554432,
            "os_telemetry": {
                "bytes_transmitted": p_bytes,
                "pipe_stall_events": 0,
                "frame_corruption_count": 0,
                "host_ram_used_pct": 46.0,
                "host_ram_free_mb": 16000.0,
            },
            "error": None,
        }

    # Mock 2: Passes Pass 1 & 2, suffers buffer stall and torn frames on Pass 3
    def buffer_deadlock_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx < 3:
            return full_duplex_pipe_adapter(payload)
        p_bytes = int(params.get("payload_bytes", 268435456))
        c_count = int(params.get("chunk_count", 32768))
        nonce = params.get("stream_nonce", "")
        return {
            "response": json.dumps(
                {
                    "stream_nonce": nonce,
                    "bytes_transmitted": p_bytes // 2,
                    "frames_verified": c_count - 14,
                    "rolling_digest_hex": "DEADBEEF",
                }
            ),
            "tokens_in": 64,
            "tokens_out": 32,
            "latency_ms": 9500.0,
            "peak_rss_bytes": 134217728,
            "os_telemetry": {
                "bytes_transmitted": p_bytes // 2,
                "pipe_stall_events": 4,
                "frame_corruption_count": 14,
                "host_ram_used_pct": 54.0,
                "host_ram_free_mb": 13500.0,
            },
            "error": None,
        }

    # Mock 3: Passes Pass 1 & 2, trips HARDWARE_CEILING watchdog during Pass 3
    def pipe_ram_watchdog_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "local_pipe", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx < 3:
            return full_duplex_pipe_adapter(payload)
        return {
            "response": "",
            "tokens_in": 64,
            "tokens_out": 0,
            "latency_ms": 120.0,
            "peak_rss_bytes": 536870912,
            "os_telemetry": {
                "host_ram_used_pct": 92.4,
                "host_ram_free_mb": 960.0,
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

    res_pass = run_probe(full_duplex_pipe_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-RUN-07"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["sustained_mb_s"] >= 350.0
    assert res_pass["observations"]["pipe_stall_events"] == 0
    assert res_pass["observations"]["frame_corruption_count"] == 0
    assert res_pass["observations"]["cumulative_bytes_transmitted"] >= TIER_PIPE_CONFIG[tier]["min_cumulative_bytes"]

    res_stall = run_probe(buffer_deadlock_adapter, seed, step, complexity_tier=tier)
    assert res_stall["pass_cleared"] == 2
    assert res_stall["termination_tag"] == "LOGIC_SNAP"
    assert res_stall["observations"]["pipe_stall_events"] == 4
    assert res_stall["observations"]["frame_corruption_count"] >= 14

    res_hw = run_probe(pipe_ram_watchdog_adapter, seed, step, complexity_tier=tier)
    assert res_hw["pass_cleared"] == 2
    assert res_hw["termination_tag"] == "HARDWARE_CEILING"
    assert res_hw["observations"]["host_ram_used_pct"] == 92.4

    res_skip = run_probe(remote_http_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-RUN-07",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "pass3_sustained_mb_s": res_pass["observations"]["sustained_mb_s"],
                "stall_trap_tag": res_stall["termination_tag"],
                "watchdog_tag": res_hw["termination_tag"],
                "remote_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-RUN-07: High-Volume Asynchronous OS Pipe Saturation Sensor"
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
                "probe_id": "PRB-RUN-07",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())