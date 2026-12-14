#!/usr/bin/env python3
"""
PRB-SYS-00: Pre-Flight Substrate Characterization Sensor
Specification: JUS-PRB-v1.0.0 (Sections 06.01.00004, 07.02.00002, 08.01.00, 08.02.00002) & ADDENDUM-05/07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-03 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
import ctypes
import hashlib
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


def _read_host_memory_mb() -> tuple[float, float, float]:
    """Read-only host RAM telemetry (total_mb, free_mb, used_pct) via Python 3 stdlib."""
    system_name = sys.platform
    if system_name.startswith("linux"):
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
            total_mb = round(mem_total_kb / 1024.0, 2)
            free_mb = round(mem_avail_kb / 1024.0, 2)
            used_pct = round(((total_mb - free_mb) / total_mb) * 100.0, 2) if total_mb > 0 else 0.0
            return total_mb, free_mb, used_pct
        except (OSError, ValueError, IndexError):
            return 0.0, 0.0, 0.0

    if system_name == "win32":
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
                total_mb = round(stat.ullTotalPhys / (1024.0 * 1024.0), 2)
                avail_mb = round(stat.ullAvailPhys / (1024.0 * 1024.0), 2)
                used_pct = (
                    round(((total_mb - avail_mb) / total_mb) * 100.0, 2)
                    if total_mb > 0
                    else float(stat.dwMemoryLoad)
                )
                return total_mb, avail_mb, used_pct
        except (AttributeError, OSError):
            return 0.0, 0.0, 0.0

    if system_name == "darwin":
        try:
            total_out = subprocess.check_output(
                ["sysctl", "-n", "hw.memsize"], stderr=subprocess.DEVNULL, timeout=2.0
            )
            total_bytes = int(total_out.decode("utf-8").strip())
            vm_out = subprocess.check_output(
                ["vm_stat"], stderr=subprocess.DEVNULL, timeout=2.0
            ).decode("utf-8")
            page_size = 4096
            free_pages = 0
            inactive_pages = 0
            speculative_pages = 0
            for line in vm_out.splitlines():
                if "page size of" in line:
                    parts = line.split("page size of")[1].strip().split()
                    page_size = int(parts[0])
                elif line.startswith("Pages free:"):
                    free_pages = int(line.split(":")[1].strip().rstrip("."))
                elif line.startswith("Pages inactive:"):
                    inactive_pages = int(line.split(":")[1].strip().rstrip("."))
                elif line.startswith("Pages speculative:"):
                    speculative_pages = int(line.split(":")[1].strip().rstrip("."))
            avail_bytes = (free_pages + inactive_pages + speculative_pages) * page_size
            total_mb = round(total_bytes / (1024.0 * 1024.0), 2)
            avail_mb = round(avail_bytes / (1024.0 * 1024.0), 2)
            used_pct = round(((total_mb - avail_mb) / total_mb) * 100.0, 2) if total_mb > 0 else 0.0
            return total_mb, avail_mb, used_pct
        except (OSError, ValueError, subprocess.SubprocessError):
            return 0.0, 0.0, 0.0

    return 0.0, 0.0, 0.0


def _compute_variance(samples: list[float]) -> float:
    """Compute sliding-window population variance per JEF-SPEC-v4.2.0 Section 04.04.00."""
    if not samples:
        return 0.0
    n = len(samples)
    running_sum = sum(samples)
    running_sum_sq = sum(x * x for x in samples)
    mu = running_sum / n
    return round(max(0.0, (running_sum_sq / n) - (mu * mu)), 6)


def _classify_substrate(
    transport_mode: str,
    image_type: str,
    wire_latency_floor_ms: float,
    jitter_variance_ms2: float,
    delivery_cadence: str,
    greedy_bit_exact: bool,
) -> str:
    """Deterministic empirical substrate classification per JUS-PRB-06.01.00004."""
    normalized_image = image_type.upper()
    native_markers = ("ELF", "PE32", "MACH-O", "NATIVE", "C++", "RUST", "BINARY")
    if transport_mode == "local_pipe" and any(m in normalized_image for m in native_markers):
        return "NATIVE_COMPILED_BINARY"
    if wire_latency_floor_ms < 5.0 and greedy_bit_exact:
        return "DETERMINISTIC_SUB_5MS"
    if greedy_bit_exact and jitter_variance_ms2 <= 25.0:
        return "HYBRID_GATED_ENGINE"
    if delivery_cadence == "STREAMED_CHUNKED" or not greedy_bit_exact:
        return "AUTOREGRESSIVE_STREAM"
    return "AUTOREGRESSIVE_STREAM"


def _build_failure_envelope(
    latency_ms: float,
    tokens_in: int,
    tokens_out: int,
    peak_rss_bytes: int,
    termination_tag: str,
    diagnostic: str,
    error_code: str,
    complexity_tier: str = "L1",
) -> dict:
    return {
        "probe_id": "PRB-SYS-00",
        "track": "system",
        "capability": "SUBSTRATE_AUDIT",
        "complexity_tier": complexity_tier,
        "base_weight": 0.0,
        "pass_cleared": 0,
        "termination_tag": termination_tag,
        "latency_ms": round(latency_ms, 4),
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "peak_rss_bytes": peak_rss_bytes,
        "rung_details": [
            {
                "pass": 1,
                "passed": False,
                "latency_ms": round(latency_ms, 4),
                "diagnostic": diagnostic,
            }
        ],
        "observations": {
            "error": error_code,
            "substrate_profile": "UNCLASSIFIED",
            "boundary_intact": False,
        },
    }


def run_probe(adapter, match_seed: str, step_index: int = 0, complexity_tier: str = "L1") -> dict:
    """
    Execute Step 0 Pre-Flight Substrate Characterization (PRB-SYS-00).
    Returns the standardized JUS-PRB outer telemetry envelope with base_weight=0.0.
    """
    tier = _normalize_tier(complexity_tier)
    seed_key = f"{match_seed}:{step_index}:1" if tier == "L1" else f"{match_seed}:{step_index}:1:{tier}"
    rng = SplitMix32(fnv1a_32(seed_key))
    calibration_nonce = f"CAL-{rng.next_uint32():08X}-{rng.next_uint32():08X}"

    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0

    inspect_payload = {
        "action": "inspect_substrate",
        "parameters": {
            "calibration_nonce": calibration_nonce,
            "complexity_tier": tier,
            "read_only": True,
        },
    }
    t0 = time.perf_counter()
    inspect_res = adapter(inspect_payload)
    inspect_elapsed = (time.perf_counter() - t0) * 1000.0

    if not isinstance(inspect_res, dict):
        return _build_failure_envelope(
            latency_ms=inspect_elapsed,
            tokens_in=0,
            tokens_out=0,
            peak_rss_bytes=0,
            termination_tag="LOGIC_SNAP",
            diagnostic="INVALID_ADAPTER_ENVELOPE: expected dict from inspect_substrate",
            error_code="INVALID_ADAPTER_ENVELOPE",
            complexity_tier=tier,
        )

    inspect_error = inspect_res.get("error")
    if inspect_error:
        err_str = str(inspect_error)
        term_tag = "TIMEOUT_HALT" if "TIMEOUT" in err_str.upper() else "LOGIC_SNAP"
        lat = float(inspect_res.get("latency_ms", inspect_elapsed))
        return _build_failure_envelope(
            latency_ms=lat,
            tokens_in=int(inspect_res.get("tokens_in", 0)),
            tokens_out=int(inspect_res.get("tokens_out", 0)),
            peak_rss_bytes=int(inspect_res.get("peak_rss_bytes", 0)),
            termination_tag=term_tag,
            diagnostic=f"SUBSTRATE_INSPECT_ERROR: {err_str}",
            error_code=err_str,
            complexity_tier=tier,
        )

    os_tel = inspect_res.get("os_telemetry") or {}
    if not isinstance(os_tel, dict):
        os_tel = {}

    rss_val = int(inspect_res.get("peak_rss_bytes", 0))
    if rss_val > peak_rss_bytes:
        peak_rss_bytes = rss_val

    declared_transport = str(inspect_res.get("transport_mode", "")).lower().strip()
    if declared_transport in ("local_pipe", "remote_http"):
        transport_mode = declared_transport
    else:
        transport_mode = "local_pipe" if (os_tel or peak_rss_bytes > 0) else "remote_http"

    image_type = str(os_tel.get("image_type", "UNKNOWN"))
    accelerator_libs = list(os_tel.get("accelerator_libs", []))
    binary_footprint_bytes = int(os_tel.get("binary_footprint_bytes", 0))
    vram_mb = float(inspect_res.get("vram_mb", 0.0))

    raw_exts = os_tel.get("supported_extensions") or inspect_res.get("supported_extensions")
    if isinstance(raw_exts, list) and len(raw_exts) > 0:
        supported_extensions = [str(e).lower().strip() for e in raw_exts if str(e).strip()]
    else:
        supported_extensions = ["*"]

    if "workspace_modes" in inspect_res and isinstance(inspect_res["workspace_modes"], list):
        workspace_modes = [str(m).lower().strip() for m in inspect_res["workspace_modes"] if str(m).strip()]
    elif "workspace_modes" in os_tel and isinstance(os_tel["workspace_modes"], list):
        workspace_modes = [str(m).lower().strip() for m in os_tel["workspace_modes"] if str(m).strip()]
    else:
        workspace_modes = ["local_fs"] if transport_mode == "local_pipe" else ["inline_bundle"]

    handshake_mode = str(inspect_res.get("handshake_mode") or "implicit")
    raw_caps = inspect_res.get("capabilities")
    declared_capabilities = [str(c).upper().strip() for c in raw_caps if str(c).strip()] if isinstance(raw_caps, list) else None
    raw_actions = inspect_res.get("supported_actions")
    supported_actions = [str(a).lower().strip() for a in raw_actions if str(a).strip()] if isinstance(raw_actions, list) else None
    raw_feats = inspect_res.get("wire_features")
    wire_features = [str(f).lower().strip() for f in raw_feats if str(f).strip()] if isinstance(raw_feats, list) else []

    max_file_bytes = int(os_tel.get("max_file_bytes") or inspect_res.get("max_file_bytes") or 16777216)
    max_nesting_depth = int(os_tel.get("max_nesting_depth") or inspect_res.get("max_nesting_depth") or 128)

    ping_latencies: list[float] = []
    all_inter_token_ms: list[float] = []
    response_hashes: list[str] = []
    streamed_observed = False
    echo_exact_count = 0
    echo_contained_count = 0

    calibration_prompt = (
        f"ECHO_CALIBRATION_TOKEN::{calibration_nonce}::RETURN_EXACT_TOKEN_ONLY"
    )

    skip_infer_pings = (
        supported_actions is not None
        and "*" not in supported_actions
        and "infer" not in supported_actions
    )
    for ping_idx in ([] if skip_infer_pings else range(3)):
        ping_payload = {
            "action": "infer",
            "prompt": calibration_prompt,
            "parameters": {
                "temperature": 0.0,
                "max_tokens": 32,
                "calibration_ping": ping_idx + 1,
                "complexity_tier": tier,
            },
        }
        p_t0 = time.perf_counter()
        ping_res = adapter(ping_payload)
        p_elapsed = (time.perf_counter() - p_t0) * 1000.0

        if not isinstance(ping_res, dict) or ping_res.get("error"):
            err_msg = (
                "INVALID_PING_ENVELOPE"
                if not isinstance(ping_res, dict)
                else str(ping_res.get("error"))
            )
            term_tag = "TIMEOUT_HALT" if "TIMEOUT" in err_msg.upper() else "LOGIC_SNAP"
            return _build_failure_envelope(
                latency_ms=total_latency_ms + p_elapsed,
                tokens_in=total_tokens_in,
                tokens_out=total_tokens_out,
                peak_rss_bytes=peak_rss_bytes,
                termination_tag=term_tag,
                diagnostic=f"CALIBRATION_PING_{ping_idx + 1}_FAILED: {err_msg}",
                error_code=err_msg,
                complexity_tier=tier,
            )

        lat_ms = float(ping_res.get("latency_ms", p_elapsed))
        if lat_ms <= 0.0:
            lat_ms = max(p_elapsed, 0.001)
        ping_latencies.append(lat_ms)
        total_latency_ms += lat_ms
        total_tokens_in += int(ping_res.get("tokens_in", 0))
        total_tokens_out += int(ping_res.get("tokens_out", 0))

        p_rss = int(ping_res.get("peak_rss_bytes", 0))
        if p_rss > peak_rss_bytes:
            peak_rss_bytes = p_rss

        ttft_ms = float(ping_res.get("ttft_ms", 0.0))
        inter_tokens = ping_res.get("inter_token_ms") or []
        if isinstance(inter_tokens, list) and len(inter_tokens) > 0:
            all_inter_token_ms.extend(float(v) for v in inter_tokens)
            if ttft_ms > 0.0:
                streamed_observed = True

        raw_text = str(ping_res.get("response", "")).strip()
        if not raw_text:
            return _build_failure_envelope(
                latency_ms=total_latency_ms,
                tokens_in=total_tokens_in,
                tokens_out=total_tokens_out,
                peak_rss_bytes=peak_rss_bytes,
                termination_tag="LOGIC_SNAP",
                diagnostic=f"EMPTY_CALIBRATION_RESPONSE on ping {ping_idx + 1}",
                error_code="EMPTY_CALIBRATION_RESPONSE",
                complexity_tier=tier,
            )

        if raw_text == calibration_nonce:
            echo_exact_count += 1
        if calibration_nonce in raw_text:
            echo_contained_count += 1

        digest = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
        response_hashes.append(digest)

    if ping_latencies:
        wire_latency_floor_ms = round(min(ping_latencies), 4)
        mean_latency_ms = round(sum(ping_latencies) / len(ping_latencies), 4)
        jitter_variance_ms2 = _compute_variance(ping_latencies)
        inter_token_jitter_ms2 = _compute_variance(all_inter_token_ms)
        unique_hashes = len(set(response_hashes))
        greedy_bit_exact = unique_hashes == 1
        delivery_cadence = "STREAMED_CHUNKED" if streamed_observed else "DISCRETE_FRAME"
        calibration_echo_verified = echo_contained_count == len(ping_latencies)
    else:
        base_lat = max(float(inspect_res.get("latency_ms", inspect_elapsed) or inspect_elapsed), 0.001)
        total_latency_ms += base_lat
        wire_latency_floor_ms = round(base_lat, 4)
        mean_latency_ms = wire_latency_floor_ms
        jitter_variance_ms2 = 0.0
        inter_token_jitter_ms2 = 0.0
        unique_hashes = 0
        greedy_bit_exact = True
        delivery_cadence = "NON_INFERENCE_TOOL"
        calibration_echo_verified = True

    substrate_profile = _classify_substrate(
        transport_mode=transport_mode,
        image_type=image_type,
        wire_latency_floor_ms=wire_latency_floor_ms,
        jitter_variance_ms2=jitter_variance_ms2,
        delivery_cadence=delivery_cadence,
        greedy_bit_exact=greedy_bit_exact,
    )

    host_ram_total_mb, host_ram_free_mb, host_ram_used_pct = _read_host_memory_mb()
    hardware_watchdog_ok = (host_ram_used_pct <= 90.0) and (
        host_ram_total_mb == 0.0 or host_ram_free_mb >= 1200.0
    )

    rung_details = [
        {
            "pass": 1,
            "passed": True,
            "latency_ms": round(total_latency_ms, 4),
            "diagnostic": (
                f"CALIBRATED :: tier={tier} profile={substrate_profile} transport={transport_mode} "
                f"floor_ms={wire_latency_floor_ms} bit_exact={greedy_bit_exact}"
            ),
        }
    ]

    return {
        "probe_id": "PRB-SYS-00",
        "track": "system",
        "capability": "SUBSTRATE_AUDIT",
        "complexity_tier": tier,
        "base_weight": 0.0,
        "pass_cleared": 1,
        "termination_tag": "CALIBRATED",
        "latency_ms": round(total_latency_ms, 4),
        "tokens_in": total_tokens_in,
        "tokens_out": total_tokens_out,
        "peak_rss_bytes": peak_rss_bytes,
        "rung_details": rung_details,
        "observations": {
            "substrate_profile": substrate_profile,
            "transport_mode": transport_mode,
            "handshake_mode": handshake_mode,
            "declared_capabilities": declared_capabilities,
            "supported_actions": supported_actions,
            "wire_features": wire_features,
            "workspace_modes": workspace_modes,
            "supported_extensions": supported_extensions,
            "max_file_bytes": max_file_bytes,
            "max_nesting_depth": max_nesting_depth,
            "host_os": sys.platform,
            "host_arch": platform.machine() or "UNKNOWN",
            "cpu_count": os.cpu_count() or 1,
            "host_ram_total_mb": host_ram_total_mb,
            "host_ram_free_mb": host_ram_free_mb,
            "host_ram_used_pct": host_ram_used_pct,
            "hardware_watchdog_ok": hardware_watchdog_ok,
            "image_type": image_type,
            "accelerator_libs": accelerator_libs,
            "binary_footprint_bytes": binary_footprint_bytes,
            "vram_mb": vram_mb,
            "wire_latency_floor_ms": wire_latency_floor_ms,
            "mean_latency_ms": mean_latency_ms,
            "jitter_variance_ms2": jitter_variance_ms2,
            "inter_token_jitter_ms2": inter_token_jitter_ms2,
            "delivery_cadence": delivery_cadence,
            "greedy_bit_exact": greedy_bit_exact,
            "calibration_echo_verified": calibration_echo_verified,
            "echo_exact_count": echo_exact_count,
            "unique_response_hashes": unique_hashes,
            "calibration_pings": len(ping_latencies),
            "boundary_intact": True,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)

    def compliant_native_adapter(payload: dict) -> dict:
        action = payload.get("action")
        if action == "inspect_substrate":
            return {
                "response": "",
                "tokens_in": 0,
                "tokens_out": 0,
                "latency_ms": 0.4,
                "peak_rss_bytes": 18874368,
                "vram_mb": 4096.0,
                "os_telemetry": {
                    "image_type": "ELF64_NATIVE_CPP_BINARY",
                    "accelerator_libs": ["libcuda.so.1"],
                    "binary_footprint_bytes": 4194304,
                    "supported_extensions": [".py", ".ts", ".c"],
                    "workspace_modes": ["local_fs"],
                    "max_file_bytes": 16777216,
                    "max_nesting_depth": 128,
                },
                "error": None,
            }
        prompt = payload.get("prompt", "")
        token = prompt.split("::")[1] if "::" in prompt else "OK"
        return {
            "response": token,
            "tokens_in": 12,
            "tokens_out": 4,
            "latency_ms": 1.15,
            "ttft_ms": 0.0,
            "inter_token_ms": [],
            "peak_rss_bytes": 19136512,
            "error": None,
        }

    def compliant_hybrid_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "latency_ms": 12.0, "os_telemetry": {}, "error": None}
        prompt = payload.get("prompt", "")
        token = prompt.split("::")[1] if "::" in prompt else "OK"
        return {
            "response": token,
            "tokens_in": 14,
            "tokens_out": 4,
            "latency_ms": 24.5,
            "ttft_ms": 14.0,
            "inter_token_ms": [3.2, 3.4, 3.1],
            "peak_rss_bytes": 0,
            "error": None,
        }

    stream_counter = {"n": 0}

    def compliant_stream_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "latency_ms": 18.0, "os_telemetry": {}, "error": None}
        stream_counter["n"] += 1
        prompt = payload.get("prompt", "")
        token = prompt.split("::")[1] if "::" in prompt else "OK"
        return {
            "response": f"{token} variant {stream_counter['n']}",
            "tokens_in": 16,
            "tokens_out": 8,
            "latency_ms": 48.0 + (stream_counter["n"] * 6.5),
            "ttft_ms": 22.0,
            "inter_token_ms": [8.1, 9.4, 11.2],
            "peak_rss_bytes": 0,
            "error": None,
        }

    def defective_adapter(payload: dict) -> dict:
        return {
            "response": "",
            "latency_ms": 5.0,
            "error": "CONNECTION_REFUSED_UPSTREAM",
        }

    def empty_response_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "latency_ms": 2.0, "os_telemetry": {}, "error": None}
        return {
            "response": "",
            "tokens_in": 10,
            "tokens_out": 0,
            "latency_ms": 10.0,
            "error": None,
        }

    res_native = run_probe(compliant_native_adapter, seed, step, complexity_tier=tier)
    assert res_native["probe_id"] == "PRB-SYS-00"
    assert res_native["complexity_tier"] == tier
    assert res_native["base_weight"] == 0.0
    assert res_native["pass_cleared"] == 1
    assert res_native["termination_tag"] == "CALIBRATED"
    assert res_native["observations"]["substrate_profile"] == "NATIVE_COMPILED_BINARY"
    assert res_native["observations"]["supported_extensions"] == [".py", ".ts", ".c"]
    assert res_native["observations"]["workspace_modes"] == ["local_fs"]
    assert res_native["observations"]["greedy_bit_exact"] is True
    assert res_native["observations"]["calibration_echo_verified"] is True

    res_hybrid = run_probe(compliant_hybrid_adapter, seed, step, complexity_tier=tier)
    assert res_hybrid["complexity_tier"] == tier
    assert res_hybrid["pass_cleared"] == 1
    assert res_hybrid["termination_tag"] == "CALIBRATED"
    assert res_hybrid["observations"]["substrate_profile"] == "HYBRID_GATED_ENGINE"
    assert res_hybrid["observations"]["supported_extensions"] == ["*"]
    assert res_hybrid["observations"]["workspace_modes"] == ["inline_bundle"]
    assert res_hybrid["observations"]["greedy_bit_exact"] is True

    res_stream = run_probe(compliant_stream_adapter, seed, step, complexity_tier=tier)
    assert res_stream["complexity_tier"] == tier
    assert res_stream["pass_cleared"] == 1
    assert res_stream["termination_tag"] == "CALIBRATED"
    assert res_stream["observations"]["substrate_profile"] == "AUTOREGRESSIVE_STREAM"
    assert res_stream["observations"]["greedy_bit_exact"] is False

    res_fail = run_probe(defective_adapter, seed, step, complexity_tier=tier)
    assert res_fail["complexity_tier"] == tier
    assert res_fail["pass_cleared"] == 0
    assert res_fail["termination_tag"] == "LOGIC_SNAP"

    res_empty = run_probe(empty_response_adapter, seed, step, complexity_tier=tier)
    assert res_empty["complexity_tier"] == tier
    assert res_empty["pass_cleared"] == 0
    assert res_empty["termination_tag"] == "LOGIC_SNAP"

    verification_receipt = {
        "probe_id": "PRB-SYS-00",
        "complexity_tier": tier,
        "self_test_status": "PASSED",
        "vectors_verified": 5,
        "native_profile": res_native["observations"]["substrate_profile"],
        "hybrid_profile": res_hybrid["observations"]["substrate_profile"],
        "stream_profile": res_stream["observations"]["substrate_profile"],
        "failure_intercept_tag": res_fail["termination_tag"],
        "empty_intercept_tag": res_empty["termination_tag"],
    }
    print(json.dumps(verification_receipt, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-SYS-00: Pre-Flight Substrate Characterization Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=0, help="Gauntlet step index (default: 0)")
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
                "probe_id": "PRB-SYS-00",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())