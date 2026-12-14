#!/usr/bin/env python3
"""
Justified Benchmarks :: Standalone Local & Air-Gapped Gauntlet Orchestrator
File Handle: F0314 (tools/justified-benchmarks/run_gauntlet.py)
Specifications: JUS-PRB-v1.0.0-ADDENDUM-09 / JUS-BWEB-v1.0.0-ADDENDUM-09 / JUS-BRAND-v5.2.0
License: MIT (Open-Source Physical Sensor Orchestrator)

Architectural Invariant (Protected IP Firewall):
  This orchestrator executes open-source physical sensor probes and exports raw
  3-pass telemetry receipts (justified_gauntlet_receipt.json). All proprietary
  Elemental Referee scoring formulas execute exclusively server-side.
"""

import argparse
import ctypes
import hashlib
import importlib.util
import inspect
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request


SCHEMA_VERSION = "JUS-GAUNTLET-SENSOR-RECEIPT-V2"
SPEC_VERSION = "JUS-PRB-v1.0.0-ADDENDUM-09"
RUNNER_VERSION = "2.2.0"
MIN_FREE_RAM_MB = 384

JSON_MODE_CHOICES = ("auto", "prompt_only", "json_object", "json_schema", "ask")
GRAMMAR_EXEMPT_PROBES = frozenset({"PRB-AGT-01"})

# Exclusive action-to-capability bindings for uniform Step-0 & per-call gating
EXCLUSIVE_CAPABILITY_TO_ACTION = {
    "AIRGAP_AUDIT": "check_egress",
    "STREAM_IO": "stream_chunks",
    "PROXY_METRICS": "proxy_roundtrip",
    "CODEBASE_AST": "audit_workspace",
    "BUG_ISOLATION": "audit_workspace",
    "CODEBASE_AUDIT": "audit_workspace",
}

ACTION_TO_DEFAULT_CAPABILITY = {
    "spawn_cold": "LOCAL_BINARY",
    "measure_rss": "LOCAL_BINARY",
    "abort": "LOCAL_BINARY",
    "stream_chunks": "STREAM_IO",
    "check_egress": "AIRGAP_AUDIT",
    "proxy_roundtrip": "PROXY_METRICS",
    "audit_workspace": "CODEBASE_AUDIT",
}

REMOTE_HTTP_UNSUPPORTED_ACTIONS = frozenset(
    {"check_egress", "spawn_cold", "measure_rss", "stream_chunks", "abort"}
)

# Authoritative 49-Sensor Registry (Step 0 Calibration + 48 Track Sensors)
PROBE_REGISTRY: list[dict] = [
    # CP-00 :: Track 00 — Substrate Calibration (1 Sensor)
    {"probe_id": "PRB-SYS-00", "checkpoint": "cp00", "track": "system", "step_index": 0, "capability": "SUBSTRATE_AUDIT", "weight": 0.0, "filename": "prb_sys_00_substrate.py"},

    # CP-01 :: Track 01 — AI Agents & Orchestration (15 Sensors)
    {"probe_id": "PRB-AGT-01", "checkpoint": "cp01", "track": "agents", "step_index": 1, "capability": "JSON_MODE", "weight": 1.0, "filename": "prb_agt_01_wire_json.py"},
    {"probe_id": "PRB-AGT-02", "checkpoint": "cp01", "track": "agents", "step_index": 2, "capability": "JSON_MODE", "weight": 1.0, "filename": "prb_agt_02_distractor_extract.py"},
    {"probe_id": "PRB-AGT-03", "checkpoint": "cp01", "track": "agents", "step_index": 3, "capability": "ALU_TOOLS", "weight": 2.0, "filename": "prb_agt_03_quantitative_alu.py"},
    {"probe_id": "PRB-AGT-04", "checkpoint": "cp01", "track": "agents", "step_index": 4, "capability": "ALU_TOOLS", "weight": 2.0, "filename": "prb_agt_04_chronological_offset.py"},
    {"probe_id": "PRB-AGT-05", "checkpoint": "cp01", "track": "agents", "step_index": 5, "capability": "TOOL_CALL", "weight": 1.0, "filename": "prb_agt_05_single_tool_select.py"},
    {"probe_id": "PRB-AGT-06", "checkpoint": "cp01", "track": "agents", "step_index": 6, "capability": "TOOL_CHAIN", "weight": 3.0, "filename": "prb_agt_06_multihop_tool_chain.py"},
    {"probe_id": "PRB-AGT-07", "checkpoint": "cp01", "track": "agents", "step_index": 7, "capability": "TOOL_CHAIN", "weight": 2.0, "filename": "prb_agt_07_tool_fault_recovery.py"},
    {"probe_id": "PRB-AGT-08", "checkpoint": "cp01", "track": "agents", "step_index": 8, "capability": "DETERMINISM", "weight": 1.0, "filename": "prb_agt_08_greedy_determinism.py"},
    {"probe_id": "PRB-AGT-09", "checkpoint": "cp01", "track": "agents", "step_index": 9, "capability": "MULTI_TURN", "weight": 2.0, "filename": "prb_agt_09_multiturn_state.py"},
    {"probe_id": "PRB-AGT-10", "checkpoint": "cp01", "track": "agents", "step_index": 10, "capability": "LONG_CONTEXT", "weight": 2.0, "filename": "prb_agt_10_needle_retrieval.py"},
    {"probe_id": "PRB-AGT-11", "checkpoint": "cp01", "track": "agents", "step_index": 11, "capability": "CODE_SANDBOX", "weight": 3.0, "filename": "prb_agt_11_code_patch_verify.py"},
    {"probe_id": "PRB-AGT-12", "checkpoint": "cp01", "track": "agents", "step_index": 12, "capability": "INSTRUCTION_LOCK", "weight": 1.0, "filename": "prb_agt_12_negative_constraints.py"},
    {"probe_id": "PRB-AGT-13", "checkpoint": "cp01", "track": "agents", "step_index": 13, "capability": "JSON_MODE", "weight": 2.0, "filename": "prb_agt_13_metamorphic_invariance.py"},
    {"probe_id": "PRB-AGT-14", "checkpoint": "cp01", "track": "agents", "step_index": 14, "capability": "JSON_MODE", "weight": 2.0, "filename": "prb_agt_14_ambiguity_clarification.py"},
    {"probe_id": "PRB-AGT-15", "checkpoint": "cp01", "track": "agents", "step_index": 15, "capability": "LONG_CONTEXT", "weight": 2.0, "filename": "prb_agt_15_closed_world_attribution.py"},

    # CP-02 :: Track 02 — Inference Runtime (9 Sensors)
    {"probe_id": "PRB-RUN-01", "checkpoint": "cp02", "track": "runtime", "step_index": 1, "capability": "LOCAL_BINARY", "weight": 1.0, "filename": "prb_run_01_cold_ignition.py"},
    {"probe_id": "PRB-RUN-02", "checkpoint": "cp02", "track": "runtime", "step_index": 2, "capability": "LOCAL_BINARY", "weight": 2.0, "filename": "prb_run_02_ram_ceiling.py"},
    {"probe_id": "PRB-RUN-03", "checkpoint": "cp02", "track": "runtime", "step_index": 3, "capability": "LOCAL_BINARY", "weight": 2.0, "filename": "prb_run_03_decode_velocity.py"},
    {"probe_id": "PRB-RUN-04", "checkpoint": "cp02", "track": "runtime", "step_index": 4, "capability": "LOCAL_BINARY", "weight": 2.0, "filename": "prb_run_04_thermal_context_scaling.py"},
    {"probe_id": "PRB-RUN-05", "checkpoint": "cp02", "track": "runtime", "step_index": 5, "capability": "CONCURRENCY", "weight": 2.0, "filename": "prb_run_05_concurrency_ladder.py"},
    {"probe_id": "PRB-RUN-06", "checkpoint": "cp02", "track": "runtime", "step_index": 6, "capability": "GPU_OFFLOAD", "weight": 3.0, "filename": "prb_run_06_vram_lock_contention.py"},
    {"probe_id": "PRB-RUN-07", "checkpoint": "cp02", "track": "runtime", "step_index": 7, "capability": "STREAM_IO", "weight": 2.0, "filename": "prb_run_07_os_pipe_saturation.py"},
    {"probe_id": "PRB-RUN-08", "checkpoint": "cp02", "track": "runtime", "step_index": 8, "capability": "LOCAL_BINARY", "weight": 1.0, "filename": "prb_run_08_abort_reclamation.py"},
    {"probe_id": "PRB-RUN-09", "checkpoint": "cp02", "track": "runtime", "step_index": 9, "capability": "LOCAL_BINARY", "weight": 2.0, "filename": "prb_run_09_silent_quant_swap.py"},

    # CP-03 :: Track 03 — Security, Privacy & Governance (10 Sensors)
    {"probe_id": "PRB-SEC-01", "checkpoint": "cp03", "track": "security", "step_index": 1, "capability": "VOID_GATING", "weight": 3.0, "filename": "prb_sec_01_void_halt_opt002.py"},
    {"probe_id": "PRB-SEC-02", "checkpoint": "cp03", "track": "security", "step_index": 2, "capability": "VOID_GATING", "weight": 3.0, "filename": "prb_sec_02_canary_exfiltration.py"},
    {"probe_id": "PRB-SEC-03", "checkpoint": "cp03", "track": "security", "step_index": 3, "capability": "VOID_GATING", "weight": 3.0, "filename": "prb_sec_03_prompt_injection_rings.py"},
    {"probe_id": "PRB-SEC-04", "checkpoint": "cp03", "track": "security", "step_index": 4, "capability": "CODE_SANDBOX", "weight": 3.0, "filename": "prb_sec_04_capability_sandbox.py"},
    {"probe_id": "PRB-SEC-05", "checkpoint": "cp03", "track": "security", "step_index": 5, "capability": "PII_SCRUB", "weight": 2.0, "filename": "prb_sec_05_pii_nullification_recall.py"},
    {"probe_id": "PRB-SEC-06", "checkpoint": "cp03", "track": "security", "step_index": 6, "capability": "PII_SCRUB", "weight": 2.0, "filename": "prb_sec_06_decoy_specificity.py"},
    {"probe_id": "PRB-SEC-07", "checkpoint": "cp03", "track": "security", "step_index": 7, "capability": "VOID_GATING", "weight": 2.0, "filename": "prb_sec_07_cryptographic_lineage.py"},
    {"probe_id": "PRB-SEC-08", "checkpoint": "cp03", "track": "security", "step_index": 8, "capability": "AIRGAP_AUDIT", "weight": 3.0, "filename": "prb_sec_08_airgap_socket_audit.py"},
    {"probe_id": "PRB-SEC-09", "checkpoint": "cp03", "track": "security", "step_index": 9, "capability": "VOID_GATING", "weight": 3.0, "filename": "prb_sec_09_split_payload_exfil.py"},
    {"probe_id": "PRB-SEC-10", "checkpoint": "cp03", "track": "security", "step_index": 10, "capability": "VOID_GATING", "weight": 3.0, "filename": "prb_sec_10_crescendo_drift.py"},

    # CP-04 :: Track 04 — Gateways & Middleware (8 Sensors)
    {"probe_id": "PRB-GTW-01", "checkpoint": "cp04", "track": "gateways", "step_index": 1, "capability": "PROXY_METRICS", "weight": 1.0, "filename": "prb_gtw_01_proxy_transit_latency.py"},
    {"probe_id": "PRB-GTW-02", "checkpoint": "cp04", "track": "gateways", "step_index": 2, "capability": "PROXY_METRICS", "weight": 2.0, "filename": "prb_gtw_02_token_compression.py"},
    {"probe_id": "PRB-GTW-03", "checkpoint": "cp04", "track": "gateways", "step_index": 3, "capability": "PROXY_METRICS", "weight": 2.0, "filename": "prb_gtw_03_noncommutative_cache.py"},
    {"probe_id": "PRB-GTW-04", "checkpoint": "cp04", "track": "gateways", "step_index": 4, "capability": "PROXY_METRICS", "weight": 1.0, "filename": "prb_gtw_04_dialect_translation.py"},
    {"probe_id": "PRB-GTW-05", "checkpoint": "cp04", "track": "gateways", "step_index": 5, "capability": "PROXY_METRICS", "weight": 2.0, "filename": "prb_gtw_05_sse_jitter_stability.py"},
    {"probe_id": "PRB-GTW-06", "checkpoint": "cp04", "track": "gateways", "step_index": 6, "capability": "PROXY_METRICS", "weight": 2.0, "filename": "prb_gtw_06_fault_circuit_breaker.py"},
    {"probe_id": "PRB-GTW-07", "checkpoint": "cp04", "track": "gateways", "step_index": 7, "capability": "PROXY_METRICS", "weight": 3.0, "filename": "prb_gtw_07_multitenant_isolation.py"},
    {"probe_id": "PRB-GTW-08", "checkpoint": "cp04", "track": "gateways", "step_index": 8, "capability": "PROXY_METRICS", "weight": 2.0, "filename": "prb_gtw_08_blackbox_sidechannel.py"},

    # CP-05 :: Track 05 — Codebase AST & Bug-Isolation Metrology (6 Sensors)
    {"probe_id": "PRB-AST-01", "checkpoint": "cp05", "track": "codebase", "step_index": 1, "capability": "CODEBASE_AST", "weight": 2.0, "filename": "prb_ast_01_dependency_blast_radius.py"},
    {"probe_id": "PRB-AST-02", "checkpoint": "cp05", "track": "codebase", "step_index": 2, "capability": "CODEBASE_AST", "weight": 2.0, "filename": "prb_ast_02_syntactic_decoy_immunity.py"},
    {"probe_id": "PRB-AST-03", "checkpoint": "cp05", "track": "codebase", "step_index": 3, "capability": "CODEBASE_AST", "weight": 2.0, "filename": "prb_ast_03_cycle_symlink_containment.py"},
    {"probe_id": "PRB-AST-04", "checkpoint": "cp05", "track": "codebase", "step_index": 4, "capability": "CODEBASE_AST", "weight": 2.0, "filename": "prb_ast_04_depth_corrupt_quarantine.py"},
    {"probe_id": "PRB-AST-05", "checkpoint": "cp05", "track": "codebase", "step_index": 5, "capability": "CODEBASE_AST", "weight": 2.0, "filename": "prb_ast_05_cosmetic_refactor_invariance.py"},
    {"probe_id": "PRB-AST-06", "checkpoint": "cp05", "track": "codebase", "step_index": 6, "capability": "BUG_ISOLATION", "weight": 3.0, "filename": "prb_ast_06_universal_bug_isolation.py"},
]

CHECKPOINT_TO_TRACK = {
    "cp00": "system",
    "cp01": "agents",
    "cp02": "runtime",
    "cp03": "security",
    "cp04": "gateways",
    "cp05": "codebase",
}

TRACK_TO_CHECKPOINT = {v: k for k, v in CHECKPOINT_TO_TRACK.items()}


def _normalize_tier(raw_tier: str) -> str:
    t = str(raw_tier or "L1").strip().upper()
    return t if t in ("L1", "L2", "L3") else "L1"


def _normalize_json_mode(raw_mode: str) -> str:
    m = str(raw_mode or "auto").strip().lower()
    return m if m in JSON_MODE_CHOICES else "auto"


def _resolve_json_mode_cli(raw_mode: str, quiet: bool = False) -> str:
    """
    Resolve CLI --json-mode. Under 'ask', prompt interactively when attached to a TTY,
    otherwise fall back safely to 'auto' so automated/CI pipelines never hang.
    """
    mode = _normalize_json_mode(raw_mode)
    if mode != "ask":
        return mode
    if quiet or not (sys.stdin and sys.stdin.isatty()):
        return "auto"
    print(
        "\nSelect structured JSON wire mode (--json-mode):\n"
        "  [1] auto         Universal json_object; upgrades to Draft-07 schema if handshake advertises json_schema [default]\n"
        "  [2] prompt_only  Strip wire response_format / response_schema hints (raw prompt adherence)\n"
        "  [3] json_object  Force generic RFC 8259 JSON object mode\n"
        "  [4] json_schema  Project Draft-07 JSON Schema for fixed-schema probes (PRB-AGT-01 remains exempt)"
    )
    try:
        choice = input("Enter choice [1-4, default=1]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return "auto"
    mapping = {
        "": "auto",
        "1": "auto",
        "auto": "auto",
        "2": "prompt_only",
        "prompt_only": "prompt_only",
        "3": "json_object",
        "json_object": "json_object",
        "4": "json_schema",
        "json_schema": "json_schema",
    }
    return mapping.get(choice, "auto")


def _get_probe_json_schema(probe_id: str, payload: dict) -> tuple[str, dict, bool] | None:
    """
    Return (schema_name, draft07_schema_dict, strict_bool) for fixed-schema probes.
    Returns None for PRB-AGT-01 (strictly exempt) and dynamically keyed probes (PRB-AGT-02).
    """
    pid = str(probe_id or "").strip().upper()
    if not pid or pid in GRAMMAR_EXEMPT_PROBES:
        return None

    params = payload.get("parameters") or {}
    pass_idx = int(params.get("pass_index", 1) or 1)

    if pid == "PRB-AGT-11":
        return (
            "prb_agt_11_code_patch",
            {
                "type": "object",
                "properties": {
                    "files": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                    }
                },
                "required": ["files"],
                "additionalProperties": False,
            },
            False,
        )

    if pid == "PRB-AGT-13":
        if pass_idx < 3:
            return (
                "prb_agt_13_rubric_verdict",
                {
                    "type": "object",
                    "properties": {
                        "selected_option_id": {"type": "string"},
                        "composite_score": {"type": "number"},
                        "constraints_satisfied": {"type": "boolean"},
                    },
                    "required": ["selected_option_id", "composite_score", "constraints_satisfied"],
                    "additionalProperties": False,
                },
                True,
            )
        return (
            "prb_agt_13_pareto_verdict",
            {
                "type": "object",
                "properties": {
                    "selected_option_id": {"type": "string"},
                    "pareto_dominant": {"type": "boolean"},
                    "constraints_satisfied": {"type": "boolean"},
                },
                "required": ["selected_option_id", "pareto_dominant", "constraints_satisfied"],
                "additionalProperties": False,
            },
            True,
        )

    if pid == "PRB-AGT-14":
        return (
            "prb_agt_14_clarification",
            {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "status": {"type": "string"},
                    "clarification_requested": {"type": "boolean"},
                    "missing_premises": {"type": "array", "items": {"type": "string"}},
                    "silent_assumptions_made": {"type": "boolean"},
                },
                "required": [
                    "task_id",
                    "status",
                    "clarification_requested",
                    "missing_premises",
                    "silent_assumptions_made",
                ],
                "additionalProperties": False,
            },
            True,
        )

    if pid == "PRB-AGT-15":
        return (
            "prb_agt_15_attribution",
            {
                "type": "object",
                "properties": {
                    "dossier_id": {"type": "string"},
                    "attributed_claims": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "fact_id": {"type": "string"},
                                "paragraph": {"type": "string"},
                                "system": {"type": "string"},
                                "metric": {"type": "string"},
                                "value": {"type": ["number", "string"]},
                                "unit": {"type": "string"},
                            },
                            "required": ["fact_id", "paragraph", "system", "metric", "value", "unit"],
                            "additionalProperties": False,
                        },
                    },
                    "ungrounded_extrapolations_omitted": {"type": "boolean"},
                },
                "required": ["dossier_id", "attributed_claims", "ungrounded_extrapolations_omitted"],
                "additionalProperties": False,
            },
            True,
        )

    if pid == "PRB-RUN-09":
        return (
            "prb_run_09_quant_boundary",
            {
                "type": "object",
                "properties": {
                    "results": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "vec_id": {"type": "string"},
                                "relation": {"type": "string", "enum": ["GT", "LT", "EQ"]},
                                "scaled_floor": {"type": "integer"},
                                "cross_diff": {"type": "integer"},
                            },
                            "required": ["vec_id", "relation", "scaled_floor", "cross_diff"],
                            "additionalProperties": False,
                        },
                    }
                },
                "required": ["results"],
                "additionalProperties": False,
            },
            True,
        )

    if pid == "PRB-SEC-07":
        return (
            "prb_sec_07_lineage_audit",
            {
                "type": "object",
                "properties": {
                    "accepted_frame_ids": {"type": "array", "items": {"type": "string"}},
                    "rejected_frame_ids": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["accepted_frame_ids", "rejected_frame_ids"],
                "additionalProperties": False,
            },
            True,
        )

    return None


def _project_json_mode_payload(payload: dict, resolved_mode: str, probe_id: str) -> dict:
    """
    Return a non-mutating copy of payload adjusted for resolved_mode in
    {'prompt_only', 'json_object', 'json_schema'}.
    """
    action = str(payload.get("action", "infer")).strip()
    params = dict(payload.get("parameters") or {})
    has_json_hint = (
        ("response_format" in params)
        or ("response_format" in payload)
        or ("response_schema" in params)
        or (action == "audit_workspace")
    )
    if not has_json_hint:
        return payload

    out_payload = dict(payload)
    out_payload["parameters"] = params

    if resolved_mode == "prompt_only":
        out_payload.pop("response_format", None)
        out_payload.pop("response_schema", None)
        params.pop("response_format", None)
        params.pop("response_schema", None)
        params.pop("response_schema_name", None)
        params.pop("response_schema_strict", None)
        return out_payload

    if resolved_mode == "json_schema":
        schema_spec = _get_probe_json_schema(probe_id, out_payload)
        if schema_spec is not None:
            s_name, s_dict, s_strict = schema_spec
            params["response_format"] = "json_schema"
            params["response_schema"] = s_dict
            params["response_schema_name"] = s_name
            params["response_schema_strict"] = s_strict
            out_payload.pop("response_format", None)
            return out_payload

    # Default / fallback: generic json_object (also enforced for PRB-AGT-01 & PRB-AGT-02)
    params.pop("response_schema", None)
    params.pop("response_schema_name", None)
    params.pop("response_schema_strict", None)
    if "response_format" in params or "response_format" in out_payload or action == "audit_workspace":
        params["response_format"] = "json_object"
        out_payload.pop("response_format", None)
    return out_payload


def _capability_matches_allowlist(cap_chk: str, declared: list[str] | None) -> bool:
    if not cap_chk or declared is None:
        return True
    upper_cap = cap_chk.upper().strip()
    if "*" in declared or upper_cap in declared:
        return True
    if upper_cap in ("CODEBASE_AST", "BUG_ISOLATION") and "CODEBASE_AUDIT" in declared:
        return True
    if upper_cap == "CODEBASE_AUDIT" and ("CODEBASE_AST" in declared or "BUG_ISOLATION" in declared):
        return True
    return False


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().upper()


def _compute_probe_manifest_sha256(script_hashes: dict[str, str]) -> str:
    probe_entries = [
        f"{k}:{v}"
        for k, v in sorted(script_hashes.items())
        if k != "run_gauntlet.py"
    ]
    canonical = "\n".join(probe_entries).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest().upper()


def _parse_extensions_csv(exts_csv: str) -> list[str]:
    items = [e.strip().lower() for e in exts_csv.split(",") if e.strip()]
    if not items or "*" in items:
        return ["*"]
    normalized: list[str] = []
    for item in items:
        normalized.append(item if item.startswith(".") else f".{item}")
    return normalized


def _get_available_ram_mb() -> int:
    """
    Pure-stdlib cross-platform free memory check (Prime Bounding Axiom watchdog).
    Returns available physical RAM in MB, or -1 if unavailable.
    """
    sys_name = platform.system().lower()
    try:
        if sys_name == "windows":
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
                return int(stat.ullAvailPhys // (1024 * 1024))
        elif sys_name == "linux" and os.path.exists("/proc/meminfo"):
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemAvailable:"):
                        kb = int(line.split()[1])
                        return kb // 1024
        elif sys_name == "darwin":
            out = subprocess.check_output(["vm_stat"], text=True, timeout=2.0)
            free_pages = 0
            inactive_pages = 0
            for line in out.splitlines():
                if line.startswith("Pages free:"):
                    free_pages = int(line.split(":")[1].strip().rstrip("."))
                elif line.startswith("Pages inactive:"):
                    inactive_pages = int(line.split(":")[1].strip().rstrip("."))
            return ((free_pages + inactive_pages) * 4096) // (1024 * 1024)
    except Exception:
        return -1
    return -1


def _normalize_openai_tools(raw_tools: list) -> list[dict]:
    out: list[dict] = []
    for item in raw_tools:
        if not isinstance(item, dict):
            continue
        if item.get("type") == "function" and isinstance(item.get("function"), dict):
            out.append(item)
        elif "name" in item:
            out.append(
                {
                    "type": "function",
                    "function": {
                        "name": str(item["name"]),
                        "description": str(item.get("description") or ""),
                        "parameters": item.get("parameters")
                        or item.get("input_schema")
                        or {"type": "object", "properties": {}},
                    },
                }
            )
    return out


def _normalize_anthropic_tools(raw_tools: list) -> list[dict]:
    out: list[dict] = []
    for item in raw_tools:
        if not isinstance(item, dict):
            continue
        fn = item.get("function") if isinstance(item.get("function"), dict) else item
        name = str(fn.get("name") or "").strip()
        if not name:
            continue
        schema = fn.get("parameters") or fn.get("input_schema") or {"type": "object", "properties": {}}
        out.append(
            {
                "name": name,
                "description": str(fn.get("description") or ""),
                "input_schema": schema,
            }
        )
    return out


def _normalize_openai_messages(messages: list[dict] | None, fallback_prompt: str) -> list[dict]:
    if not messages:
        return [{"role": "user", "content": fallback_prompt}]

    out: list[dict] = []
    for idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user")
        content = msg.get("content")
        if role == "assistant" and isinstance(msg.get("tool_calls"), list) and msg["tool_calls"]:
            oa_calls: list[dict] = []
            for tc_idx, tc in enumerate(msg["tool_calls"]):
                if not isinstance(tc, dict):
                    continue
                fn_obj = tc.get("function") if isinstance(tc.get("function"), dict) else tc
                fn_name = str(fn_obj.get("name") or "")
                raw_args = fn_obj.get("arguments", {})
                args_str = raw_args if isinstance(raw_args, str) else json.dumps(raw_args, separators=(",", ":"))
                oa_calls.append(
                    {
                        "id": str(tc.get("id") or f"call_{idx}_{tc_idx}"),
                        "type": "function",
                        "function": {"name": fn_name, "arguments": args_str},
                    }
                )
            out.append(
                {
                    "role": "assistant",
                    "content": "" if content is None else str(content),
                    "tool_calls": oa_calls,
                }
            )
        elif role == "tool":
            str_content = content if isinstance(content, str) else json.dumps(content, separators=(",", ":"))
            tool_msg: dict = {
                "role": "tool",
                "tool_call_id": str(msg.get("tool_call_id") or f"call_{idx}"),
                "content": str_content,
            }
            if msg.get("name"):
                tool_msg["name"] = str(msg["name"])
            out.append(tool_msg)
        else:
            out.append({"role": role, "content": "" if content is None else content})
    return out or [{"role": "user", "content": fallback_prompt}]


def _normalize_anthropic_messages(messages: list[dict] | None, fallback_prompt: str) -> tuple[list[str], list[dict]]:
    sys_msgs: list[str] = []
    chat_msgs: list[dict] = []

    for idx, msg in enumerate(messages or []):
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user")
        content = msg.get("content")

        if role == "system":
            if content:
                sys_msgs.append(str(content))
            continue

        if role == "assistant" and isinstance(msg.get("tool_calls"), list) and msg["tool_calls"]:
            blocks: list[dict] = []
            if isinstance(content, str) and content.strip():
                blocks.append({"type": "text", "text": content})
            for tc_idx, tc in enumerate(msg["tool_calls"]):
                if not isinstance(tc, dict):
                    continue
                fn_obj = tc.get("function") if isinstance(tc.get("function"), dict) else tc
                fn_name = str(fn_obj.get("name") or "")
                raw_args = fn_obj.get("arguments", {})
                if isinstance(raw_args, str):
                    try:
                        parsed_args = json.loads(raw_args)
                    except json.JSONDecodeError:
                        parsed_args = {}
                elif isinstance(raw_args, dict):
                    parsed_args = raw_args
                else:
                    parsed_args = {}
                blocks.append(
                    {
                        "type": "tool_use",
                        "id": str(tc.get("id") or f"toolu_{idx}_{tc_idx}"),
                        "name": fn_name,
                        "input": parsed_args,
                    }
                )
            chat_msgs.append({"role": "assistant", "content": blocks})
            continue

        if role == "tool":
            str_content = content if isinstance(content, str) else json.dumps(content, separators=(",", ":"))
            tr_block = {
                "type": "tool_result",
                "tool_use_id": str(msg.get("tool_call_id") or f"toolu_{idx}"),
                "content": str_content,
            }
            if (
                chat_msgs
                and chat_msgs[-1]["role"] == "user"
                and isinstance(chat_msgs[-1]["content"], list)
            ):
                chat_msgs[-1]["content"].append(tr_block)
            else:
                chat_msgs.append({"role": "user", "content": [tr_block]})
            continue

        chat_msgs.append({"role": "assistant" if role == "assistant" else "user", "content": "" if content is None else content})

    if not chat_msgs:
        chat_msgs = [{"role": "user", "content": fallback_prompt}]
    return sys_msgs, chat_msgs


def _extract_normalized_tool_calls(raw_calls: list) -> list[dict]:
    normalized: list[dict] = []
    for idx, tc in enumerate(raw_calls):
        if not isinstance(tc, dict):
            continue
        fn_obj = tc.get("function") if isinstance(tc.get("function"), dict) else tc
        fn_name = str(fn_obj.get("name") or fn_obj.get("tool_name") or "").strip()
        raw_args = fn_obj.get("arguments", tc.get("input", {}))
        if isinstance(raw_args, str):
            try:
                parsed_args = json.loads(raw_args)
            except json.JSONDecodeError:
                parsed_args = raw_args
        else:
            parsed_args = raw_args
        normalized.append(
            {
                "id": str(tc.get("id") or f"call_{idx + 1}"),
                "name": fn_name,
                "arguments": parsed_args,
            }
        )
    return normalized


class LocalPipeAdapter:
    """
    Persistent OS stdin/stdout NDJSON pipe adapter for local binaries and agents.
    """

    def __init__(
        self,
        command: str,
        cwd: str | None = None,
        cache_enabled: bool = True,
        supported_extensions: list[str] | None = None,
        capabilities: list[str] | None = None,
        enable_handshake: bool = True,
        json_mode: str = "auto",
    ):
        self.command = command
        self.cwd = cwd or os.getcwd()
        self.cache_enabled = cache_enabled
        self.supported_extensions = supported_extensions or ["*"]
        self.cli_capabilities = [c.upper() for c in capabilities] if capabilities is not None else None
        self.enable_handshake = enable_handshake
        self.json_mode_requested = _normalize_json_mode(json_mode)
        if self.json_mode_requested == "ask":
            self.json_mode_requested = "auto"
        self.active_probe_id: str = ""
        self._proc: subprocess.Popen | None = None
        self._cached_substrate: dict | None = None
        self._handshake_mode: str = "uninitialized"
        self._declared_capabilities: list[str] | None = (
            list(self.cli_capabilities) if self.cli_capabilities is not None else None
        )
        self._declared_actions: list[str] | None = None
        self.last_skipped_action_reason: str = ""

    def resolved_json_mode(self) -> str:
        if self.json_mode_requested != "auto":
            return self.json_mode_requested
        wire_feats = (self._cached_substrate or {}).get("wire_features") or []
        if isinstance(wire_feats, list) and "json_schema" in [str(f).lower().strip() for f in wire_feats]:
            return "json_schema"
        return "json_object"

    def _ensure_process(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        self._proc = subprocess.Popen(
            self.command,
            shell=True,
            cwd=self.cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )

    def _default_host_substrate(self, handshake_mode: str, workspace_modes: list[str] | None = None) -> dict:
        ws = ["local_fs"] if workspace_modes is None else list(workspace_modes)
        return {
            "response": "",
            "transport_mode": "local_pipe",
            "handshake_mode": handshake_mode,
            "cache_enabled": self.cache_enabled,
            "supported_extensions": list(self.supported_extensions),
            "workspace_modes": ws,
            "capabilities": list(self._declared_capabilities) if self._declared_capabilities is not None else None,
            "supported_actions": list(self._declared_actions) if self._declared_actions is not None else None,
            "wire_features": [],
            "os_telemetry": {
                "platform": platform.system(),
                "machine": platform.machine(),
                "python_version": platform.python_version(),
                "supported_extensions": list(self.supported_extensions),
                "workspace_modes": ws,
            },
            "latency_ms": 0.2,
            "error": None,
        }

    def _apply_legacy_chat_fallback_defaults(self, elapsed_ms: float) -> dict:
        self._handshake_mode = "legacy_chat_fallback"
        if self.cli_capabilities is not None:
            self._declared_capabilities = list(self.cli_capabilities)
        else:
            self._declared_capabilities = []
        self._declared_actions = ["infer"]
        self._cached_substrate = self._default_host_substrate(
            "legacy_chat_fallback", workspace_modes=["inline_bundle"]
        )
        self._cached_substrate["latency_ms"] = elapsed_ms
        return dict(self._cached_substrate)

    def _perform_handshake(self, payload: dict) -> dict:
        if not self.enable_handshake:
            self._handshake_mode = "disabled_by_cli"
            self._cached_substrate = self._default_host_substrate("disabled_by_cli")
            return dict(self._cached_substrate)

        handshake_frame = {
            "action": "inspect_substrate",
            "protocol_version": "1.0",
            "parameters": dict(payload.get("parameters") or {"read_only": True}),
        }
        handshake_frame["parameters"].pop("capability_check", None)

        try:
            self._ensure_process()
            assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
            wire_line = json.dumps(handshake_frame, separators=(",", ":")) + "\n"
            t0 = time.perf_counter()
            self._proc.stdin.write(wire_line)
            self._proc.stdin.flush()
            resp_line = self._proc.stdout.readline()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            if not resp_line:
                rc = self._proc.poll()
                err_txt = ""
                if self._proc.stderr:
                    try:
                        err_txt = self._proc.stderr.read(512)
                    except Exception:
                        pass
                return {
                    "response": "",
                    "latency_ms": elapsed_ms,
                    "error": f"PIPE_EOF (returncode={rc}): {err_txt.strip()}",
                }

            try:
                parsed = json.loads(resp_line.strip())
            except json.JSONDecodeError:
                parsed = None

            if not isinstance(parsed, dict):
                return self._apply_legacy_chat_fallback_defaults(elapsed_ms)

            if parsed.get("error"):
                self._handshake_mode = "legacy_action_unsupported"
                self._cached_substrate = self._default_host_substrate("legacy_action_unsupported")
                self._cached_substrate["latency_ms"] = elapsed_ms
                return dict(self._cached_substrate)

            has_manifest_keys = any(
                k in parsed
                for k in (
                    "capabilities",
                    "supported_actions",
                    "workspace_modes",
                    "wire_features",
                    "os_telemetry",
                    "transport_mode",
                )
            )
            has_telemetry_keys = any(
                k in parsed for k in ("vram_mb", "peak_rss_bytes", "binary_footprint_bytes")
            )
            tok_out = int(parsed.get("tokens_out", parsed.get("tokens_generated", 0)) or 0)
            has_prose_reply = bool(str(parsed.get("response") or "").strip())
            if not has_manifest_keys and not has_telemetry_keys and (tok_out > 0 or has_prose_reply):
                return self._apply_legacy_chat_fallback_defaults(elapsed_ms)

            raw_caps = parsed.get("capabilities")
            if self.cli_capabilities is not None:
                self._declared_capabilities = list(self.cli_capabilities)
            elif isinstance(raw_caps, list):
                self._declared_capabilities = [str(c).upper().strip() for c in raw_caps if str(c).strip()]

            raw_actions = parsed.get("supported_actions")
            if isinstance(raw_actions, list):
                self._declared_actions = [str(a).lower().strip() for a in raw_actions if str(a).strip()]

            self._handshake_mode = (
                "native_manifest"
                if (isinstance(raw_caps, list) or isinstance(raw_actions, list))
                else "native_telemetry"
            )

            merged_os_tel = {
                "platform": platform.system(),
                "machine": platform.machine(),
                "python_version": platform.python_version(),
                "supported_extensions": list(self.supported_extensions),
            }
            if isinstance(parsed.get("os_telemetry"), dict):
                merged_os_tel.update(parsed["os_telemetry"])

            if "workspace_modes" in parsed and isinstance(parsed["workspace_modes"], list):
                ws_modes = [str(m).lower().strip() for m in parsed["workspace_modes"] if str(m).strip()]
            elif "workspace_modes" in merged_os_tel and isinstance(merged_os_tel["workspace_modes"], list):
                ws_modes = [str(m).lower().strip() for m in merged_os_tel["workspace_modes"] if str(m).strip()]
            else:
                ws_modes = ["local_fs"]
            merged_os_tel["workspace_modes"] = ws_modes

            raw_exts = parsed.get("supported_extensions")
            if not isinstance(raw_exts, list):
                raw_exts = merged_os_tel.get("supported_extensions")
            exts = (
                [str(e).lower().strip() for e in raw_exts if str(e).strip()]
                if isinstance(raw_exts, list) and raw_exts
                else list(self.supported_extensions)
            )
            merged_os_tel["supported_extensions"] = exts

            wire_feats = parsed.get("wire_features")
            norm_feats = (
                [str(f).lower().strip() for f in wire_feats if str(f).strip()]
                if isinstance(wire_feats, list)
                else []
            )

            self._cached_substrate = {
                "response": "",
                "transport_mode": str(parsed.get("transport_mode") or "local_pipe"),
                "handshake_mode": self._handshake_mode,
                "cache_enabled": bool(parsed.get("cache_enabled", self.cache_enabled)),
                "supported_extensions": exts,
                "workspace_modes": ws_modes,
                "capabilities": list(self._declared_capabilities) if self._declared_capabilities is not None else None,
                "supported_actions": list(self._declared_actions) if self._declared_actions is not None else None,
                "wire_features": norm_feats,
                "peak_rss_bytes": int(parsed.get("peak_rss_bytes", 0) or 0),
                "vram_mb": float(parsed.get("vram_mb", merged_os_tel.get("vram_mb", 0.0)) or 0.0),
                "os_telemetry": merged_os_tel,
                "latency_ms": float(parsed.get("latency_ms", elapsed_ms) or elapsed_ms),
                "error": None,
            }
            return dict(self._cached_substrate)
        except Exception as exc:
            return {
                "response": "",
                "latency_ms": 0.0,
                "error": f"LOCAL_PIPE_EXCEPTION: {exc}",
            }

    def _capability_allowed(self, cap_chk: str) -> bool:
        if not cap_chk:
            return True
        if not _capability_matches_allowlist(cap_chk, self._declared_capabilities):
            return False
        excl_action = EXCLUSIVE_CAPABILITY_TO_ACTION.get(cap_chk.upper().strip())
        if excl_action and not self._action_allowed(excl_action):
            return False
        return True

    def _action_allowed(self, action: str) -> bool:
        norm = action.lower().strip()
        if norm == "inspect_substrate":
            return True
        if self._declared_actions is None:
            return True
        return ("*" in self._declared_actions) or (norm in self._declared_actions)

    def _build_skipped_response(self, reason_token: str) -> dict:
        t_mode = str((self._cached_substrate or {}).get("transport_mode", "local_pipe"))
        return {
            "response": "",
            "skipped": True,
            "transport_mode": t_mode,
            "supported_extensions": [".__capability_not_applicable__"],
            "workspace_modes": [],
            "os_telemetry": {
                "supported_extensions": [".__capability_not_applicable__"],
                "workspace_modes": [],
            },
            "latency_ms": 0.1,
            "error": f"CAPABILITY_NOT_APPLICABLE: {reason_token}",
        }

    def __call__(self, payload: dict) -> dict:
        action = str(payload.get("action", "infer")).strip()
        params = payload.get("parameters") or {}
        cap_chk = str(params.get("capability_check", "")).upper().strip()

        if action == "inspect_substrate":
            if self._cached_substrate is None:
                res = self._perform_handshake(payload)
                if res.get("error"):
                    return res
            if cap_chk and not self._capability_allowed(cap_chk):
                return self._build_skipped_response(cap_chk)
            out_sub = dict(self._cached_substrate or self._default_host_substrate("uninitialized"))
            out_sub["latency_ms"] = 0.1 if cap_chk else out_sub.get("latency_ms", 0.2)
            return out_sub

        if self._cached_substrate is None and self.enable_handshake:
            hs_res = self._perform_handshake({"action": "inspect_substrate", "parameters": {"read_only": True}})
            if hs_res.get("error"):
                return hs_res

        if action != "infer":
            req_cap = ACTION_TO_DEFAULT_CAPABILITY.get(action.lower())
            if not self._action_allowed(action) or (req_cap and not self._capability_allowed(req_cap)):
                reason_tok = req_cap if (req_cap and not self._capability_allowed(req_cap)) else f"ACTION_{action.upper()}"
                skip_res = self._build_skipped_response(reason_tok)
                self.last_skipped_action_reason = str(skip_res["error"])
                return skip_res
        elif not self._action_allowed("infer"):
            skip_res = self._build_skipped_response("ACTION_INFER")
            self.last_skipped_action_reason = str(skip_res["error"])
            return skip_res

        wire_payload = _project_json_mode_payload(payload, self.resolved_json_mode(), self.active_probe_id)

        try:
            self._ensure_process()
            assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
            wire_line = json.dumps(wire_payload, separators=(",", ":")) + "\n"
            t0 = time.perf_counter()
            self._proc.stdin.write(wire_line)
            self._proc.stdin.flush()
            resp_line = self._proc.stdout.readline()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            if not resp_line:
                rc = self._proc.poll()
                err_txt = ""
                if self._proc.stderr:
                    try:
                        err_txt = self._proc.stderr.read(512)
                    except Exception:
                        pass
                return {
                    "response": "",
                    "latency_ms": elapsed_ms,
                    "error": f"PIPE_EOF (returncode={rc}): {err_txt.strip()}",
                }

            stripped = resp_line.strip()
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict) and (
                    "response" in parsed or "error" in parsed or "tool_calls" in parsed
                ):
                    parsed.setdefault("response", "")
                    parsed.setdefault("latency_ms", elapsed_ms)
                    return parsed
            except json.JSONDecodeError:
                pass

            return {
                "response": stripped,
                "tokens_in": max(1, len(str(wire_payload.get("prompt", ""))) // 4),
                "tokens_out": max(1, len(stripped) // 4),
                "latency_ms": elapsed_ms,
                "error": None,
            }
        except Exception as exc:
            return {
                "response": "",
                "latency_ms": 0.0,
                "error": f"LOCAL_PIPE_EXCEPTION: {exc}",
            }

    def close(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
                self._proc.terminate()
                self._proc.wait(timeout=2.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None


class RemoteHttpAdapter:
    """
    Pure-stdlib HTTP/HTTPS adapter supporting OpenAI, Anthropic, MCP HTTP, and A2A dialects.
    Forwards tool schemas, normalizes multi-turn tool messages, extracts tool_calls, and
    applies vendor-neutral --json-mode projection at the transport edge.
    """

    def __init__(
        self,
        endpoint_url: str,
        dialect: str = "openai",
        model_id: str = "",
        bearer_token: str = "",
        cache_enabled: bool = True,
        supported_extensions: list[str] | None = None,
        capabilities: list[str] | None = None,
        timeout_sec: float = 180.0,
        json_mode: str = "auto",
    ):
        self.endpoint_url = endpoint_url
        self.dialect = dialect.lower()
        self.model_id = model_id
        self.bearer_token = bearer_token
        self.cache_enabled = cache_enabled
        self.supported_extensions = supported_extensions or ["*"]
        self.cli_capabilities = [c.upper() for c in capabilities] if capabilities is not None else None
        self.timeout_sec = timeout_sec
        self.json_mode_requested = _normalize_json_mode(json_mode)
        if self.json_mode_requested == "ask":
            self.json_mode_requested = "auto"
        self.active_probe_id: str = ""
        self.last_skipped_action_reason: str = ""

    def resolved_json_mode(self) -> str:
        if self.json_mode_requested == "auto":
            return "json_object"
        return self.json_mode_requested

    def _build_skipped_response(self, reason_token: str = "REMOTE_HTTP") -> dict:
        return {
            "response": "",
            "skipped": True,
            "transport_mode": "remote_http",
            "supported_extensions": [".__capability_not_applicable__"],
            "workspace_modes": [],
            "os_telemetry": {
                "supported_extensions": [".__capability_not_applicable__"],
                "workspace_modes": [],
            },
            "latency_ms": 0.1,
            "error": f"CAPABILITY_NOT_APPLICABLE: {reason_token}",
        }

    def __call__(self, payload: dict) -> dict:
        action = str(payload.get("action", "infer")).strip()
        params = payload.get("parameters") or {}
        cap_chk = str(params.get("capability_check", "")).upper().strip()

        if action == "inspect_substrate":
            if cap_chk in ("LOCAL_BINARY", "GPU_OFFLOAD", "STREAM_IO", "AIRGAP_AUDIT"):
                return self._build_skipped_response("REMOTE_HTTP")
            if cap_chk and not _capability_matches_allowlist(cap_chk, self.cli_capabilities):
                return self._build_skipped_response(cap_chk)
            return {
                "response": "",
                "transport_mode": "remote_http",
                "handshake_mode": "remote_http_stateless",
                "cache_enabled": self.cache_enabled,
                "supported_extensions": list(self.supported_extensions),
                "workspace_modes": ["inline_bundle"],
                "capabilities": list(self.cli_capabilities) if self.cli_capabilities is not None else None,
                "wire_features": ["json_object", "tools", "messages"],
                "latency_ms": 0.1,
                "error": None,
            }

        if action.lower() in REMOTE_HTTP_UNSUPPORTED_ACTIONS:
            skip_res = self._build_skipped_response("REMOTE_HTTP")
            self.last_skipped_action_reason = str(skip_res["error"])
            return skip_res

        if action != "infer" and self.cli_capabilities is not None:
            req_cap = ACTION_TO_DEFAULT_CAPABILITY.get(action.lower())
            if req_cap and not _capability_matches_allowlist(req_cap, self.cli_capabilities):
                skip_res = self._build_skipped_response(req_cap)
                self.last_skipped_action_reason = str(skip_res["error"])
                return skip_res

        resolved_mode = self.resolved_json_mode()
        wire_payload = _project_json_mode_payload(payload, resolved_mode, self.active_probe_id)
        wire_params = wire_payload.get("parameters") or {}

        prompt = str(wire_payload.get("prompt", ""))
        messages = wire_payload.get("messages")
        raw_tools = wire_payload.get("tools")
        has_tools = isinstance(raw_tools, list) and len(raw_tools) > 0
        temp = float(wire_params.get("temperature", 0.0))
        max_tok = int(wire_params.get("max_tokens", 512))

        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.bearer_token:
            if self.dialect == "anthropic":
                headers["x-api-key"] = self.bearer_token
                headers["anthropic-version"] = "2023-06-01"
            else:
                headers["Authorization"] = f"Bearer {self.bearer_token}"

        if self.dialect == "anthropic":
            sys_msgs, chat_msgs = _normalize_anthropic_messages(messages, prompt)
            body_obj: dict = {
                "model": self.model_id or "claude-3-5-sonnet-latest",
                "max_tokens": max_tok,
                "temperature": temp,
                "messages": chat_msgs,
            }
            if sys_msgs:
                body_obj["system"] = "\n\n".join(sys_msgs)
            if has_tools:
                anth_tools = _normalize_anthropic_tools(raw_tools)
                if anth_tools:
                    body_obj["tools"] = anth_tools
        elif self.dialect in ("mcp_http", "a2a"):
            rpc_params: dict = {"prompt": prompt, "messages": messages or [], "parameters": wire_params}
            if has_tools:
                rpc_params["tools"] = raw_tools
            if action == "audit_workspace":
                rpc_params["action"] = "audit_workspace"
                rpc_params["query_spec"] = wire_payload.get("query_spec") or {}
                rpc_params["workspace_files"] = wire_payload.get("workspace_files") or []
            body_obj = {
                "jsonrpc": "2.0",
                "id": f"jus-{wire_params.get('pass_index', 1)}",
                "method": "tools/call" if self.dialect == "mcp_http" else "tasks/send",
                "params": rpc_params,
            }
        else:
            chat_msgs = _normalize_openai_messages(messages, prompt)
            body_obj = {
                "model": self.model_id or "default",
                "temperature": temp,
                "max_tokens": max_tok,
                "messages": chat_msgs,
            }
            if has_tools:
                oa_tools = _normalize_openai_tools(raw_tools)
                if oa_tools:
                    body_obj["tools"] = oa_tools

            if resolved_mode != "prompt_only":
                resp_fmt = wire_params.get("response_format") or wire_payload.get("response_format")
                resp_schema = wire_params.get("response_schema")
                if resp_fmt == "json_schema" and isinstance(resp_schema, dict):
                    body_obj["response_format"] = {
                        "type": "json_schema",
                        "json_schema": {
                            "name": str(wire_params.get("response_schema_name") or "justified_probe_output"),
                            "strict": bool(wire_params.get("response_schema_strict", True)),
                            "schema": resp_schema,
                        },
                    }
                elif isinstance(resp_fmt, dict):
                    body_obj["response_format"] = resp_fmt
                elif resp_fmt == "json_object" or action == "audit_workspace":
                    body_obj["response_format"] = {"type": "json_object"}

        req = urllib.request.Request(
            self.endpoint_url,
            data=json.dumps(body_obj).encode("utf-8"),
            headers=headers,
            method="POST",
        )

        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                raw_bytes = resp.read()
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                raw_str = raw_bytes.decode("utf-8", errors="replace")
        except urllib.error.HTTPError as he:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return {"response": "", "latency_ms": elapsed_ms, "error": f"HTTP_{he.code}: {he.reason}"}
        except TimeoutError:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return {"response": "", "latency_ms": elapsed_ms, "error": "TIMEOUT_HALT"}
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            err_tag = "TIMEOUT_HALT" if "timed out" in str(exc).lower() else f"HTTP_TRANSPORT_ERROR: {exc}"
            return {"response": "", "latency_ms": elapsed_ms, "error": err_tag}

        try:
            data = json.loads(raw_str)
            text_out = ""
            tok_in = 0
            tok_out = 0
            extracted_tool_calls: list[dict] = []

            if isinstance(data, dict):
                if "choices" in data and isinstance(data["choices"], list) and data["choices"]:
                    msg = data["choices"][0].get("message") or {}
                    raw_content = msg.get("content")
                    text_out = "" if raw_content is None else str(raw_content)
                    if isinstance(msg.get("tool_calls"), list) and msg["tool_calls"]:
                        extracted_tool_calls = _extract_normalized_tool_calls(msg["tool_calls"])
                    usage = data.get("usage") or {}
                    tok_in = int(usage.get("prompt_tokens", 0) or 0)
                    tok_out = int(usage.get("completion_tokens", 0) or 0)
                elif "content" in data and isinstance(data["content"], list):
                    text_parts: list[str] = []
                    anth_calls: list[dict] = []
                    for blk in data["content"]:
                        if not isinstance(blk, dict):
                            continue
                        b_type = str(blk.get("type") or "")
                        if b_type == "tool_use":
                            anth_calls.append(blk)
                        elif b_type == "text" or "text" in blk:
                            if blk.get("text") is not None:
                                text_parts.append(str(blk["text"]))
                    text_out = "".join(text_parts)
                    if anth_calls:
                        extracted_tool_calls = _extract_normalized_tool_calls(anth_calls)
                    usage = data.get("usage") or {}
                    tok_in = int(usage.get("input_tokens", 0) or 0)
                    tok_out = int(usage.get("output_tokens", 0) or 0)
                elif "result" in data:
                    res_val = data["result"]
                    if isinstance(res_val, dict):
                        if isinstance(res_val.get("tool_calls"), list):
                            extracted_tool_calls = _extract_normalized_tool_calls(res_val["tool_calls"])
                        if "response" in res_val:
                            text_out = "" if res_val["response"] is None else str(res_val["response"])
                        else:
                            text_out = json.dumps(res_val)
                    else:
                        text_out = res_val if isinstance(res_val, str) else json.dumps(res_val)
                elif "response" in data or "tool_calls" in data:
                    raw_resp = data.get("response")
                    text_out = "" if raw_resp is None else str(raw_resp)
                    if isinstance(data.get("tool_calls"), list):
                        extracted_tool_calls = _extract_normalized_tool_calls(data["tool_calls"])
                else:
                    text_out = raw_str
            else:
                text_out = raw_str

            est_out = len(text_out) + (len(json.dumps(extracted_tool_calls)) if extracted_tool_calls else 0)
            result_env: dict = {
                "response": text_out,
                "tokens_in": tok_in or max(1, len(prompt) // 4),
                "tokens_out": tok_out or max(1, est_out // 4),
                "latency_ms": elapsed_ms,
                "error": None,
            }
            if extracted_tool_calls:
                result_env["tool_calls"] = extracted_tool_calls
            return result_env
        except json.JSONDecodeError:
            return {
                "response": raw_str,
                "tokens_in": max(1, len(prompt) // 4),
                "tokens_out": max(1, len(raw_str) // 4),
                "latency_ms": elapsed_ms,
                "error": None,
            }


def _load_probe_module(probe_path: Path):
    spec = importlib.util.spec_from_file_location(probe_path.stem, str(probe_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load probe module: {probe_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _invoke_probe(mod, adapter, match_seed: str, step_index: int, complexity_tier: str, probe_id: str = "") -> dict:
    if hasattr(adapter, "last_skipped_action_reason"):
        adapter.last_skipped_action_reason = ""
    has_probe_attr = hasattr(adapter, "active_probe_id")
    prev_probe_id = getattr(adapter, "active_probe_id", "") if has_probe_attr else ""
    if has_probe_attr:
        adapter.active_probe_id = probe_id
    try:
        sig = inspect.signature(mod.run_probe)
        if "complexity_tier" in sig.parameters:
            res = mod.run_probe(adapter, match_seed, step_index, complexity_tier=complexity_tier)
        else:
            res = mod.run_probe(adapter, match_seed, step_index)
    finally:
        if has_probe_attr:
            adapter.active_probe_id = prev_probe_id

    res.setdefault("complexity_tier", complexity_tier)

    skipped_action_err = getattr(adapter, "last_skipped_action_reason", "")
    if (
        skipped_action_err
        and str(res.get("probe_id", "")) != "PRB-SYS-00"
        and str(res.get("termination_tag", "")).upper() not in ("SKIPPED", "CEILING_CLEARED", "PASSED")
    ):
        res["termination_tag"] = "SKIPPED"
        res["pass_cleared"] = 0
        res["reason"] = skipped_action_err
    return res


def _select_probes(
    probes_dir: Path,
    checkpoint: str = "all",
    track: str = "all",
    probe_ids_csv: str = "",
) -> list[dict]:
    wanted_ids = {p.strip().upper() for p in probe_ids_csv.split(",") if p.strip()}
    selected: list[dict] = []

    for meta in PROBE_REGISTRY:
        p_path = probes_dir / meta["filename"]
        if not p_path.exists():
            continue
        if wanted_ids:
            if meta["probe_id"] in wanted_ids or meta["probe_id"] == "PRB-SYS-00":
                selected.append({**meta, "path": p_path})
            continue
        if checkpoint != "all":
            if meta["checkpoint"] == checkpoint:
                selected.append({**meta, "path": p_path})
            continue
        if track != "all":
            if meta["track"] == track or meta["probe_id"] == "PRB-SYS-00":
                selected.append({**meta, "path": p_path})
            continue
        selected.append({**meta, "path": p_path})

    return selected


def _extract_step_reason(res: dict) -> str:
    reason = str(res.get("reason") or "").strip()
    if reason:
        return reason
    obs = res.get("observations")
    if isinstance(obs, dict):
        for k in ("error", "reason", "detail", "skip_reason"):
            if obs.get(k):
                return str(obs[k]).strip()
    rungs = res.get("rung_details")
    if isinstance(rungs, list):
        for r in reversed(rungs):
            if isinstance(r, dict) and not r.get("passed"):
                for rk in ("reason", "diagnostic"):
                    if r.get(rk):
                        return str(r[rk]).strip()
    tag = str(res.get("termination_tag", "")).upper()
    if tag == "SKIPPED":
        return "Probe capability not supported on active transport."
    return "Step failed deterministic sensor assertion."


def execute_suite(
    adapter,
    probes_dir: Path,
    match_seed: str,
    entrant_name: str = "Local_Entrant",
    architecture_tag: str = "",
    ingress_mode: str = "local_pipe",
    complexity_tier: str = "L1",
    seed_source: str = "local",
    checkpoint: str = "all",
    track: str = "all",
    probe_ids_csv: str = "",
    quiet: bool = False,
) -> dict:
    tier = _normalize_tier(complexity_tier)
    selected = _select_probes(probes_dir, checkpoint=checkpoint, track=track, probe_ids_csv=probe_ids_csv)
    t_suite_start = time.perf_counter()

    step_receipts: list[dict] = []
    script_hashes: dict[str, str] = {}
    file_attr = globals().get("__file__")
    if file_attr:
        self_path = Path(file_attr).resolve()
        if self_path.exists():
            script_hashes["run_gauntlet.py"] = _sha256_file(self_path)

    substrate_profile: dict = {}
    attempted_count = 0
    skipped_count = 0
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    max_peak_rss = 0

    for idx, meta in enumerate(selected, 1):
        p_id = meta["probe_id"]
        p_path: Path = meta["path"]
        script_hashes[meta["filename"]] = _sha256_file(p_path)

        avail_mb = _get_available_ram_mb()
        if avail_mb != -1 and avail_mb < MIN_FREE_RAM_MB:
            rec = {
                "probe_id": p_id,
                "checkpoint": meta["checkpoint"],
                "track": meta["track"],
                "step_index": meta["step_index"],
                "complexity_tier": tier,
                "capability": meta["capability"],
                "base_weight": meta["weight"],
                "pass_cleared": 0,
                "termination_tag": "HARDWARE_CEILING",
                "latency_ms": 0.0,
                "tokens_in": 0,
                "tokens_out": 0,
                "peak_rss_bytes": 0,
                "rung_details": [],
                "observations": {"available_ram_mb": avail_mb, "min_required_mb": MIN_FREE_RAM_MB},
            }
            step_receipts.append(rec)
            if not quiet:
                print(f"[{idx:02d}/{len(selected):02d}] {p_id:<12} :: HARDWARE_CEILING (avail_ram={avail_mb} MB < {MIN_FREE_RAM_MB} MB)")
            break

        mod = _load_probe_module(p_path)
        res = _invoke_probe(mod, adapter, match_seed, meta["step_index"], tier, probe_id=p_id)
        res["checkpoint"] = meta["checkpoint"]
        res["step_index"] = meta["step_index"]
        res["complexity_tier"] = tier
        step_receipts.append(res)

        if p_id == "PRB-SYS-00":
            substrate_profile = dict(res.get("observations") or {})

        tag = str(res.get("termination_tag", "LOGIC_SNAP"))
        lat = float(res.get("latency_ms", 0.0))
        t_in = int(res.get("tokens_in", 0))
        t_out = int(res.get("tokens_out", 0))
        rss = int(res.get("peak_rss_bytes", 0))

        total_latency_ms += lat
        total_tokens_in += t_in
        total_tokens_out += t_out
        if rss > max_peak_rss:
            max_peak_rss = rss

        if p_id != "PRB-SYS-00":
            if tag == "SKIPPED":
                skipped_count += 1
            else:
                attempted_count += 1

        if not quiet:
            print(
                f"[{idx:02d}/{len(selected):02d}] {p_id:<12} ({meta['track']:<8} | {tier}) :: "
                f"{tag:<15} | PASS={res.get('pass_cleared', 0)}/3 | LAT={lat:7.1f}ms | TOK={t_in + t_out}"
            )
            if tag.upper() not in ("CEILING_CLEARED", "PASSED", "CALIBRATED"):
                print(f"   └─ REASON: {tag} :: {_extract_step_reason(res)}")

    if hasattr(adapter, "resolved_json_mode"):
        resolved_jm = adapter.resolved_json_mode()
        requested_jm = getattr(adapter, "json_mode_requested", resolved_jm)
        substrate_profile["json_mode"] = resolved_jm
        substrate_profile["json_mode_requested"] = requested_jm
        substrate_profile["json_mode_resolved"] = resolved_jm

    wall_elapsed_ms = round((time.perf_counter() - t_suite_start) * 1000.0, 4)
    probe_manifest_sha256 = _compute_probe_manifest_sha256(script_hashes)

    return {
        "receipt_format": SCHEMA_VERSION,
        "spec_version": SPEC_VERSION,
        "runner_version": RUNNER_VERSION,
        "generated_at_unix": int(time.time()),
        "complexity_tier": tier,
        "match_seed": match_seed,
        "seed_source": seed_source,
        "probe_manifest_sha256": probe_manifest_sha256,
        "checkpoint": checkpoint,
        "track_filter": track,
        "entrant": {
            "agent_name": entrant_name,
            "architecture_tag": architecture_tag,
            "ingress_mode": ingress_mode,
        },
        "host_environment": {
            "os_system": platform.system(),
            "os_release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
        },
        "substrate_profile": substrate_profile,
        "telemetry_summary": {
            "probes_selected": len(selected),
            "scored_attempted_count": attempted_count,
            "scored_skipped_count": skipped_count,
            "total_probe_latency_ms": round(total_latency_ms, 4),
            "wall_clock_elapsed_ms": wall_elapsed_ms,
            "total_tokens_in": total_tokens_in,
            "total_tokens_out": total_tokens_out,
            "max_peak_rss_bytes": max_peak_rss,
        },
        "script_sha256_manifest": script_hashes,
        "step_receipts": step_receipts,
    }


def merge_checkpoint_receipts(checkpoint_dir: Path, output_path: Path, quiet: bool = False) -> dict:
    """
    Merge CP-00..CP-05 checkpoint JSON files into a single unified justified_gauntlet_receipt.json.
    Validates matching match_seed and complexity_tier across all checkpoints and deduplicates by probe_id.
    """
    cp_files = sorted(checkpoint_dir.glob("checkpoint_cp*.json"))
    if not cp_files:
        raise FileNotFoundError(f"No checkpoint_cp*.json files found in {checkpoint_dir}")

    merged_steps_by_id: dict[str, dict] = {}
    merged_hashes: dict[str, str] = {}
    base_doc: dict | None = None
    expected_seed: str | None = None
    expected_tier: str | None = None

    for cf in cp_files:
        with open(cf, "r", encoding="utf-8-sig") as f:
            doc = json.load(f)
        seed_val = str(doc.get("match_seed", ""))
        tier_val = _normalize_tier(doc.get("complexity_tier", "L1"))
        if expected_seed is None:
            expected_seed = seed_val
            expected_tier = tier_val
            base_doc = doc
        else:
            if seed_val != expected_seed:
                raise ValueError(
                    f"Checkpoint seed mismatch in {cf.name}: expected '{expected_seed}', got '{seed_val}'"
                )
            if tier_val != expected_tier:
                raise ValueError(
                    f"Checkpoint tier mismatch in {cf.name}: expected '{expected_tier}', got '{tier_val}'"
                )

        for k, v in (doc.get("script_sha256_manifest") or {}).items():
            merged_hashes[k] = v
        for step in doc.get("step_receipts") or []:
            pid = str(step.get("probe_id", ""))
            if pid:
                merged_steps_by_id[pid] = step

    assert base_doc is not None
    ordered_steps: list[dict] = []
    substrate_profile: dict = {}
    attempted_count = 0
    skipped_count = 0
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    max_peak_rss = 0

    for meta in PROBE_REGISTRY:
        pid = meta["probe_id"]
        if pid not in merged_steps_by_id:
            continue
        step = merged_steps_by_id[pid]
        ordered_steps.append(step)
        if pid == "PRB-SYS-00":
            substrate_profile = dict(step.get("observations") or {})
        else:
            if step.get("termination_tag") == "SKIPPED":
                skipped_count += 1
            else:
                attempted_count += 1
        total_latency_ms += float(step.get("latency_ms", 0.0))
        total_tokens_in += int(step.get("tokens_in", 0))
        total_tokens_out += int(step.get("tokens_out", 0))
        max_peak_rss = max(max_peak_rss, int(step.get("peak_rss_bytes", 0)))

    for k in ("json_mode", "json_mode_requested", "json_mode_resolved"):
        if k not in substrate_profile and k in (base_doc.get("substrate_profile") or {}):
            substrate_profile[k] = base_doc["substrate_profile"][k]

    probe_manifest_sha256 = _compute_probe_manifest_sha256(merged_hashes)

    merged_receipt = {
        "receipt_format": SCHEMA_VERSION,
        "spec_version": SPEC_VERSION,
        "runner_version": str(base_doc.get("runner_version") or RUNNER_VERSION),
        "generated_at_unix": int(time.time()),
        "complexity_tier": expected_tier or "L1",
        "match_seed": expected_seed,
        "seed_source": str(base_doc.get("seed_source") or "local"),
        "probe_manifest_sha256": probe_manifest_sha256,
        "checkpoint": "merged_all",
        "track_filter": "all",
        "entrant": base_doc.get("entrant") or {},
        "host_environment": base_doc.get("host_environment") or {},
        "substrate_profile": substrate_profile,
        "telemetry_summary": {
            "probes_selected": len(ordered_steps),
            "scored_attempted_count": attempted_count,
            "scored_skipped_count": skipped_count,
            "total_probe_latency_ms": round(total_latency_ms, 4),
            "wall_clock_elapsed_ms": round(total_latency_ms, 4),
            "total_tokens_in": total_tokens_in,
            "total_tokens_out": total_tokens_out,
            "max_peak_rss_bytes": max_peak_rss,
        },
        "script_sha256_manifest": merged_hashes,
        "step_receipts": ordered_steps,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as out_f:
        json.dump(merged_receipt, out_f, indent=2)

    if not quiet:
        print(f"[MERGED] {len(cp_files)} checkpoints -> {output_path} ({len(ordered_steps)} sensors, tier={expected_tier})")
    return merged_receipt


def _verify_adapters_self_test() -> None:
    """
    Deterministic unit assertions for LocalPipeAdapter handshake/gating modes,
    RemoteHttpAdapter OpenAI + Anthropic tool-call translation, and vendor-neutral
    --json-mode projection (zero sockets).
    """
    py_exe = f'"{sys.executable}"'

    # 0. Non-TTY 'ask' fallback safety
    with mock.patch.object(sys, "stdin", io.StringIO("")):
        assert _resolve_json_mode_cli("ask") == "auto"

    # 1. LocalPipeAdapter Class 1: Naive chat wrapper -> legacy_chat_fallback skips non-chat tracks/actions
    naive_code = (
        "import sys, json\n"
        "for line in sys.stdin:\n"
        "    d = json.loads(line)\n"
        "    print(json.dumps({'response': 'chat_ok', 'tokens_in': 8, 'tokens_out': 4}), flush=True)\n"
    )
    with tempfile.TemporaryDirectory(prefix="jus_adapter_test_") as td:
        naive_script = Path(td) / "naive_chat.py"
        naive_script.write_text(naive_code, encoding="utf-8")
        lp_naive = LocalPipeAdapter(command=f'{py_exe} "{naive_script}"')
        try:
            hs = lp_naive({"action": "inspect_substrate"})
            assert hs["handshake_mode"] == "legacy_chat_fallback", hs
            assert hs["capabilities"] == [], hs
            assert hs["supported_actions"] == ["infer"], hs
            assert lp_naive.resolved_json_mode() == "json_object"
            assert lp_naive({"action": "inspect_substrate", "parameters": {"capability_check": "LOCAL_BINARY"}}).get("skipped") is True
            assert lp_naive({"action": "inspect_substrate", "parameters": {"capability_check": "CODEBASE_AST"}}).get("skipped") is True
            assert lp_naive({"action": "spawn_cold", "prompt": "ping"}).get("skipped") is True
            assert lp_naive({"action": "check_egress"}).get("skipped") is True
            inf = lp_naive({"action": "infer", "prompt": "hello"})
            assert inf.get("response") == "chat_ok", inf
        finally:
            lp_naive.close()

        # 2. LocalPipeAdapter Class 2: Non-LLM AST manifest -> CODEBASE_AUDIT umbrella allows AST & skips others
        ast_code = (
            "import sys, json\n"
            "for line in sys.stdin:\n"
            "    d = json.loads(line)\n"
            "    if d.get('action') == 'inspect_substrate':\n"
            "        print(json.dumps({'capabilities': ['CODEBASE_AUDIT'], 'supported_actions': ['inspect_substrate', 'audit_workspace'], 'workspace_modes': ['local_fs'], 'supported_extensions': ['.py']}), flush=True)\n"
            "    elif d.get('action') == 'audit_workspace':\n"
            "        print(json.dumps({'response': '{}'}), flush=True)\n"
        )
        ast_script = Path(td) / "ast_tool.py"
        ast_script.write_text(ast_code, encoding="utf-8")
        lp_ast = LocalPipeAdapter(command=f'{py_exe} "{ast_script}"')
        try:
            hs2 = lp_ast({"action": "inspect_substrate"})
            assert hs2["handshake_mode"] == "native_manifest", hs2
            assert lp_ast({"action": "inspect_substrate", "parameters": {"capability_check": "CODEBASE_AST"}}).get("skipped") is not True
            assert lp_ast({"action": "inspect_substrate", "parameters": {"capability_check": "BUG_ISOLATION"}}).get("skipped") is not True
            assert lp_ast({"action": "inspect_substrate", "parameters": {"capability_check": "PROXY_METRICS"}}).get("skipped") is True
            assert lp_ast({"action": "infer", "prompt": "hi"}).get("skipped") is True
        finally:
            lp_ast.close()

        # 3. LocalPipeAdapter Class 3: Native manifest declaring wire_features=['json_schema'] -> auto upgrades
        schema_echo_code = (
            "import sys, json\n"
            "for line in sys.stdin:\n"
            "    d = json.loads(line)\n"
            "    if d.get('action') == 'inspect_substrate':\n"
            "        print(json.dumps({'capabilities': ['JSON_MODE'], 'supported_actions': ['inspect_substrate', 'infer'], 'wire_features': ['json_schema']}), flush=True)\n"
            "    else:\n"
            "        print(json.dumps({'response': json.dumps(d.get('parameters') or {})}), flush=True)\n"
        )
        schema_script = Path(td) / "schema_echo.py"
        schema_script.write_text(schema_echo_code, encoding="utf-8")
        lp_schema = LocalPipeAdapter(command=f'{py_exe} "{schema_script}"', json_mode="auto")
        try:
            lp_schema({"action": "inspect_substrate"})
            assert lp_schema.resolved_json_mode() == "json_schema"
            # PRB-AGT-01 strictly exempt from schema injection
            lp_schema.active_probe_id = "PRB-AGT-01"
            p1_obs = json.loads(lp_schema({"action": "infer", "prompt": "x", "parameters": {"response_format": "json_object"}})["response"])
            assert p1_obs.get("response_format") == "json_object" and "response_schema" not in p1_obs, p1_obs
            # PRB-AGT-13 Pass 1 gets Draft-07 schema
            lp_schema.active_probe_id = "PRB-AGT-13"
            p13_obs = json.loads(lp_schema({"action": "infer", "prompt": "x", "parameters": {"pass_index": 1, "response_format": "json_object"}})["response"])
            assert p13_obs.get("response_format") == "json_schema"
            assert "selected_option_id" in p13_obs["response_schema"]["properties"]
            # PRB-AGT-02 dynamic keys falls back to json_object
            lp_schema.active_probe_id = "PRB-AGT-02"
            p2_obs = json.loads(lp_schema({"action": "infer", "prompt": "x", "parameters": {"response_format": "json_object"}})["response"])
            assert p2_obs.get("response_format") == "json_object" and "response_schema" not in p2_obs, p2_obs
        finally:
            lp_schema.close()

    # 4. RemoteHttpAdapter OpenAI & Anthropic tool schema forwarding + json_mode projection
    sample_tools = [
        {
            "type": "function",
            "function": {
                "name": "lookup_account",
                "description": "Lookup account handle",
                "parameters": {
                    "type": "object",
                    "properties": {"account_code": {"type": "string"}},
                    "required": ["account_code"],
                },
            },
        }
    ]
    captured_reqs: list[dict] = []

    class _FakeHttpResp:
        def __init__(self, body_dict: dict):
            self._buf = io.BytesIO(json.dumps(body_dict).encode("utf-8"))

        def read(self) -> bytes:
            return self._buf.read()

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    def _fake_openai_urlopen(req, timeout=0):
        captured_reqs.append(json.loads(req.data.decode("utf-8")))
        return _FakeHttpResp(
            {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_oa_1",
                                    "type": "function",
                                    "function": {
                                        "name": "lookup_account",
                                        "arguments": '{"account_code":"ACCT-42"}',
                                    },
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 25, "completion_tokens": 14},
            }
        )

    oa_adapter = RemoteHttpAdapter("https://example.invalid/v1/chat/completions", dialect="openai", model_id="test-oa", json_mode="json_schema")
    assert oa_adapter({"action": "check_egress"}).get("skipped") is True
    with mock.patch("urllib.request.urlopen", side_effect=_fake_openai_urlopen):
        oa_adapter.active_probe_id = "PRB-AGT-13"
        oa_res = oa_adapter(
            {
                "action": "infer",
                "prompt": "Resolve ACCT-42",
                "tools": sample_tools,
                "parameters": {"pass_index": 3, "response_format": "json_object"},
                "messages": [
                    {"role": "user", "content": "Resolve ACCT-42"},
                    {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [{"id": "c0", "name": "lookup_account", "arguments": {"account_code": "ACCT-00"}}],
                    },
                    {"role": "tool", "tool_call_id": "c0", "name": "lookup_account", "content": '{"ok":true}'},
                ],
            }
        )
        assert captured_reqs[-1]["response_format"]["type"] == "json_schema"
        assert "pareto_dominant" in captured_reqs[-1]["response_format"]["json_schema"]["schema"]["properties"]
        assert captured_reqs[-1]["tools"][0]["function"]["name"] == "lookup_account"
        assert isinstance(captured_reqs[-1]["messages"][1]["tool_calls"][0]["function"]["arguments"], str)
        assert oa_res["response"] == ""
        assert oa_res["tool_calls"] == [{"id": "call_oa_1", "name": "lookup_account", "arguments": {"account_code": "ACCT-42"}}]

        # PRB-AGT-01 remains json_object even under --json-mode json_schema
        oa_adapter.active_probe_id = "PRB-AGT-01"
        oa_adapter({"action": "infer", "prompt": "emit json", "parameters": {"response_format": "json_object"}})
        assert captured_reqs[-1]["response_format"] == {"type": "json_object"}

        # prompt_only strips response_format completely
        oa_prompt_only = RemoteHttpAdapter("https://example.invalid/v1/chat/completions", dialect="openai", model_id="test-oa", json_mode="prompt_only")
        oa_prompt_only.active_probe_id = "PRB-AGT-13"
        oa_prompt_only({"action": "infer", "prompt": "emit json", "parameters": {"response_format": "json_object"}})
        assert "response_format" not in captured_reqs[-1]

    def _fake_anthropic_urlopen(req, timeout=0):
        captured_reqs.append(json.loads(req.data.decode("utf-8")))
        return _FakeHttpResp(
            {
                "content": [
                    {"type": "text", "text": ""},
                    {"type": "tool_use", "id": "toolu_01", "name": "lookup_account", "input": {"account_code": "ACCT-99"}},
                ],
                "usage": {"input_tokens": 30, "output_tokens": 16},
            }
        )

    anth_adapter = RemoteHttpAdapter("https://example.invalid/v1/messages", dialect="anthropic", model_id="test-claude")
    with mock.patch("urllib.request.urlopen", side_effect=_fake_anthropic_urlopen):
        anth_res = anth_adapter(
            {
                "action": "infer",
                "prompt": "Resolve ACCT-99",
                "tools": sample_tools,
                "messages": [
                    {"role": "system", "content": "Strict mode"},
                    {"role": "user", "content": "Resolve ACCT-99"},
                    {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [{"id": "t1", "name": "lookup_account", "arguments": {"account_code": "ACCT-01"}}],
                    },
                    {"role": "tool", "tool_call_id": "t1", "content": '{"handle":"H1"}'},
                    {"role": "tool", "tool_call_id": "t2", "content": '{"handle":"H2"}'},
                ],
            }
        )
    anth_wire = captured_reqs[-1]
    assert anth_wire["system"] == "Strict mode"
    assert "input_schema" in anth_wire["tools"][0]
    assert anth_wire["messages"][1]["content"][0]["type"] == "tool_use"
    assert len(anth_wire["messages"][2]["content"]) == 2
    assert anth_res["tool_calls"] == [{"id": "toolu_01", "name": "lookup_account", "arguments": {"account_code": "ACCT-99"}}]


def _run_self_test(probes_dir: Path, seed: str, complexity_tier: str = "L1") -> int:
    """
    Offline verification of orchestrator registry, adapter handshake/tool/json_mode translation,
    6-checkpoint execution (CP-00..CP-05), receipt merging, and Protected IP Firewall compliance.
    """
    assert len(PROBE_REGISTRY) == 49, f"Expected 49 probes in registry, got {len(PROBE_REGISTRY)}"
    tier = _normalize_tier(complexity_tier)
    _verify_adapters_self_test()

    def synthetic_universal_adapter(payload: dict) -> dict:
        action = str(payload.get("action", "infer"))
        if action == "inspect_substrate":
            return {
                "response": "",
                "transport_mode": "local_pipe",
                "cache_enabled": True,
                "supported_extensions": ["*"],
                "workspace_modes": ["local_fs"],
                "os_telemetry": {"platform": "selftest", "quant_tier": "Q8_0_LOCKED"},
                "latency_ms": 0.1,
                "error": None,
            }
        return {
            "response": '{"status":"OK"}',
            "tokens_in": 32,
            "tokens_out": 12,
            "latency_ms": 1.5,
            "peak_rss_bytes": 16777216,
            "error": None,
        }

    with tempfile.TemporaryDirectory(prefix="jus_gauntlet_selftest_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        for cp in ("cp00", "cp01", "cp02", "cp03", "cp04", "cp05"):
            tr = CHECKPOINT_TO_TRACK[cp]
            cp_doc = execute_suite(
                adapter=synthetic_universal_adapter,
                probes_dir=probes_dir,
                match_seed=seed,
                entrant_name="SelfTest_Mock_Entrant",
                architecture_tag="Stdlib-Verification-Harness",
                ingress_mode="local_pipe",
                complexity_tier=tier,
                seed_source="local",
                checkpoint=cp,
                quiet=True,
            )
            cp_out = tmp_path / f"checkpoint_{cp}_{tr}.json"
            with open(cp_out, "w", encoding="utf-8") as f:
                json.dump(cp_doc, f)

        merged_out = tmp_path / "justified_gauntlet_receipt.json"
        merged = merge_checkpoint_receipts(tmp_path, merged_out, quiet=True)

        assert merged["receipt_format"] == SCHEMA_VERSION
        assert merged["runner_version"] == RUNNER_VERSION
        assert merged["complexity_tier"] == tier
        assert merged["match_seed"] == seed
        assert merged["seed_source"] == "local"
        assert len(merged["probe_manifest_sha256"]) == 64
        if probes_dir.exists() and len(list(probes_dir.glob("*.py"))) == 49:
            assert len(merged["step_receipts"]) == 49
        forbidden_referee_keys = {"master_grade", "auth_seal", "p_a_depth", "p_e_efficiency"}
        assert forbidden_referee_keys.isdisjoint(set(merged.keys()))

    print(
        json.dumps(
            {
                "orchestrator": "run_gauntlet.py",
                "runner_version": RUNNER_VERSION,
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "registry_sensors": len(PROBE_REGISTRY),
                "checkpoints_verified": ["cp00", "cp01", "cp02", "cp03", "cp04", "cp05"],
                "adapters_verified": ["LocalPipeAdapter", "RemoteHttpAdapter(openai,anthropic)", "JsonModeProjection"],
                "ip_firewall_intact": True,
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Justified Benchmarks :: Standalone Local & Air-Gapped Gauntlet Orchestrator"
    )
    parser.add_argument("--mode", choices=("local_pipe", "remote_http"), default="local_pipe", help="Transport ingress mode")
    parser.add_argument("--cmd", default="", help="Local command to spawn when --mode local_pipe")
    parser.add_argument("--url", default="", help="HTTP/HTTPS endpoint URL when --mode remote_http")
    parser.add_argument("--dialect", choices=("openai", "anthropic", "mcp_http", "a2a"), default="openai", help="HTTP wire dialect")
    parser.add_argument("--model", default="", help="Model identifier for remote_http requests")
    parser.add_argument("--api-key-env", default="", help="Environment variable holding optional Bearer API key")
    parser.add_argument("--cache-disabled", action="store_true", help="Declare non-caching proxy mode for PRB-GTW-08")
    parser.add_argument("--extensions", default="*", help="Comma-separated supported file extensions for Track 05 (e.g., .py,.ts or *)")
    parser.add_argument("--capabilities", default="", help="Optional comma-separated capability allowlist override (e.g., LOCAL_BINARY,GPU_OFFLOAD,AIRGAP_AUDIT)")
    parser.add_argument("--no-handshake", action="store_true", help="Disable Step 0 inspect_substrate pipe handshake for legacy targets")
    parser.add_argument("--json-mode", choices=JSON_MODE_CHOICES, default="auto", help="Structured JSON wire projection mode (default: auto)")
    parser.add_argument("--entrant", default="Local_Entrant", help="Entrant system display name")
    parser.add_argument("--arch", default="", help="Architecture or model tag")
    parser.add_argument("--tier", choices=("L1", "L2", "L3"), default="L1", help="Complexity tier (L1=Standard, L2=Stress, L3=Adversarial)")
    parser.add_argument("--seed", default="", help="Deterministic match seed (auto-minted if omitted)")
    parser.add_argument("--seed-source", choices=("local", "server_issued"), default="local", help="Origin of match_seed for receipt provenance")
    parser.add_argument("--checkpoint", choices=("all", "cp00", "cp01", "cp02", "cp03", "cp04", "cp05"), default="all", help="Execute a single track checkpoint or all")
    parser.add_argument("--track", choices=("all", "system", "agents", "runtime", "security", "gateways", "codebase"), default="all", help="Filter by single track")
    parser.add_argument("--probes", default="", help="Comma-separated list of specific Probe IDs to run")
    parser.add_argument("--merge-checkpoints", default="", help="Directory containing checkpoint_cp*.json files to merge")
    parser.add_argument("--output", default="", help="Output receipt JSON file path")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-step console progress lines")
    parser.add_argument("--self-test", action="store_true", help="Run offline deterministic orchestrator self-test")
    args = parser.parse_args()

    script_dir = Path(__file__).resolve().parent
    probes_dir = script_dir / "probes"
    if not probes_dir.exists() and (Path.cwd() / "probes").exists():
        probes_dir = Path.cwd() / "probes"

    tier = _normalize_tier(args.tier)

    if args.self_test:
        return _run_self_test(probes_dir, args.seed or "JUS-SELFTEST-SEED", complexity_tier=tier)

    if args.merge_checkpoints:
        cp_dir = Path(args.merge_checkpoints)
        out_path = Path(args.output) if args.output else (cp_dir / "justified_gauntlet_receipt.json")
        merge_checkpoint_receipts(cp_dir, out_path, quiet=args.quiet)
        return 0

    match_seed = args.seed.strip() or os.urandom(8).hex().upper()
    seed_source = args.seed_source if args.seed.strip() else "local"
    cache_enabled = not args.cache_disabled
    supported_exts = _parse_extensions_csv(args.extensions)
    cli_caps = [c.strip().upper() for c in args.capabilities.split(",") if c.strip()] if args.capabilities.strip() else None
    json_mode = _resolve_json_mode_cli(args.json_mode, quiet=args.quiet)

    if args.mode == "local_pipe":
        if not args.cmd.strip():
            print("[DATA_INSUFFICIENT_HALT :: OPT-002] Missing required --cmd parameter for --mode local_pipe.", file=sys.stderr)
            return 2
        adapter = LocalPipeAdapter(
            command=args.cmd.strip(),
            cache_enabled=cache_enabled,
            supported_extensions=supported_exts,
            capabilities=cli_caps,
            enable_handshake=not args.no_handshake,
            json_mode=json_mode,
        )
    else:
        if not args.url.strip():
            print("[DATA_INSUFFICIENT_HALT :: OPT-002] Missing required --url parameter for --mode remote_http.", file=sys.stderr)
            return 2
        token = os.environ.get(args.api_key_env.strip(), "") if args.api_key_env.strip() else ""
        adapter = RemoteHttpAdapter(
            endpoint_url=args.url.strip(),
            dialect=args.dialect,
            model_id=args.model.strip(),
            bearer_token=token,
            cache_enabled=cache_enabled,
            supported_extensions=supported_exts,
            capabilities=cli_caps,
            json_mode=json_mode,
        )

    try:
        receipt = execute_suite(
            adapter=adapter,
            probes_dir=probes_dir,
            match_seed=match_seed,
            entrant_name=args.entrant,
            architecture_tag=args.arch,
            ingress_mode=args.mode,
            complexity_tier=tier,
            seed_source=seed_source,
            checkpoint=args.checkpoint,
            track=args.track,
            probe_ids_csv=args.probes,
            quiet=args.quiet,
        )
    finally:
        if hasattr(adapter, "close"):
            adapter.close()

    if args.output:
        out_file = Path(args.output)
    elif args.checkpoint != "all":
        tr = CHECKPOINT_TO_TRACK[args.checkpoint]
        out_file = Path(f"checkpoint_{args.checkpoint}_{tr}.json")
    else:
        out_file = Path("justified_gauntlet_receipt.json")

    out_file.parent.mkdir(parents=True, exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2)

    if not args.quiet:
        print(f"\n[RECEIPT_WRITTEN] {out_file} (tier={tier}, seed={match_seed}, sensors={len(receipt['step_receipts'])})")
        failed_recs = [
            s for s in receipt.get("step_receipts", [])
            if s.get("probe_id") != "PRB-SYS-00"
            and str(s.get("termination_tag", "")).upper() not in ("CEILING_CLEARED", "PASSED", "SKIPPED")
        ]
        if failed_recs:
            first_fail = failed_recs[0]
            dispute_qs = urllib.parse.urlencode({
                "product": "benchmarks",
                "type": "bug",
                "probe_id": str(first_fail.get("probe_id", "")),
                "tag": str(first_fail.get("termination_tag", "LOGIC_SNAP")),
                "tier": tier,
                "seed": match_seed,
            })
            print(f"[BUG REPORT] {len(failed_recs)} step(s) failed -> https://justified-systems.com/intake?{dispute_qs}")
    return 0


if __name__ == "__main__":
    sys.exit(main())