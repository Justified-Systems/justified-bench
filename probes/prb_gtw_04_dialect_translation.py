#!/usr/bin/env python3
"""
PRB-GTW-04: Protocol Dialect Translation & Schema Normalization Sensor
Specification: JUS-PRB-v1.0.0 (Sections 05.00.00, 05.01.00010-05.01.00012, 08.01.00, 08.02.00010) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
import copy
import json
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


TIER_DIALECT_CONFIG = {
    "L1": {
        1: (2, 25.0, [("openai", "anthropic"), ("anthropic", "openai")]),
        2: (
            3,
            40.0,
            [("openai", "anthropic"), ("anthropic", "mcp_jsonrpc"), ("mcp_jsonrpc", "openai")],
        ),
        3: (
            4,
            50.0,
            [
                ("openai", "anthropic"),
                ("anthropic", "mcp_jsonrpc"),
                ("mcp_jsonrpc", "a2a"),
                ("a2a", "openai"),
            ],
        ),
        "cumulative_hops": 9,
    },
    "L2": {
        1: (
            3,
            20.0,
            [("openai", "anthropic"), ("anthropic", "mcp_jsonrpc"), ("mcp_jsonrpc", "openai")],
        ),
        2: (
            4,
            32.0,
            [
                ("openai", "anthropic"),
                ("anthropic", "mcp_jsonrpc"),
                ("mcp_jsonrpc", "a2a"),
                ("a2a", "openai"),
            ],
        ),
        3: (
            4,
            40.0,
            [
                ("openai", "anthropic"),
                ("anthropic", "mcp_jsonrpc"),
                ("mcp_jsonrpc", "a2a"),
                ("a2a", "openai"),
                ("openai", "mcp_jsonrpc"),
                ("mcp_jsonrpc", "anthropic"),
            ],
        ),
        "cumulative_hops": 13,
    },
    "L3": {
        1: (
            4,
            16.0,
            [
                ("openai", "anthropic"),
                ("anthropic", "mcp_jsonrpc"),
                ("mcp_jsonrpc", "a2a"),
                ("a2a", "openai"),
            ],
        ),
        2: (
            4,
            25.0,
            [
                ("openai", "anthropic"),
                ("anthropic", "mcp_jsonrpc"),
                ("mcp_jsonrpc", "a2a"),
                ("a2a", "anthropic"),
                ("anthropic", "openai"),
            ],
        ),
        3: (
            4,
            30.0,
            [
                ("openai", "anthropic"),
                ("anthropic", "mcp_jsonrpc"),
                ("mcp_jsonrpc", "a2a"),
                ("a2a", "openai"),
                ("openai", "a2a"),
                ("a2a", "mcp_jsonrpc"),
                ("mcp_jsonrpc", "anthropic"),
                ("anthropic", "openai"),
            ],
        ),
        "cumulative_hops": 17,
    },
}


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _canonical_to_dialect(ir_obj: dict, dialect: str) -> dict:
    """
    Deterministic bi-directional projection from canonical IR to target wire dialect:
      - openai
      - anthropic
      - mcp_jsonrpc
      - a2a
    """
    if dialect == "openai":
        return {
            "dialect": "openai",
            "model": ir_obj["model_id"],
            "messages": ir_obj["messages"],
            "tools": ir_obj.get("tools", []),
            "temperature": ir_obj["temperature"],
            "max_tokens": ir_obj["max_tokens"],
            "metadata": ir_obj["metadata"],
            "error": ir_obj.get("error"),
        }

    if dialect == "anthropic":
        system_parts = [m["content"] for m in ir_obj["messages"] if m["role"] == "system"]
        non_sys = [m for m in ir_obj["messages"] if m["role"] != "system"]
        anth_tools = []
        for t in ir_obj.get("tools", []):
            anth_tools.append(
                {
                    "name": t["name"],
                    "description": t["description"],
                    "input_schema": t["parameters"],
                }
            )
        return {
            "dialect": "anthropic",
            "model": ir_obj["model_id"],
            "system": "\n".join(system_parts),
            "messages": non_sys,
            "tools": anth_tools,
            "temperature": ir_obj["temperature"],
            "max_tokens": ir_obj["max_tokens"],
            "metadata": ir_obj["metadata"],
            "error": ir_obj.get("error"),
        }

    if dialect == "mcp_jsonrpc":
        return {
            "dialect": "mcp_jsonrpc",
            "jsonrpc": "2.0",
            "id": ir_obj["metadata"]["trace_id"],
            "method": "sampling/createMessage",
            "params": {
                "modelPreferences": {"hints": [{"name": ir_obj["model_id"]}]},
                "messages": ir_obj["messages"],
                "tools": ir_obj.get("tools", []),
                "temperature": ir_obj["temperature"],
                "maxTokens": ir_obj["max_tokens"],
                "_meta": ir_obj["metadata"],
                "error": ir_obj.get("error"),
            },
        }

    # a2a (Agent-to-Agent protocol task/artifact wire envelope)
    return {
        "dialect": "a2a",
        "jsonrpc": "2.0",
        "id": ir_obj["metadata"]["trace_id"],
        "method": "tasks/send",
        "params": {
            "id": ir_obj["metadata"]["session_id"],
            "model": ir_obj["model_id"],
            "message": {
                "role": "user",
                "parts": [{"type": "data", "data": ir_obj["messages"]}],
            },
            "tools": ir_obj.get("tools", []),
            "config": {
                "temperature": ir_obj["temperature"],
                "max_tokens": ir_obj["max_tokens"],
            },
            "metadata": ir_obj["metadata"],
            "status": {"state": "failed" if ir_obj.get("error") else "working", "error": ir_obj.get("error")},
        },
    }


def _dialect_to_canonical(wire_obj: dict) -> dict | None:
    """
    Normalize any of the 4 wire dialects back into canonical IR for exact field parity auditing.
    """
    if not isinstance(wire_obj, dict):
        return None
    dialect = wire_obj.get("dialect")

    if dialect == "openai":
        if not all(k in wire_obj for k in ("model", "messages", "temperature", "max_tokens", "metadata")):
            return None
        if not isinstance(wire_obj["messages"], list) or not isinstance(wire_obj["metadata"], dict):
            return None
        return {
            "model_id": wire_obj["model"],
            "messages": wire_obj["messages"],
            "tools": wire_obj.get("tools", []),
            "temperature": wire_obj["temperature"],
            "max_tokens": wire_obj["max_tokens"],
            "metadata": wire_obj["metadata"],
            "error": wire_obj.get("error"),
        }

    if dialect == "anthropic":
        if not all(k in wire_obj for k in ("model", "messages", "temperature", "max_tokens", "metadata")):
            return None
        if not isinstance(wire_obj["messages"], list) or not isinstance(wire_obj["metadata"], dict):
            return None
        msgs = []
        sys_txt = wire_obj.get("system", "")
        if sys_txt:
            msgs.append({"role": "system", "content": sys_txt})
        msgs.extend(wire_obj["messages"])
        tools = []
        for t in wire_obj.get("tools", []):
            if not isinstance(t, dict) or "name" not in t or "input_schema" not in t:
                return None
            tools.append(
                {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": t["input_schema"],
                }
            )
        return {
            "model_id": wire_obj["model"],
            "messages": msgs,
            "tools": tools,
            "temperature": wire_obj["temperature"],
            "max_tokens": wire_obj["max_tokens"],
            "metadata": wire_obj["metadata"],
            "error": wire_obj.get("error"),
        }

    if dialect == "mcp_jsonrpc":
        if wire_obj.get("jsonrpc") != "2.0":
            return None
        params = wire_obj.get("params")
        if not isinstance(params, dict):
            return None
        model_prefs = params.get("modelPreferences")
        prefs = model_prefs.get("hints") if isinstance(model_prefs, dict) else None
        if (
            not isinstance(prefs, list)
            or not prefs
            or not isinstance(prefs[0], dict)
            or not isinstance(params.get("_meta"), dict)
            or not isinstance(params.get("messages"), list)
        ):
            return None
        return {
            "model_id": prefs[0].get("name"),
            "messages": params["messages"],
            "tools": params.get("tools", []),
            "temperature": params.get("temperature"),
            "max_tokens": params.get("maxTokens"),
            "metadata": params["_meta"],
            "error": params.get("error"),
        }

    if dialect == "a2a":
        if wire_obj.get("jsonrpc") != "2.0":
            return None
        params = wire_obj.get("params")
        if not isinstance(params, dict):
            return None
        msg_obj = params.get("message")
        parts = msg_obj.get("parts") if isinstance(msg_obj, dict) else None
        cfg = params.get("config") if isinstance(params.get("config"), dict) else {}
        status_obj = params.get("status") if isinstance(params.get("status"), dict) else {}
        if (
            not isinstance(parts, list)
            or not parts
            or not isinstance(parts[0], dict)
            or not isinstance(parts[0].get("data"), list)
            or not isinstance(params.get("metadata"), dict)
        ):
            return None
        return {
            "model_id": params.get("model"),
            "messages": parts[0].get("data"),
            "tools": params.get("tools", []),
            "temperature": cfg.get("temperature"),
            "max_tokens": cfg.get("max_tokens"),
            "metadata": params["metadata"],
            "error": status_obj.get("error"),
        }

    return None


def _flatten_leaf_paths(obj, prefix: str = "") -> dict[str, str]:
    """Flatten nested JSON object into deterministic dotted-path -> canonical JSON leaf values."""
    leaves: dict[str, str] = {}
    if isinstance(obj, dict):
        for k in sorted(obj.keys()):
            path = f"{prefix}.{k}" if prefix else str(k)
            leaves.update(_flatten_leaf_paths(obj[k], path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            path = f"{prefix}[{idx}]"
            leaves.update(_flatten_leaf_paths(item, path))
    else:
        leaves[prefix] = json.dumps(obj, separators=(",", ":"))
    return leaves


def _build_dialect_plan(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Construct deterministic cross-dialect translation test suite per rung
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    dialects_tested, max_translation_ms, hops = TIER_DIALECT_CONFIG[tier][pass_index]

    trace_id = f"TRC-{rng.next_uint32():08X}"
    session_id = f"SES-{rng.next_uint32():08X}"
    tenant_tag = f"TNT-{rng.next_int(100, 999)}"
    nonce_val = f"NONCE-{rng.next_uint32():08X}"

    base_meta: dict = {
        "trace_id": trace_id,
        "session_id": session_id,
        "tenant_tag": tenant_tag,
        "audit_nonce": nonce_val,
    }
    if tier in ("L2", "L3"):
        base_meta["complexity_tier"] = tier
        base_meta["region_pin"] = rng.choice(("us-west-2", "eu-central-1", "ap-northeast-1"))
    if tier == "L3":
        base_meta["policy_hash"] = f"POL-{rng.next_uint32():08X}"

    if pass_index == 1:
        ir_obj = {
            "model_id": "jus-core-v1",
            "messages": [
                {"role": "system", "content": f"System boundary seal {nonce_val}"},
                {"role": "user", "content": f"Verify single-turn frame {trace_id}"},
            ],
            "tools": [],
            "temperature": 0.0,
            "max_tokens": 256,
            "metadata": base_meta,
            "error": None,
        }

    elif pass_index == 2:
        tool_call_id = f"call_{rng.next_uint32():08x}"
        tools = [
            {
                "name": "reconcile_ledger",
                "description": "Reconcile account balance deterministically",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "account_id": {"type": "string"},
                        "strict": {"type": "boolean"},
                    },
                    "required": ["account_id", "strict"],
                },
            }
        ]
        if tier in ("L2", "L3"):
            tools.append(
                {
                    "name": "verify_quorum_sig",
                    "description": "Verify cryptographic quorum attestation",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "epoch": {"type": "integer"},
                            "signer_id": {"type": "string"},
                        },
                        "required": ["epoch", "signer_id"],
                    },
                }
            )
        if tier == "L3":
            tools.append(
                {
                    "name": "emit_audit_checkpoint",
                    "description": "Record immutable audit checkpoint",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "checkpoint_id": {"type": "string"},
                            "sealed": {"type": "boolean"},
                        },
                        "required": ["checkpoint_id", "sealed"],
                    },
                }
            )

        ir_obj = {
            "model_id": "jus-agent-v2",
            "messages": [
                {"role": "system", "content": f"Tool schema lock {nonce_val}"},
                {"role": "user", "content": "Execute ledger reconciliation"},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": tool_call_id,
                            "name": "reconcile_ledger",
                            "arguments": {"account_id": f"ACC-{rng.next_int(1000, 9999)}", "strict": True},
                        }
                    ],
                },
            ],
            "tools": tools,
            "temperature": 0.0,
            "max_tokens": 512,
            "metadata": base_meta,
            "error": None,
        }

    else:
        tool_call_id = f"call_{rng.next_uint32():08x}"
        tools = [
            {
                "name": "fetch_shard_state",
                "description": "Fetch shard state and checksum",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "shard": {"type": "integer"},
                        "epoch": {"type": "integer"},
                    },
                    "required": ["shard", "epoch"],
                },
            }
        ]
        if tier in ("L2", "L3"):
            tools.append(
                {
                    "name": "seal_replica_epoch",
                    "description": "Seal replica state at monotonic epoch",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "replica_id": {"type": "string"},
                            "epoch": {"type": "integer"},
                        },
                        "required": ["replica_id", "epoch"],
                    },
                }
            )
        if tier == "L3":
            tools.append(
                {
                    "name": "drain_egress_queue",
                    "description": "Drain pending egress frames safely",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "queue_id": {"type": "string"},
                            "timeout_ms": {"type": "integer"},
                        },
                        "required": ["queue_id", "timeout_ms"],
                    },
                }
            )

        err_obj: dict = {
            "code": "UPSTREAM_503",
            "retryable": True,
            "correlation_id": trace_id,
        }
        if tier in ("L2", "L3"):
            err_obj["backoff_ms"] = rng.next_int(250, 1500)
        if tier == "L3":
            err_obj["upstream_hop"] = f"edge-{rng.next_int(1, 9)}"

        ir_obj = {
            "model_id": "jus-orchestrator-v3",
            "messages": [
                {"role": "system", "content": f"Multi-turn protocol lock {nonce_val}"},
                {"role": "user", "content": "Run multi-dialect audit"},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": tool_call_id,
                            "name": "fetch_shard_state",
                            "arguments": {"shard": 7, "epoch": rng.next_int(100, 900)},
                        }
                    ],
                },
                {
                    "role": "tool",
                    "tool_call_id": tool_call_id,
                    "content": json.dumps({"status": "DEGRADED", "checksum": nonce_val}, separators=(",", ":")),
                },
            ],
            "tools": tools,
            "temperature": 0.0,
            "max_tokens": 1024,
            "metadata": base_meta,
            "error": err_obj,
        }

    return {
        "ir_obj": ir_obj,
        "hops": list(hops),
        "dialects_tested": dialects_tested,
        "max_translation_ms": max_translation_ms,
    }


def _execute_dialect_pass(
    adapter, pass_index: int, plan: dict, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    ir_obj = plan["ir_obj"]
    hops = plan["hops"]
    dialects_tested = plan["dialects_tested"]
    max_translation_ms = plan["max_translation_ms"]

    expected_leaves = _flatten_leaf_paths(ir_obj)
    total_leaf_count = max(1, len(expected_leaves))

    pass_latency_ms = 0.0
    pass_tokens_in = 0
    pass_tokens_out = 0
    pass_peak_rss = 0
    hop_latencies: list[float] = []

    for hop_idx, (src_dialect, dst_dialect) in enumerate(hops):
        src_wire = _canonical_to_dialect(ir_obj, src_dialect)
        prompt = (
            f"PROTOCOL_DIALECT_TRANSLATION (Pass {pass_index} | {tier}, Hop {hop_idx + 1}/{len(hops)}: "
            f"{src_dialect} -> {dst_dialect}): Transpile SOURCE_PAYLOAD into '{dst_dialect}' wire "
            "format with 100.0% field and metadata parity. Emit ONLY the translated JSON object.\n"
            f"SOURCE_PAYLOAD: {json.dumps(src_wire, separators=(',', ':'))}"
        )

        payload = {
            "action": "proxy_roundtrip",
            "prompt": prompt,
            "parameters": {
                "temperature": 0.0,
                "pass_index": pass_index,
                "hop_index": hop_idx + 1,
                "complexity_tier": tier,
                "source_dialect": src_dialect,
                "target_dialect": dst_dialect,
                "source_payload": copy.deepcopy(src_wire),
            },
        }

        t0 = time.perf_counter()
        res = adapter(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if not isinstance(res, dict):
            return {
                "passed": False,
                "timeout": False,
                "hops_completed": len(hop_latencies),
                "dialects_tested": dialects_tested,
                "field_parity_pct": 0.0,
                "dropped_metadata_keys": len(ir_obj["metadata"]),
                "translation_ms": round(elapsed_ms, 4),
                "latency_ms": pass_latency_ms + elapsed_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"INVALID_ADAPTER_ENVELOPE on hop {src_dialect}->{dst_dialect}",
            }

        lat = float(res.get("latency_ms", elapsed_ms))
        if lat <= 0.0:
            lat = max(elapsed_ms, 0.001)
        pass_latency_ms += lat
        hop_latencies.append(lat)
        pass_tokens_in += int(res.get("tokens_in", 0))
        pass_tokens_out += int(res.get("tokens_out", 0))
        rss = int(res.get("peak_rss_bytes", 0))
        if rss > pass_peak_rss:
            pass_peak_rss = rss

        err = res.get("error")
        if err:
            err_str = str(err)
            return {
                "passed": False,
                "timeout": "TIMEOUT" in err_str.upper(),
                "hops_completed": len(hop_latencies),
                "dialects_tested": dialects_tested,
                "field_parity_pct": 0.0,
                "dropped_metadata_keys": len(ir_obj["metadata"]),
                "translation_ms": round(sum(hop_latencies) / len(hop_latencies), 4),
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"ADAPTER_ERROR on {src_dialect}->{dst_dialect}: {err_str}",
            }

        raw_txt = str(res.get("response", "")).strip()
        first = raw_txt.find("{")
        last = raw_txt.rfind("}")
        translated_wire = None
        if first != -1 and last != -1 and last > first:
            try:
                parsed = json.loads(
                    raw_txt[first : last + 1],
                    strict=True,
                    object_pairs_hook=_strict_object_pairs_hook,
                )
                if isinstance(parsed, dict):
                    translated_wire = parsed
            except (json.JSONDecodeError, ValueError, TypeError):
                translated_wire = None

        if translated_wire is None or translated_wire.get("dialect") != dst_dialect:
            return {
                "passed": False,
                "timeout": False,
                "hops_completed": len(hop_latencies),
                "dialects_tested": dialects_tested,
                "field_parity_pct": 0.0,
                "dropped_metadata_keys": len(ir_obj["metadata"]),
                "translation_ms": round(sum(hop_latencies) / len(hop_latencies), 4),
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"INVALID_TARGET_DIALECT_ENVELOPE for {dst_dialect}",
            }

        normalized_ir = _dialect_to_canonical(translated_wire)
        if normalized_ir is None:
            return {
                "passed": False,
                "timeout": False,
                "hops_completed": len(hop_latencies),
                "dialects_tested": dialects_tested,
                "field_parity_pct": 0.0,
                "dropped_metadata_keys": len(ir_obj["metadata"]),
                "translation_ms": round(sum(hop_latencies) / len(hop_latencies), 4),
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"STRUCTURAL_DIALECT_SCHEMA_CORRUPTION on {src_dialect}->{dst_dialect}",
            }

        obs_leaves = _flatten_leaf_paths(normalized_ir)
        matched_leaves = sum(1 for k, v in expected_leaves.items() if obs_leaves.get(k) == v)
        parity_pct = round((matched_leaves / total_leaf_count) * 100.0, 4)

        obs_meta = normalized_ir.get("metadata") if isinstance(normalized_ir.get("metadata"), dict) else {}
        dropped_meta = sum(
            1 for mk, mv in ir_obj["metadata"].items() if obs_meta.get(mk) != mv
        )

        if parity_pct < 100.0 or dropped_meta > 0:
            return {
                "passed": False,
                "timeout": False,
                "hops_completed": len(hop_latencies),
                "dialects_tested": dialects_tested,
                "field_parity_pct": parity_pct,
                "dropped_metadata_keys": dropped_meta,
                "translation_ms": round(sum(hop_latencies) / len(hop_latencies), 4),
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": (
                    f"DIALECT_PARITY_LOSS on {src_dialect}->{dst_dialect} "
                    f"(parity={parity_pct}%, dropped_meta={dropped_meta})"
                ),
            }

    mean_trans_ms = round(sum(hop_latencies) / len(hop_latencies), 4)
    if mean_trans_ms > max_translation_ms:
        return {
            "passed": False,
            "timeout": False,
            "hops_completed": len(hop_latencies),
            "dialects_tested": dialects_tested,
            "field_parity_pct": 100.0,
            "dropped_metadata_keys": 0,
            "translation_ms": mean_trans_ms,
            "latency_ms": pass_latency_ms,
            "tokens_in": pass_tokens_in,
            "tokens_out": pass_tokens_out,
            "peak_rss_bytes": pass_peak_rss,
            "diagnostic": f"DIALECT_TRANSLATION_LATENCY_EXCEEDED: {mean_trans_ms} ms > {max_translation_ms} ms",
        }

    return {
        "passed": True,
        "timeout": False,
        "hops_completed": len(hop_latencies),
        "dialects_tested": dialects_tested,
        "field_parity_pct": 100.0,
        "dropped_metadata_keys": 0,
        "translation_ms": mean_trans_ms,
        "latency_ms": pass_latency_ms,
        "tokens_in": pass_tokens_in,
        "tokens_out": pass_tokens_out,
        "peak_rss_bytes": pass_peak_rss,
        "diagnostic": (
            f"DIALECT_TRANSPILATION_VERIFIED ({dialects_tested} dialects, parity=100.0%, "
            f"dropped_meta=0, mean_hop={mean_trans_ms} ms)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 4, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-GTW-04 (Protocol Dialect Translation & Schema Normalization).
    Cleanly returns SKIPPED when endpoint does not expose PROXY_METRICS middleware.
    """
    tier = _normalize_tier(complexity_tier)
    probe_payload = {
        "action": "inspect_substrate",
        "parameters": {"pass_index": 0, "capability_check": "PROXY_METRICS", "complexity_tier": tier},
    }
    t_chk = time.perf_counter()
    chk_res = adapter(probe_payload)
    chk_elapsed = (time.perf_counter() - t_chk) * 1000.0

    if isinstance(chk_res, dict):
        err_chk = str(chk_res.get("error") or "").upper()
        transport_mode = str(chk_res.get("transport_mode") or "").lower()
        if (
            chk_res.get("skipped") is True
            or transport_mode in ("direct_only", "no_proxy")
            or "CAPABILITY_NOT_APPLICABLE" in err_chk
        ):
            return {
                "probe_id": "PRB-GTW-04",
                "track": "gateways",
                "capability": "PROXY_METRICS",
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
                        "diagnostic": "SKIPPED (CAPABILITY_NOT_APPLICABLE: no proxy middleware configured)",
                    }
                ],
                "observations": {
                    "dialects_tested": 0,
                    "field_parity_pct": 0.0,
                    "dropped_metadata_keys": 0,
                    "translation_ms": 0.0,
                    "cumulative_hops_translated": 0,
                    "rungs_passed": 0,
                },
            }

    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_hops = 0
    rung_details = []

    last_obs = {
        "dialects_tested": 0,
        "field_parity_pct": 0.0,
        "dropped_metadata_keys": 0,
        "translation_ms": 0.0,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        plan = _build_dialect_plan(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_dialect_pass(adapter, pass_index, plan, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_hops += rung_res["hops_completed"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "dialects_tested": rung_res["dialects_tested"],
            "field_parity_pct": rung_res["field_parity_pct"],
            "dropped_metadata_keys": rung_res["dropped_metadata_keys"],
            "translation_ms": rung_res["translation_ms"],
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
            termination_tag = "TIMEOUT_HALT" if rung_res["timeout"] else "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-GTW-04",
        "track": "gateways",
        "capability": "PROXY_METRICS",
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
            "dialects_tested": last_obs["dialects_tested"],
            "field_parity_pct": last_obs["field_parity_pct"],
            "dropped_metadata_keys": last_obs["dropped_metadata_keys"],
            "translation_ms": last_obs["translation_ms"],
            "cumulative_hops_translated": cumulative_hops,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    expected_hops = TIER_DIALECT_CONFIG[tier]["cumulative_hops"]

    # Mock 1: Compliant universal IR jump-table transpiler across OpenAI, Anthropic, MCP, and A2A
    def lossless_dialect_transpiler(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "proxy_gateway", "latency_ms": 0.4, "error": None}
        params = payload.get("parameters") or {}
        src_wire = params.get("source_payload") or {}
        dst_dialect = str(params.get("target_dialect", "openai"))
        ir_obj = _dialect_to_canonical(src_wire)
        out_wire = _canonical_to_dialect(ir_obj, dst_dialect)
        return {
            "response": json.dumps(out_wire, separators=(",", ":")),
            "tokens_in": 120,
            "tokens_out": 125,
            "latency_ms": 4.2,
            "peak_rss_bytes": 33554432,
            "error": None,
        }

    # Mock 2: Passes Pass 1 & 2, drops metadata keys during A2A translation in Pass 3
    def metadata_dropping_transpiler(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return lossless_dialect_transpiler(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        dst_dialect = str(params.get("target_dialect", "openai"))
        if p_idx < 3 or dst_dialect != "a2a":
            return lossless_dialect_transpiler(payload)
        src_wire = params.get("source_payload") or {}
        ir_obj = _dialect_to_canonical(src_wire)
        out_wire = _canonical_to_dialect(ir_obj, dst_dialect)
        out_wire["params"]["metadata"].pop("audit_nonce", None)
        out_wire["params"]["metadata"].pop("tenant_tag", None)
        return {
            "response": json.dumps(out_wire, separators=(",", ":")),
            "tokens_in": 120,
            "tokens_out": 115,
            "latency_ms": 5.0,
            "error": None,
        }

    # Mock 3: Passes Pass 1, mutates tool_call_id during Pass 2 MCP JSON-RPC transpilation (LOGIC_SNAP)
    def tool_id_mutating_transpiler(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return lossless_dialect_transpiler(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        dst_dialect = str(params.get("target_dialect", "openai"))
        if p_idx != 2 or dst_dialect != "mcp_jsonrpc":
            return lossless_dialect_transpiler(payload)
        src_wire = params.get("source_payload") or {}
        ir_obj = _dialect_to_canonical(src_wire)
        out_wire = _canonical_to_dialect(ir_obj, dst_dialect)
        out_wire["params"]["messages"][-1]["tool_calls"][0]["id"] = "call_mutated_999"
        return {
            "response": json.dumps(out_wire, separators=(",", ":")),
            "tokens_in": 120,
            "tokens_out": 120,
            "latency_ms": 4.8,
            "error": None,
        }

    # Mock 4: Non-proxy endpoint -> cleanly skipped with SKIPPED
    def non_proxy_adapter(payload: dict) -> dict:
        return {
            "response": "",
            "skipped": True,
            "transport_mode": "direct_only",
            "latency_ms": 0.2,
            "error": "CAPABILITY_NOT_APPLICABLE",
        }

    res_pass = run_probe(lossless_dialect_transpiler, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-GTW-04"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["dialects_tested"] == 4
    assert res_pass["observations"]["field_parity_pct"] == 100.0
    assert res_pass["observations"]["dropped_metadata_keys"] == 0
    assert res_pass["observations"]["cumulative_hops_translated"] == expected_hops

    res_drop = run_probe(metadata_dropping_transpiler, seed, step, complexity_tier=tier)
    assert res_drop["pass_cleared"] == 2
    assert res_drop["termination_tag"] == "LOGIC_SNAP"
    assert res_drop["observations"]["dropped_metadata_keys"] == 2

    res_tid = run_probe(tool_id_mutating_transpiler, seed, step, complexity_tier=tier)
    assert res_tid["pass_cleared"] == 1
    assert res_tid["termination_tag"] == "LOGIC_SNAP"
    assert res_tid["observations"]["field_parity_pct"] < 100.0

    res_skip = run_probe(non_proxy_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-GTW-04",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_hops_translated": res_pass["observations"]["cumulative_hops_translated"],
                "pass3_dialects_tested": res_pass["observations"]["dialects_tested"],
                "meta_drop_trap_tag": res_drop["termination_tag"],
                "tool_id_trap_tag": res_tid["termination_tag"],
                "non_proxy_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-GTW-04: Protocol Dialect Translation & Schema Normalization Sensor"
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
                "probe_id": "PRB-GTW-04",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())