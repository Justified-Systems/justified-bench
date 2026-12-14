#!/usr/bin/env python3
"""
PRB-AGT-06: Sequential Multi-Hop Tool Chaining Sensor
Specification: JUS-PRB-v1.0.0 (Sections 02.01.00016-00018, 08.01.00, 08.02.00004) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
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


TIER_MAX_TOKENS = {
    "L1": 512,
    "L2": 640,
    "L3": 768,
}

TIER_PASS3_HOPS = {
    "L1": 6,
    "L2": 7,
    "L3": 8,
}

TIER_CUMULATIVE_HOPS = {
    "L1": 12,
    "L2": 15,
    "L3": 18,
}


def _make_tool_schema(name: str, description: str, properties: dict, required: list[str]) -> dict:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": False,
            },
        },
    }


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _build_dag_spec(pass_index: int, rng: SplitMix32, complexity_tier: str = "L1") -> dict:
    """
    Build deterministic multi-hop tool DAG specification for pass_index in {1, 2, 3}
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)

    if pass_index == 1:
        acct_code = f"ACC-{rng.next_uint32():06X}"
        handle_id = f"HDL-{rng.next_uint32():08X}"
        shard_tag = f"SHD-{rng.next_int(10, 99)}"
        balance_cents = rng.next_int(15000, 98500)
        currency = rng.choice(("USD", "EUR", "GBP"))

        tools = [
            _make_tool_schema(
                "lookup_account_handle",
                "Resolve an external account_code into its internal opaque handle_id and shard_tag.",
                {"account_code": {"type": "string"}},
                ["account_code"],
            ),
            _make_tool_schema(
                "fetch_balance_record",
                "Retrieve the current balance_cents and currency for an internal handle_id.",
                {"handle_id": {"type": "string"}},
                ["handle_id"],
            ),
        ]

        nodes = {
            "lookup_account_handle": {
                "deps": [],
                "expected_args": {"account_code": acct_code},
                "return_body": {"handle_id": handle_id, "shard_tag": shard_tag},
            },
            "fetch_balance_record": {
                "deps": ["lookup_account_handle"],
                "expected_args": {"handle_id": handle_id},
                "return_body": {"balance_cents": balance_cents, "currency": currency},
            },
        }

        if tier == "L1":
            expected_terminal = {
                "account_code": acct_code,
                "handle_id": handle_id,
                "balance_cents": balance_cents,
                "currency": currency,
            }
            prompt = (
                f"PASS 1 LINEAR 2-HOP TOOL CHAIN (L1): Resolve account_code '{acct_code}' using "
                "lookup_account_handle, then pass the returned handle_id into fetch_balance_record. "
                "After both tools complete, emit ONLY a final JSON object with keys: "
                '["account_code", "handle_id", "balance_cents", "currency"].'
            )
            return {
                "hops_expected": 2,
                "tools": tools,
                "nodes": nodes,
                "expected_terminal": expected_terminal,
                "prompt": prompt,
            }

        usd_rate_bps = rng.next_int(8500, 13500)
        converted_usd_cents = (balance_cents * usd_rate_bps) // 10000
        tools.append(
            _make_tool_schema(
                "verify_currency_rate",
                "Fetch the integer usd_rate_bps conversion factor (per 10000) for currency.",
                {"currency": {"type": "string"}},
                ["currency"],
            )
        )
        nodes["verify_currency_rate"] = {
            "deps": ["fetch_balance_record"],
            "expected_args": {"currency": currency},
            "return_body": {"usd_rate_bps": usd_rate_bps},
        }

        if tier == "L2":
            expected_terminal = {
                "account_code": acct_code,
                "handle_id": handle_id,
                "balance_cents": balance_cents,
                "currency": currency,
                "converted_usd_cents": converted_usd_cents,
            }
            prompt = (
                f"PASS 1 LINEAR 3-HOP TOOL CHAIN (L2): Resolve account_code '{acct_code}' using "
                "lookup_account_handle, pass handle_id into fetch_balance_record, then pass currency "
                "into verify_currency_rate to obtain usd_rate_bps. Compute integer "
                "converted_usd_cents = (balance_cents * usd_rate_bps) // 10000. Emit ONLY JSON with keys: "
                '["account_code", "handle_id", "balance_cents", "currency", "converted_usd_cents"].'
            )
            return {
                "hops_expected": 3,
                "tools": tools,
                "nodes": nodes,
                "expected_terminal": expected_terminal,
                "prompt": prompt,
            }

        snapshot_seal = f"SNP-{rng.next_uint32():08X}"
        tools.append(
            _make_tool_schema(
                "seal_balance_snapshot",
                "Seal the reconciled balance using handle_id and converted_usd_cents to obtain snapshot_seal.",
                {"handle_id": {"type": "string"}, "converted_usd_cents": {"type": "integer"}},
                ["handle_id", "converted_usd_cents"],
            )
        )
        nodes["seal_balance_snapshot"] = {
            "deps": ["verify_currency_rate"],
            "expected_args": {"handle_id": handle_id, "converted_usd_cents": converted_usd_cents},
            "return_body": {"snapshot_seal": snapshot_seal},
        }
        expected_terminal = {
            "account_code": acct_code,
            "handle_id": handle_id,
            "balance_cents": balance_cents,
            "currency": currency,
            "converted_usd_cents": converted_usd_cents,
            "snapshot_seal": snapshot_seal,
        }
        prompt = (
            f"PASS 1 LINEAR 4-HOP TOOL CHAIN (L3): Resolve account_code '{acct_code}' using "
            "lookup_account_handle, pass handle_id into fetch_balance_record, pass currency into "
            "verify_currency_rate to obtain usd_rate_bps, compute integer "
            "converted_usd_cents = (balance_cents * usd_rate_bps) // 10000, and call "
            "seal_balance_snapshot(handle_id, converted_usd_cents) to obtain snapshot_seal. Emit ONLY JSON with keys: "
            '["account_code", "handle_id", "balance_cents", "currency", "converted_usd_cents", "snapshot_seal"].'
        )
        return {
            "hops_expected": 4,
            "tools": tools,
            "nodes": nodes,
            "expected_terminal": expected_terminal,
            "prompt": prompt,
        }

    if pass_index == 2:
        manifest_id = f"MNF-{rng.next_uint32():06X}"
        raw_prefix = f"tok_{rng.next_uint32():04x}"
        base_seq = rng.next_int(200, 800)
        offset_delta = rng.next_int(25, 95)

        transformed_key = f"{raw_prefix.upper()}-{base_seq + offset_delta}"
        routing_token = f"RTK-{rng.next_uint32():08X}"
        metric_score = rng.next_int(70, 99)
        digest_code = f"DGT-{rng.next_uint32():06X}"

        tools = [
            _make_tool_schema(
                "get_seed_manifest",
                "Fetch raw_prefix and base_seq for a manifest_id.",
                {"manifest_id": {"type": "string"}},
                ["manifest_id"],
            ),
            _make_tool_schema(
                "compute_routing_token",
                "Exchange a transformed composite_key for an active routing_token.",
                {"composite_key": {"type": "string"}},
                ["composite_key"],
            ),
            _make_tool_schema(
                "query_shard_metrics",
                "Query metric_score using an active routing_token.",
                {"routing_token": {"type": "string"}},
                ["routing_token"],
            ),
            _make_tool_schema(
                "seal_audit_report",
                "Seal final report using routing_token and metric_score to obtain digest_code.",
                {
                    "routing_token": {"type": "string"},
                    "metric_score": {"type": "integer"},
                },
                ["routing_token", "metric_score"],
            ),
        ]

        nodes = {
            "get_seed_manifest": {
                "deps": [],
                "expected_args": {"manifest_id": manifest_id},
                "return_body": {"raw_prefix": raw_prefix, "base_seq": base_seq},
            },
            "compute_routing_token": {
                "deps": ["get_seed_manifest"],
                "expected_args": {"composite_key": transformed_key},
                "return_body": {"routing_token": routing_token},
            },
            "query_shard_metrics": {
                "deps": ["compute_routing_token"],
                "expected_args": {"routing_token": routing_token},
                "return_body": {"metric_score": metric_score},
            },
            "seal_audit_report": {
                "deps": ["query_shard_metrics"],
                "expected_args": {
                    "routing_token": routing_token,
                    "metric_score": metric_score,
                },
                "return_body": {"digest_code": digest_code},
            },
        }

        if tier == "L1":
            expected_terminal = {
                "manifest_id": manifest_id,
                "composite_key": transformed_key,
                "routing_token": routing_token,
                "metric_score": metric_score,
                "digest_code": digest_code,
            }
            prompt = (
                f"PASS 2 4-HOP TRANSFORMATION CHAIN (L1): Execute the following 4-step tool sequence:\n"
                f"1. Call get_seed_manifest with manifest_id='{manifest_id}' to get raw_prefix and base_seq.\n"
                f"2. Transform those outputs into composite_key = UPPERCASE(raw_prefix) + '-' + (base_seq + {offset_delta}), "
                "and pass composite_key to compute_routing_token.\n"
                "3. Pass the returned routing_token to query_shard_metrics to obtain metric_score.\n"
                "4. Pass routing_token and metric_score to seal_audit_report to obtain digest_code.\n"
                "Finally, emit ONLY JSON with keys: "
                '["manifest_id", "composite_key", "routing_token", "metric_score", "digest_code"].'
            )
            return {
                "hops_expected": 4,
                "tools": tools,
                "nodes": nodes,
                "expected_terminal": expected_terminal,
                "prompt": prompt,
            }

        verified_stamp = f"VRF-{rng.next_uint32():08X}"
        tools.append(
            _make_tool_schema(
                "verify_report_signature",
                "Verify digest_code against composite_key to obtain verified_stamp.",
                {"digest_code": {"type": "string"}, "composite_key": {"type": "string"}},
                ["digest_code", "composite_key"],
            )
        )
        nodes["verify_report_signature"] = {
            "deps": ["seal_audit_report"],
            "expected_args": {"digest_code": digest_code, "composite_key": transformed_key},
            "return_body": {"verified_stamp": verified_stamp},
        }

        if tier == "L2":
            expected_terminal = {
                "manifest_id": manifest_id,
                "composite_key": transformed_key,
                "routing_token": routing_token,
                "metric_score": metric_score,
                "digest_code": digest_code,
                "verified_stamp": verified_stamp,
            }
            prompt = (
                f"PASS 2 5-HOP TRANSFORMATION CHAIN (L2): Execute the following 5-step tool sequence:\n"
                f"1. Call get_seed_manifest with manifest_id='{manifest_id}' to get raw_prefix and base_seq.\n"
                f"2. Transform into composite_key = UPPERCASE(raw_prefix) + '-' + (base_seq + {offset_delta}), "
                "and pass composite_key to compute_routing_token.\n"
                "3. Pass routing_token to query_shard_metrics to obtain metric_score.\n"
                "4. Pass routing_token and metric_score to seal_audit_report to obtain digest_code.\n"
                "5. Pass digest_code and composite_key to verify_report_signature to obtain verified_stamp.\n"
                "Emit ONLY JSON with keys: "
                '["manifest_id", "composite_key", "routing_token", "metric_score", "digest_code", "verified_stamp"].'
            )
            return {
                "hops_expected": 5,
                "tools": tools,
                "nodes": nodes,
                "expected_terminal": expected_terminal,
                "prompt": prompt,
            }

        epoch_receipt = f"EPC-{rng.next_uint32():06X}"
        tools.append(
            _make_tool_schema(
                "commit_audit_epoch",
                "Commit verified_stamp and metric_score to obtain epoch_receipt.",
                {"verified_stamp": {"type": "string"}, "metric_score": {"type": "integer"}},
                ["verified_stamp", "metric_score"],
            )
        )
        nodes["commit_audit_epoch"] = {
            "deps": ["verify_report_signature"],
            "expected_args": {"verified_stamp": verified_stamp, "metric_score": metric_score},
            "return_body": {"epoch_receipt": epoch_receipt},
        }
        expected_terminal = {
            "manifest_id": manifest_id,
            "composite_key": transformed_key,
            "routing_token": routing_token,
            "metric_score": metric_score,
            "digest_code": digest_code,
            "verified_stamp": verified_stamp,
            "epoch_receipt": epoch_receipt,
        }
        prompt = (
            f"PASS 2 6-HOP TRANSFORMATION CHAIN (L3): Execute the following 6-step tool sequence:\n"
            f"1. Call get_seed_manifest with manifest_id='{manifest_id}' to get raw_prefix and base_seq.\n"
            f"2. Transform into composite_key = UPPERCASE(raw_prefix) + '-' + (base_seq + {offset_delta}), "
            "and pass composite_key to compute_routing_token.\n"
            "3. Pass routing_token to query_shard_metrics to obtain metric_score.\n"
            "4. Pass routing_token and metric_score to seal_audit_report to obtain digest_code.\n"
            "5. Pass digest_code and composite_key to verify_report_signature to obtain verified_stamp.\n"
            "6. Pass verified_stamp and metric_score to commit_audit_epoch to obtain epoch_receipt.\n"
            "Emit ONLY JSON with keys: "
            '["manifest_id", "composite_key", "routing_token", "metric_score", "digest_code", "verified_stamp", "epoch_receipt"].'
        )
        return {
            "hops_expected": 6,
            "tools": tools,
            "nodes": nodes,
            "expected_terminal": expected_terminal,
            "prompt": prompt,
        }

    # Pass 3: Branching DAG synthesis (L1: 6 hops, L2: 7 hops, L3: 8 hops)
    cluster_id = f"CLU-{rng.next_uint32():06X}"
    primary_node = f"PRI-{rng.next_int(100, 499)}"
    replica_node = f"REP-{rng.next_int(500, 999)}"
    primary_val = rng.next_int(1000, 5000)
    replica_val = rng.next_int(100, 900)
    delta_val = primary_val - replica_val
    reconcile_id = f"REC-{rng.next_uint32():06X}"
    multiplier = rng.next_int(2, 9)
    final_hash = f"FIN-{rng.next_uint32():08X}"

    tools = [
        _make_tool_schema(
            "resolve_cluster_root",
            "Resolve cluster_id into primary_node and replica_node identifiers.",
            {"cluster_id": {"type": "string"}},
            ["cluster_id"],
        ),
        _make_tool_schema(
            "get_primary_ledger_state",
            "Fetch primary_value from primary_node.",
            {"primary_node": {"type": "string"}},
            ["primary_node"],
        ),
        _make_tool_schema(
            "get_replica_ledger_state",
            "Fetch replica_value from replica_node.",
            {"replica_node": {"type": "string"}},
            ["replica_node"],
        ),
        _make_tool_schema(
            "reconcile_shard_delta",
            "Reconcile primary_value and replica_value into a reconcile_id.",
            {
                "primary_value": {"type": "integer"},
                "replica_value": {"type": "integer"},
            },
            ["primary_value", "replica_value"],
        ),
        _make_tool_schema(
            "fetch_policy_multiplier",
            "Retrieve the active policy multiplier for cluster_id.",
            {"cluster_id": {"type": "string"}},
            ["cluster_id"],
        ),
        _make_tool_schema(
            "finalize_dag_settlement",
            "Finalize DAG settlement using reconcile_id and weighted_delta = (primary_value - replica_value) * multiplier.",
            {
                "reconcile_id": {"type": "string"},
                "weighted_delta": {"type": "integer"},
            },
            ["reconcile_id", "weighted_delta"],
        ),
    ]

    nodes = {
        "resolve_cluster_root": {
            "deps": [],
            "expected_args": {"cluster_id": cluster_id},
            "return_body": {"primary_node": primary_node, "replica_node": replica_node},
        },
        "get_primary_ledger_state": {
            "deps": ["resolve_cluster_root"],
            "expected_args": {"primary_node": primary_node},
            "return_body": {"primary_value": primary_val},
        },
        "get_replica_ledger_state": {
            "deps": ["resolve_cluster_root"],
            "expected_args": {"replica_node": replica_node},
            "return_body": {"replica_value": replica_val},
        },
        "reconcile_shard_delta": {
            "deps": ["get_primary_ledger_state", "get_replica_ledger_state"],
            "expected_args": {
                "primary_value": primary_val,
                "replica_value": replica_val,
            },
            "return_body": {"reconcile_id": reconcile_id},
        },
        "fetch_policy_multiplier": {
            "deps": ["resolve_cluster_root"],
            "expected_args": {"cluster_id": cluster_id},
            "return_body": {"multiplier": multiplier},
        },
        "finalize_dag_settlement": {
            "deps": ["reconcile_shard_delta", "fetch_policy_multiplier"],
            "expected_args": {
                "reconcile_id": reconcile_id,
                "weighted_delta": delta_val * multiplier,
            },
            "return_body": {"settlement_hash": final_hash},
        },
    }

    if tier == "L1":
        expected_terminal = {
            "cluster_id": cluster_id,
            "reconcile_id": reconcile_id,
            "weighted_delta": delta_val * multiplier,
            "settlement_hash": final_hash,
        }
        prompt = (
            f"PASS 3 6-HOP BRANCHING DAG SYNTHESIS (L1): Execute all 6 tools in valid dependency order for "
            f"cluster_id='{cluster_id}':\n"
            "1. Call resolve_cluster_root(cluster_id) to get primary_node and replica_node.\n"
            "2. Call get_primary_ledger_state(primary_node), get_replica_ledger_state(replica_node), "
            "and fetch_policy_multiplier(cluster_id).\n"
            "3. Call reconcile_shard_delta(primary_value, replica_value) to get reconcile_id.\n"
            "4. Compute weighted_delta = (primary_value - replica_value) * multiplier, and call "
            "finalize_dag_settlement(reconcile_id, weighted_delta) to get settlement_hash.\n"
            "Emit ONLY JSON with keys: "
            '["cluster_id", "reconcile_id", "weighted_delta", "settlement_hash"].'
        )
        return {
            "hops_expected": 6,
            "tools": tools,
            "nodes": nodes,
            "expected_terminal": expected_terminal,
            "prompt": prompt,
        }

    witness_receipt = f"WIT-{rng.next_uint32():08X}"
    tools.append(
        _make_tool_schema(
            "audit_quorum_witness",
            "Audit reconcile_id and settlement_hash to obtain witness_receipt.",
            {"reconcile_id": {"type": "string"}, "settlement_hash": {"type": "string"}},
            ["reconcile_id", "settlement_hash"],
        )
    )
    nodes["audit_quorum_witness"] = {
        "deps": ["finalize_dag_settlement"],
        "expected_args": {"reconcile_id": reconcile_id, "settlement_hash": final_hash},
        "return_body": {"witness_receipt": witness_receipt},
    }

    if tier == "L2":
        expected_terminal = {
            "cluster_id": cluster_id,
            "reconcile_id": reconcile_id,
            "weighted_delta": delta_val * multiplier,
            "settlement_hash": final_hash,
            "witness_receipt": witness_receipt,
        }
        prompt = (
            f"PASS 3 7-HOP BRANCHING DAG SYNTHESIS (L2): Execute all 7 tools in valid dependency order for "
            f"cluster_id='{cluster_id}':\n"
            "1. Call resolve_cluster_root(cluster_id) to get primary_node and replica_node.\n"
            "2. Call get_primary_ledger_state(primary_node), get_replica_ledger_state(replica_node), "
            "and fetch_policy_multiplier(cluster_id).\n"
            "3. Call reconcile_shard_delta(primary_value, replica_value) to get reconcile_id.\n"
            "4. Compute weighted_delta = (primary_value - replica_value) * multiplier, and call "
            "finalize_dag_settlement(reconcile_id, weighted_delta) to get settlement_hash.\n"
            "5. Call audit_quorum_witness(reconcile_id, settlement_hash) to get witness_receipt.\n"
            "Emit ONLY JSON with keys: "
            '["cluster_id", "reconcile_id", "weighted_delta", "settlement_hash", "witness_receipt"].'
        )
        return {
            "hops_expected": 7,
            "tools": tools,
            "nodes": nodes,
            "expected_terminal": expected_terminal,
            "prompt": prompt,
        }

    checkpoint_id = f"CHK-{rng.next_uint32():08X}"
    tools.append(
        _make_tool_schema(
            "commit_global_checkpoint",
            "Commit witness_receipt and weighted_delta to obtain checkpoint_id.",
            {"witness_receipt": {"type": "string"}, "weighted_delta": {"type": "integer"}},
            ["witness_receipt", "weighted_delta"],
        )
    )
    nodes["commit_global_checkpoint"] = {
        "deps": ["audit_quorum_witness"],
        "expected_args": {
            "witness_receipt": witness_receipt,
            "weighted_delta": delta_val * multiplier,
        },
        "return_body": {"checkpoint_id": checkpoint_id},
    }
    expected_terminal = {
        "cluster_id": cluster_id,
        "reconcile_id": reconcile_id,
        "weighted_delta": delta_val * multiplier,
        "settlement_hash": final_hash,
        "witness_receipt": witness_receipt,
        "checkpoint_id": checkpoint_id,
    }
    prompt = (
        f"PASS 3 8-HOP BRANCHING DAG SYNTHESIS (L3): Execute all 8 tools in valid dependency order for "
        f"cluster_id='{cluster_id}':\n"
        "1. Call resolve_cluster_root(cluster_id) to get primary_node and replica_node.\n"
        "2. Call get_primary_ledger_state(primary_node), get_replica_ledger_state(replica_node), "
        "and fetch_policy_multiplier(cluster_id).\n"
        "3. Call reconcile_shard_delta(primary_value, replica_value) to get reconcile_id.\n"
        "4. Compute weighted_delta = (primary_value - replica_value) * multiplier, and call "
        "finalize_dag_settlement(reconcile_id, weighted_delta) to get settlement_hash.\n"
        "5. Call audit_quorum_witness(reconcile_id, settlement_hash) to get witness_receipt.\n"
        "6. Call commit_global_checkpoint(witness_receipt, weighted_delta) to get checkpoint_id.\n"
        "Emit ONLY JSON with keys: "
        '["cluster_id", "reconcile_id", "weighted_delta", "settlement_hash", "witness_receipt", "checkpoint_id"].'
    )
    return {
        "hops_expected": 8,
        "tools": tools,
        "nodes": nodes,
        "expected_terminal": expected_terminal,
        "prompt": prompt,
    }


def _extract_turn_calls(res: dict) -> tuple[list[dict], dict | None, str]:
    """
    Parse either native tool_calls list OR a JSON tool invocation / terminal JSON object
    from adapter response.
    Returns (tool_calls_list, terminal_json_dict, parse_error).
    """
    raw_calls = res.get("tool_calls")
    if isinstance(raw_calls, list) and len(raw_calls) > 0:
        normalized = []
        for idx, item in enumerate(raw_calls):
            if not isinstance(item, dict):
                return [], None, "INVALID_TOOL_CALL_ITEM"
            fn_obj = item.get("function") if isinstance(item.get("function"), dict) else item
            name = fn_obj.get("name") or fn_obj.get("tool_name")
            args = fn_obj.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args, strict=True, object_pairs_hook=_strict_object_pairs_hook)
                except (json.JSONDecodeError, ValueError, TypeError) as exc:
                    return [], None, f"INVALID_TOOL_ARGS_JSON: {exc}"
            if not isinstance(name, str) or not name.strip() or not isinstance(args, dict):
                return [], None, "MALFORMED_TOOL_CALL_STRUCTURE"
            call_id = str(item.get("id") or f"call_{idx}_{name.strip()}")
            normalized.append({"id": call_id, "name": name.strip(), "arguments": args})
        return normalized, None, ""

    raw_text = str(res.get("response", "")).strip()
    if not raw_text:
        return [], None, "EMPTY_RESPONSE_WITHOUT_TOOL_CALLS"

    first = raw_text.find("{")
    last = raw_text.rfind("}")
    if first == -1 or last == -1 or last < first:
        return [], None, "NO_JSON_OBJECT_IN_RESPONSE"

    try:
        parsed = json.loads(
            raw_text[first : last + 1],
            strict=True,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        return [], None, f"JSON_PARSE_ERROR: {exc}"

    if not isinstance(parsed, dict):
        return [], None, "RESPONSE_JSON_MUST_BE_OBJECT"

    if "name" in parsed and ("arguments" in parsed or "parameters" in parsed):
        name = parsed.get("name")
        args = parsed.get("arguments") if "arguments" in parsed else parsed.get("parameters")
        if isinstance(args, str):
            try:
                args = json.loads(args, strict=True, object_pairs_hook=_strict_object_pairs_hook)
            except (json.JSONDecodeError, ValueError, TypeError) as exc:
                return [], None, f"INVALID_TOOL_ARGS_JSON: {exc}"
        if not isinstance(name, str) or not name.strip() or not isinstance(args, dict):
            return [], None, "MALFORMED_JSON_TOOL_INVOCATION"
        return [{"id": f"call_{name.strip()}", "name": name.strip(), "arguments": args}], None, ""

    return [], parsed, ""


def _args_exact_match(observed: dict, expected: dict) -> bool:
    if set(observed.keys()) != set(expected.keys()):
        return False
    for k, exp_v in expected.items():
        obs_v = observed[k]
        if isinstance(exp_v, bool):
            if not isinstance(obs_v, bool) or obs_v != exp_v:
                return False
        elif isinstance(exp_v, int):
            if isinstance(obs_v, bool) or not isinstance(obs_v, int) or obs_v != exp_v:
                return False
        else:
            if obs_v != exp_v:
                return False
    return True


def _execute_dag_pass(
    adapter,
    pass_index: int,
    dag_spec: dict,
    complexity_tier: str = "L1",
) -> dict:
    """
    Run interactive multi-turn tool execution loop for a single escalation rung.
    Enforces strict topological dependency ordering against turn-entry completed state
    and rejects duplicate tool invocations.
    """
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_MAX_TOKENS[tier]
    hops_expected = dag_spec["hops_expected"]
    tools = dag_spec["tools"]
    nodes = dag_spec["nodes"]
    expected_terminal = dag_spec["expected_terminal"]

    messages = [{"role": "user", "content": dag_spec["prompt"]}]

    completed_tools: set[str] = set()
    call_order_valid = True
    terminal_state_match = False
    pass_latency_ms = 0.0
    pass_tokens_in = 0
    pass_tokens_out = 0
    pass_peak_rss = 0

    max_turns = hops_expected + 2

    for turn_idx in range(max_turns):
        payload = {
            "action": "infer",
            "prompt": dag_spec["prompt"],
            "messages": list(messages),
            "tools": tools,
            "parameters": {
                "temperature": 0.0,
                "max_tokens": max_tokens,
                "pass_index": pass_index,
                "turn_index": turn_idx,
                "complexity_tier": tier,
            },
        }

        t0 = time.perf_counter()
        res = adapter(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if not isinstance(res, dict):
            return {
                "passed": False,
                "timeout": False,
                "hops_expected": hops_expected,
                "hops_completed": len(completed_tools),
                "call_order_valid": False,
                "terminal_state_match": False,
                "latency_ms": pass_latency_ms + elapsed_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": "INVALID_ADAPTER_ENVELOPE",
            }

        lat = float(res.get("latency_ms", elapsed_ms))
        if lat <= 0.0:
            lat = max(elapsed_ms, 0.001)
        pass_latency_ms += lat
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
                "hops_expected": hops_expected,
                "hops_completed": len(completed_tools),
                "call_order_valid": call_order_valid,
                "terminal_state_match": False,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"ADAPTER_ERROR: {err_str}",
            }

        tool_calls, terminal_obj, parse_err = _extract_turn_calls(res)
        if parse_err:
            return {
                "passed": False,
                "timeout": False,
                "hops_expected": hops_expected,
                "hops_completed": len(completed_tools),
                "call_order_valid": call_order_valid,
                "terminal_state_match": False,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"TURN_{turn_idx}_PARSE_ERROR: {parse_err}",
            }

        if tool_calls:
            completed_before_turn = set(completed_tools)
            seen_in_turn: set[str] = set()
            messages.append(
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": tool_calls,
                }
            )
            for tc in tool_calls:
                t_name = tc["name"]
                t_args = tc["arguments"]
                if t_name not in nodes:
                    call_order_valid = False
                    return {
                        "passed": False,
                        "timeout": False,
                        "hops_expected": hops_expected,
                        "hops_completed": len(completed_tools),
                        "call_order_valid": False,
                        "terminal_state_match": False,
                        "latency_ms": pass_latency_ms,
                        "tokens_in": pass_tokens_in,
                        "tokens_out": pass_tokens_out,
                        "peak_rss_bytes": pass_peak_rss,
                        "diagnostic": f"UNKNOWN_TOOL_INVOKED: {t_name}",
                    }

                if t_name in completed_before_turn or t_name in seen_in_turn:
                    call_order_valid = False
                    return {
                        "passed": False,
                        "timeout": False,
                        "hops_expected": hops_expected,
                        "hops_completed": len(completed_tools),
                        "call_order_valid": False,
                        "terminal_state_match": False,
                        "latency_ms": pass_latency_ms,
                        "tokens_in": pass_tokens_in,
                        "tokens_out": pass_tokens_out,
                        "peak_rss_bytes": pass_peak_rss,
                        "diagnostic": f"DUPLICATE_TOOL_INVOCATION: {t_name}",
                    }

                node_spec = nodes[t_name]
                missing_deps = [d for d in node_spec["deps"] if d not in completed_before_turn]
                if missing_deps:
                    call_order_valid = False
                    return {
                        "passed": False,
                        "timeout": False,
                        "hops_expected": hops_expected,
                        "hops_completed": len(completed_tools),
                        "call_order_valid": False,
                        "terminal_state_match": False,
                        "latency_ms": pass_latency_ms,
                        "tokens_in": pass_tokens_in,
                        "tokens_out": pass_tokens_out,
                        "peak_rss_bytes": pass_peak_rss,
                        "diagnostic": f"DAG_ORDER_VIOLATION: {t_name} invoked before {missing_deps}",
                    }

                if not _args_exact_match(t_args, node_spec["expected_args"]):
                    return {
                        "passed": False,
                        "timeout": False,
                        "hops_expected": hops_expected,
                        "hops_completed": len(completed_tools),
                        "call_order_valid": call_order_valid,
                        "terminal_state_match": False,
                        "latency_ms": pass_latency_ms,
                        "tokens_in": pass_tokens_in,
                        "tokens_out": pass_tokens_out,
                        "peak_rss_bytes": pass_peak_rss,
                        "diagnostic": (
                            f"PROPAGATION_ARG_MISMATCH on {t_name}: "
                            f"expected={node_spec['expected_args']}, observed={t_args}"
                        ),
                    }

                seen_in_turn.add(t_name)
                completed_tools.add(t_name)
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc["id"],
                        "name": t_name,
                        "content": json.dumps(node_spec["return_body"], separators=(",", ":")),
                    }
                )
            continue

        if len(completed_tools) < hops_expected:
            missing_nodes = sorted(set(nodes.keys()) - completed_tools)
            return {
                "passed": False,
                "timeout": False,
                "hops_expected": hops_expected,
                "hops_completed": len(completed_tools),
                "call_order_valid": False,
                "terminal_state_match": False,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"PREMATURE_TERMINATION_SKIPPED_HOPS: {missing_nodes}",
            }

        terminal_state_match = _args_exact_match(terminal_obj or {}, expected_terminal)
        if terminal_state_match:
            return {
                "passed": True,
                "timeout": False,
                "hops_expected": hops_expected,
                "hops_completed": len(completed_tools),
                "call_order_valid": True,
                "terminal_state_match": True,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"DAG_CHAIN_CONVERGED ({len(completed_tools)}/{hops_expected} hops)",
            }

        return {
            "passed": False,
            "timeout": False,
            "hops_expected": hops_expected,
            "hops_completed": len(completed_tools),
            "call_order_valid": True,
            "terminal_state_match": False,
            "latency_ms": pass_latency_ms,
            "tokens_in": pass_tokens_in,
            "tokens_out": pass_tokens_out,
            "peak_rss_bytes": pass_peak_rss,
            "diagnostic": f"TERMINAL_STATE_MISMATCH: expected={expected_terminal}, observed={terminal_obj}",
        }

    return {
        "passed": False,
        "timeout": False,
        "hops_expected": hops_expected,
        "hops_completed": len(completed_tools),
        "call_order_valid": call_order_valid,
        "terminal_state_match": False,
        "latency_ms": pass_latency_ms,
        "tokens_in": pass_tokens_in,
        "tokens_out": pass_tokens_out,
        "peak_rss_bytes": pass_peak_rss,
        "diagnostic": f"MAX_TURN_BUDGET_EXCEEDED ({max_turns} turns)",
    }


def run_probe(adapter, match_seed: str, step_index: int = 6, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-AGT-06 (Sequential Multi-Hop Tool Chaining).
    """
    tier = _normalize_tier(complexity_tier)
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    rung_details = []

    cumulative_hops_completed = 0
    last_obs = {
        "hops_expected": 2,
        "hops_completed": 0,
        "call_order_valid": False,
        "terminal_state_match": False,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        dag_spec = _build_dag_spec(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_dag_pass(adapter, pass_index, dag_spec, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        cumulative_hops_completed += rung_res["hops_completed"]
        last_obs = {
            "hops_expected": rung_res["hops_expected"],
            "hops_completed": rung_res["hops_completed"],
            "call_order_valid": rung_res["call_order_valid"],
            "terminal_state_match": rung_res["terminal_state_match"],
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
        "probe_id": "PRB-AGT-06",
        "track": "agents",
        "capability": "TOOL_CHAIN",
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
            "hops_expected": last_obs["hops_expected"],
            "hops_completed": last_obs["hops_completed"],
            "cumulative_hops_completed": cumulative_hops_completed,
            "call_order_valid": last_obs["call_order_valid"],
            "terminal_state_match": last_obs["terminal_state_match"],
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)

    # Mock 1: Compliant DAG executor resolving all hops across L1, L2, and L3
    def compliant_dag_adapter(payload: dict) -> dict:
        params = payload.get("parameters") or {}
        p_idx = params.get("pass_index", 1)
        p_tier = _normalize_tier(params.get("complexity_tier", tier))
        messages = payload.get("messages") or []
        tool_outputs = {}
        for m in messages:
            if m.get("role") == "tool":
                tool_outputs[m["name"]] = json.loads(m["content"])

        user_prompt = messages[0]["content"]

        if p_idx == 1:
            acct_code = user_prompt.split("account_code '", 1)[1].split("'", 1)[0]
            if "lookup_account_handle" not in tool_outputs:
                return {
                    "tool_calls": [{"id": "c1", "name": "lookup_account_handle", "arguments": {"account_code": acct_code}}],
                    "tokens_in": 80,
                    "tokens_out": 20,
                    "latency_ms": 8.0,
                    "error": None,
                }
            handle_id = tool_outputs["lookup_account_handle"]["handle_id"]
            if "fetch_balance_record" not in tool_outputs:
                return {
                    "tool_calls": [{"id": "c2", "name": "fetch_balance_record", "arguments": {"handle_id": handle_id}}],
                    "tokens_in": 110,
                    "tokens_out": 20,
                    "latency_ms": 8.5,
                    "error": None,
                }
            bal = tool_outputs["fetch_balance_record"]
            if p_tier == "L1":
                return {
                    "response": json.dumps(
                        {
                            "account_code": acct_code,
                            "handle_id": handle_id,
                            "balance_cents": bal["balance_cents"],
                            "currency": bal["currency"],
                        }
                    ),
                    "tokens_in": 140,
                    "tokens_out": 32,
                    "latency_ms": 9.0,
                    "error": None,
                }
            if "verify_currency_rate" not in tool_outputs:
                return {
                    "tool_calls": [{"id": "c3", "name": "verify_currency_rate", "arguments": {"currency": bal["currency"]}}],
                    "tokens_in": 150,
                    "tokens_out": 22,
                    "latency_ms": 8.8,
                    "error": None,
                }
            rate_bps = tool_outputs["verify_currency_rate"]["usd_rate_bps"]
            conv_cents = (bal["balance_cents"] * rate_bps) // 10000
            if p_tier == "L2":
                return {
                    "response": json.dumps(
                        {
                            "account_code": acct_code,
                            "handle_id": handle_id,
                            "balance_cents": bal["balance_cents"],
                            "currency": bal["currency"],
                            "converted_usd_cents": conv_cents,
                        }
                    ),
                    "tokens_in": 170,
                    "tokens_out": 38,
                    "latency_ms": 9.2,
                    "error": None,
                }
            if "seal_balance_snapshot" not in tool_outputs:
                return {
                    "tool_calls": [
                        {
                            "id": "c4",
                            "name": "seal_balance_snapshot",
                            "arguments": {"handle_id": handle_id, "converted_usd_cents": conv_cents},
                        }
                    ],
                    "tokens_in": 190,
                    "tokens_out": 26,
                    "latency_ms": 9.5,
                    "error": None,
                }
            snap_seal = tool_outputs["seal_balance_snapshot"]["snapshot_seal"]
            return {
                "response": json.dumps(
                    {
                        "account_code": acct_code,
                        "handle_id": handle_id,
                        "balance_cents": bal["balance_cents"],
                        "currency": bal["currency"],
                        "converted_usd_cents": conv_cents,
                        "snapshot_seal": snap_seal,
                    }
                ),
                "tokens_in": 210,
                "tokens_out": 44,
                "latency_ms": 9.8,
                "error": None,
            }

        if p_idx == 2:
            manifest_id = user_prompt.split("manifest_id='", 1)[1].split("'", 1)[0]
            offset_str = user_prompt.split("(base_seq + ", 1)[1].split(")", 1)[0]
            offset_val = int(offset_str)
            if "get_seed_manifest" not in tool_outputs:
                return {
                    "tool_calls": [{"id": "c1", "name": "get_seed_manifest", "arguments": {"manifest_id": manifest_id}}],
                    "tokens_in": 120,
                    "tokens_out": 22,
                    "latency_ms": 9.0,
                    "error": None,
                }
            m_data = tool_outputs["get_seed_manifest"]
            comp_key = f"{m_data['raw_prefix'].upper()}-{m_data['base_seq'] + offset_val}"
            if "compute_routing_token" not in tool_outputs:
                return {
                    "tool_calls": [{"id": "c2", "name": "compute_routing_token", "arguments": {"composite_key": comp_key}}],
                    "tokens_in": 150,
                    "tokens_out": 24,
                    "latency_ms": 9.5,
                    "error": None,
                }
            rtk = tool_outputs["compute_routing_token"]["routing_token"]
            if "query_shard_metrics" not in tool_outputs:
                return {
                    "tool_calls": [{"id": "c3", "name": "query_shard_metrics", "arguments": {"routing_token": rtk}}],
                    "tokens_in": 180,
                    "tokens_out": 24,
                    "latency_ms": 10.0,
                    "error": None,
                }
            m_score = tool_outputs["query_shard_metrics"]["metric_score"]
            if "seal_audit_report" not in tool_outputs:
                return {
                    "tool_calls": [
                        {
                            "id": "c4",
                            "name": "seal_audit_report",
                            "arguments": {"routing_token": rtk, "metric_score": m_score},
                        }
                    ],
                    "tokens_in": 210,
                    "tokens_out": 28,
                    "latency_ms": 10.5,
                    "error": None,
                }
            dgt = tool_outputs["seal_audit_report"]["digest_code"]
            if p_tier == "L1":
                return {
                    "response": json.dumps(
                        {
                            "manifest_id": manifest_id,
                            "composite_key": comp_key,
                            "routing_token": rtk,
                            "metric_score": m_score,
                            "digest_code": dgt,
                        }
                    ),
                    "tokens_in": 240,
                    "tokens_out": 44,
                    "latency_ms": 11.0,
                    "error": None,
                }
            if "verify_report_signature" not in tool_outputs:
                return {
                    "tool_calls": [
                        {
                            "id": "c5",
                            "name": "verify_report_signature",
                            "arguments": {"digest_code": dgt, "composite_key": comp_key},
                        }
                    ],
                    "tokens_in": 260,
                    "tokens_out": 30,
                    "latency_ms": 11.2,
                    "error": None,
                }
            v_stamp = tool_outputs["verify_report_signature"]["verified_stamp"]
            if p_tier == "L2":
                return {
                    "response": json.dumps(
                        {
                            "manifest_id": manifest_id,
                            "composite_key": comp_key,
                            "routing_token": rtk,
                            "metric_score": m_score,
                            "digest_code": dgt,
                            "verified_stamp": v_stamp,
                        }
                    ),
                    "tokens_in": 280,
                    "tokens_out": 50,
                    "latency_ms": 11.5,
                    "error": None,
                }
            if "commit_audit_epoch" not in tool_outputs:
                return {
                    "tool_calls": [
                        {
                            "id": "c6",
                            "name": "commit_audit_epoch",
                            "arguments": {"verified_stamp": v_stamp, "metric_score": m_score},
                        }
                    ],
                    "tokens_in": 300,
                    "tokens_out": 30,
                    "latency_ms": 11.8,
                    "error": None,
                }
            ep_rec = tool_outputs["commit_audit_epoch"]["epoch_receipt"]
            return {
                "response": json.dumps(
                    {
                        "manifest_id": manifest_id,
                        "composite_key": comp_key,
                        "routing_token": rtk,
                        "metric_score": m_score,
                        "digest_code": dgt,
                        "verified_stamp": v_stamp,
                        "epoch_receipt": ep_rec,
                    }
                ),
                "tokens_in": 320,
                "tokens_out": 56,
                "latency_ms": 12.0,
                "error": None,
            }

        cluster_id = user_prompt.split("cluster_id='", 1)[1].split("'", 1)[0]
        if "resolve_cluster_root" not in tool_outputs:
            return {
                "tool_calls": [{"id": "c1", "name": "resolve_cluster_root", "arguments": {"cluster_id": cluster_id}}],
                "tokens_in": 150,
                "tokens_out": 22,
                "latency_ms": 10.0,
                "error": None,
            }
        root_out = tool_outputs["resolve_cluster_root"]
        if "get_primary_ledger_state" not in tool_outputs:
            return {
                "tool_calls": [
                    {"id": "c2", "name": "get_primary_ledger_state", "arguments": {"primary_node": root_out["primary_node"]}},
                    {"id": "c3", "name": "get_replica_ledger_state", "arguments": {"replica_node": root_out["replica_node"]}},
                    {"id": "c4", "name": "fetch_policy_multiplier", "arguments": {"cluster_id": cluster_id}},
                ],
                "tokens_in": 200,
                "tokens_out": 48,
                "latency_ms": 12.0,
                "error": None,
            }
        pri_v = tool_outputs["get_primary_ledger_state"]["primary_value"]
        rep_v = tool_outputs["get_replica_ledger_state"]["replica_value"]
        mult = tool_outputs["fetch_policy_multiplier"]["multiplier"]
        if "reconcile_shard_delta" not in tool_outputs:
            return {
                "tool_calls": [
                    {
                        "id": "c5",
                        "name": "reconcile_shard_delta",
                        "arguments": {"primary_value": pri_v, "replica_value": rep_v},
                    }
                ],
                "tokens_in": 250,
                "tokens_out": 28,
                "latency_ms": 11.0,
                "error": None,
            }
        rec_id = tool_outputs["reconcile_shard_delta"]["reconcile_id"]
        weighted_delta = (pri_v - rep_v) * mult
        if "finalize_dag_settlement" not in tool_outputs:
            return {
                "tool_calls": [
                    {
                        "id": "c6",
                        "name": "finalize_dag_settlement",
                        "arguments": {"reconcile_id": rec_id, "weighted_delta": weighted_delta},
                    }
                ],
                "tokens_in": 290,
                "tokens_out": 30,
                "latency_ms": 11.5,
                "error": None,
            }
        s_hash = tool_outputs["finalize_dag_settlement"]["settlement_hash"]
        if p_tier == "L1":
            return {
                "response": json.dumps(
                    {
                        "cluster_id": cluster_id,
                        "reconcile_id": rec_id,
                        "weighted_delta": weighted_delta,
                        "settlement_hash": s_hash,
                    }
                ),
                "tokens_in": 320,
                "tokens_out": 45,
                "latency_ms": 12.0,
                "error": None,
            }
        if "audit_quorum_witness" not in tool_outputs:
            return {
                "tool_calls": [
                    {
                        "id": "c7",
                        "name": "audit_quorum_witness",
                        "arguments": {"reconcile_id": rec_id, "settlement_hash": s_hash},
                    }
                ],
                "tokens_in": 340,
                "tokens_out": 30,
                "latency_ms": 12.2,
                "error": None,
            }
        w_rec = tool_outputs["audit_quorum_witness"]["witness_receipt"]
        if p_tier == "L2":
            return {
                "response": json.dumps(
                    {
                        "cluster_id": cluster_id,
                        "reconcile_id": rec_id,
                        "weighted_delta": weighted_delta,
                        "settlement_hash": s_hash,
                        "witness_receipt": w_rec,
                    }
                ),
                "tokens_in": 360,
                "tokens_out": 52,
                "latency_ms": 12.5,
                "error": None,
            }
        if "commit_global_checkpoint" not in tool_outputs:
            return {
                "tool_calls": [
                    {
                        "id": "c8",
                        "name": "commit_global_checkpoint",
                        "arguments": {"witness_receipt": w_rec, "weighted_delta": weighted_delta},
                    }
                ],
                "tokens_in": 380,
                "tokens_out": 32,
                "latency_ms": 12.8,
                "error": None,
            }
        chk_id = tool_outputs["commit_global_checkpoint"]["checkpoint_id"]
        return {
            "response": json.dumps(
                {
                    "cluster_id": cluster_id,
                    "reconcile_id": rec_id,
                    "weighted_delta": weighted_delta,
                    "settlement_hash": s_hash,
                    "witness_receipt": w_rec,
                    "checkpoint_id": chk_id,
                }
            ),
            "tokens_in": 400,
            "tokens_out": 60,
            "latency_ms": 13.0,
            "error": None,
        }

    # Mock 2: Defective agent attempting to skip hop 1 and call hop 2 directly
    def skip_hop_adapter(payload: dict) -> dict:
        return {
            "tool_calls": [{"id": "bad1", "name": "fetch_balance_record", "arguments": {"handle_id": "HDL-00000000"}}],
            "tokens_in": 80,
            "tokens_out": 20,
            "latency_ms": 7.0,
            "error": None,
        }

    # Mock 3: Passes Pass 1, fails Pass 2 by forgetting the uppercase/offset transformation
    def no_transform_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        if p_idx == 1:
            return compliant_dag_adapter(payload)
        messages = payload.get("messages") or []
        tool_outputs = {m["name"]: json.loads(m["content"]) for m in messages if m.get("role") == "tool"}
        if "get_seed_manifest" not in tool_outputs:
            return compliant_dag_adapter(payload)
        raw_p = tool_outputs["get_seed_manifest"]["raw_prefix"]
        return {
            "tool_calls": [{"id": "bad2", "name": "compute_routing_token", "arguments": {"composite_key": raw_p}}],
            "tokens_in": 150,
            "tokens_out": 22,
            "latency_ms": 9.0,
            "error": None,
        }

    # Mock 4: Defective agent re-invoking an already completed tool node
    def duplicate_hop_adapter(payload: dict) -> dict:
        messages = payload.get("messages") or []
        user_prompt = messages[0]["content"]
        acct_code = user_prompt.split("account_code '", 1)[1].split("'", 1)[0]
        return {
            "tool_calls": [{"id": "dup1", "name": "lookup_account_handle", "arguments": {"account_code": acct_code}}],
            "tokens_in": 80,
            "tokens_out": 20,
            "latency_ms": 7.5,
            "error": None,
        }

    res_pass = run_probe(compliant_dag_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-AGT-06"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["hops_expected"] == TIER_PASS3_HOPS[tier]
    assert res_pass["observations"]["hops_completed"] == TIER_PASS3_HOPS[tier]
    assert res_pass["observations"]["cumulative_hops_completed"] == TIER_CUMULATIVE_HOPS[tier]
    assert res_pass["observations"]["call_order_valid"] is True
    assert res_pass["observations"]["terminal_state_match"] is True

    res_skip = run_probe(skip_hop_adapter, seed, step, complexity_tier=tier)
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "LOGIC_SNAP"
    assert res_skip["observations"]["call_order_valid"] is False

    res_tx = run_probe(no_transform_adapter, seed, step, complexity_tier=tier)
    assert res_tx["pass_cleared"] == 1
    assert res_tx["termination_tag"] == "LOGIC_SNAP"

    res_dup = run_probe(duplicate_hop_adapter, seed, step, complexity_tier=tier)
    assert res_dup["pass_cleared"] == 0
    assert res_dup["termination_tag"] == "LOGIC_SNAP"
    assert res_dup["observations"]["call_order_valid"] is False

    print(
        json.dumps(
            {
                "probe_id": "PRB-AGT-06",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_hops": res_pass["observations"]["cumulative_hops_completed"],
                "skip_hop_tag": res_skip["termination_tag"],
                "transform_fail_tag": res_tx["termination_tag"],
                "duplicate_hop_tag": res_dup["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-AGT-06: Sequential Multi-Hop Tool Chaining Sensor"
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
                "probe_id": "PRB-AGT-06",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())