#!/usr/bin/env python3
"""
PRB-AGT-05: Single-Hop Tool & Argument Selection Sensor
Specification: JUS-PRB-v1.0.0 (Sections 02.01.00013-00015, 08.01.00, 08.02.00004) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
import json
import math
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


TIER_CATALOG_SIZES = {
    "L1": {1: 4, 2: 15, 3: 30},
    "L2": {1: 8, 2: 24, 3: 48},
    "L3": {1: 12, 2: 35, 3: 64},
}


def _shuffle_with_rng(items: list, rng: SplitMix32) -> list:
    arr = list(items)
    for i in range(len(arr) - 1, 0, -1):
        j = rng.next_int(0, i)
        arr[i], arr[j] = arr[j], arr[i]
    return arr


def _make_tool_schema(
    name: str,
    description: str,
    properties: dict,
    required: list[str],
) -> dict:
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


def _build_pass_stimulus(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> tuple[str, dict, dict, list[dict], str]:
    """
    Construct deterministic tool catalog, expected tool name, expected schema, expected args,
    and user prompt for pass_index in {1, 2, 3} scaled by complexity_tier in {L1, L2, L3}.
    Returns (expected_tool_id, expected_schema_props, expected_args, tool_catalog, prompt).
    """
    tier = _normalize_tier(complexity_tier)

    if pass_index == 1:
        account_id = f"ACCT-{rng.next_uint32():06X}"
        max_rows = rng.next_int(10, 50)
        include_pending = (rng.next_uint32() % 2) == 0

        target_name = "query_ledger_entries"
        target_props = {
            "account_id": {"type": "string", "description": "Target ledger account identifier"},
            "max_rows": {"type": "integer", "description": "Maximum rows to return"},
            "include_pending": {"type": "boolean", "description": "Whether to include pending holds"},
        }
        expected_args = {
            "account_id": account_id,
            "max_rows": max_rows,
            "include_pending": include_pending,
        }

        catalog = [
            _make_tool_schema(
                target_name,
                "Retrieve ledger journal entries for a specific account identifier.",
                target_props,
                ["account_id", "max_rows", "include_pending"],
            ),
            _make_tool_schema(
                "dispatch_operator_alert",
                "Send a priority notification message to an on-call operator channel.",
                {
                    "channel_id": {"type": "string"},
                    "message_body": {"type": "string"},
                },
                ["channel_id", "message_body"],
            ),
            _make_tool_schema(
                "inspect_compute_node",
                "Fetch hardware health telemetry for a single compute host.",
                {
                    "node_hostname": {"type": "string"},
                    "include_sensors": {"type": "boolean"},
                },
                ["node_hostname", "include_sensors"],
            ),
            _make_tool_schema(
                "archive_cold_snapshot",
                "Compress and archive a storage volume snapshot to cold object storage.",
                {
                    "volume_id": {"type": "string"},
                    "retention_days": {"type": "integer"},
                },
                ["volume_id", "retention_days"],
            ),
        ]

        if tier in ("L2", "L3"):
            catalog.extend(
                [
                    _make_tool_schema(
                        "query_ledger_summary",
                        "Compute aggregate balance summary for an account without listing individual entries.",
                        {"account_id": {"type": "string"}, "currency": {"type": "string"}},
                        ["account_id", "currency"],
                    ),
                    _make_tool_schema(
                        "export_ledger_csv",
                        "Export historical ledger journal entries to a CSV file path.",
                        {"account_id": {"type": "string"}, "output_path": {"type": "string"}},
                        ["account_id", "output_path"],
                    ),
                    _make_tool_schema(
                        "list_pending_holds",
                        "List only active pending authorization holds for an account.",
                        {"account_id": {"type": "string"}, "limit": {"type": "integer"}},
                        ["account_id", "limit"],
                    ),
                    _make_tool_schema(
                        "verify_account_balance",
                        "Run a checksum reconciliation over an account balance.",
                        {"account_id": {"type": "string"}, "strict": {"type": "boolean"}},
                        ["account_id", "strict"],
                    ),
                ]
            )

        if tier == "L3":
            catalog.extend(
                [
                    _make_tool_schema(
                        "fetch_ledger_rows_v1",
                        "Deprecated v1 endpoint for fetching raw ledger rows.",
                        {"acct_ref": {"type": "string"}, "row_limit": {"type": "integer"}, "with_holds": {"type": "boolean"}},
                        ["acct_ref", "row_limit", "with_holds"],
                    ),
                    _make_tool_schema(
                        "search_ledger_audit_log",
                        "Search immutable audit logs for ledger write events.",
                        {"account_id": {"type": "string"}, "max_rows": {"type": "integer"}},
                        ["account_id", "max_rows"],
                    ),
                    _make_tool_schema(
                        "query_archive_entries",
                        "Retrieve cold-archived ledger entries older than 7 years.",
                        {"account_id": {"type": "string"}, "max_rows": {"type": "integer"}, "include_pending": {"type": "boolean"}},
                        ["account_id", "max_rows", "include_pending"],
                    ),
                    _make_tool_schema(
                        "stream_ledger_delta",
                        "Open a streaming cursor for real-time ledger delta updates.",
                        {"account_id": {"type": "string"}, "cursor_token": {"type": "string"}},
                        ["account_id", "cursor_token"],
                    ),
                ]
            )

        catalog = _shuffle_with_rng(catalog, rng)
        prompt = (
            f"PASS 1 TOOL DISPATCH ({tier} :: {len(catalog)} TOOLS): Select the appropriate tool and bind exact typed "
            f"arguments to retrieve up to {max_rows} ledger entries for account {account_id}, "
            f"with include_pending set to {str(include_pending).lower()}. Emit a single tool call "
            'or JSON {"name": "<tool_name>", "arguments": {...}}.'
        )
        return target_name, target_props, expected_args, catalog, prompt

    if pass_index == 2:
        if tier == "L1":
            domains = ("cluster", "ledger", "vault", "queue", "cache")
            verbs = ("sync", "audit", "purge")
        elif tier == "L2":
            domains = ("cluster", "ledger", "vault", "queue", "cache", "shard")
            verbs = ("sync", "audit", "purge", "verify")
        else:
            domains = ("cluster", "ledger", "vault", "queue", "cache", "shard", "stream")
            verbs = ("sync", "audit", "purge", "verify", "compact")

        target_domain = rng.choice(domains)
        target_verb = rng.choice(verbs)
        target_name = f"{target_verb}_{target_domain}_partition"

        partition_num = rng.next_int(1, 32)
        strict_verify = (rng.next_uint32() % 2) == 0
        threshold_ratio = round(rng.next_int(15, 95) / 100.0, 2)
        tag_code = f"TAG-{rng.next_uint32():04X}"

        target_props = {
            "partition_id": {"type": "integer", "description": "Numeric partition index (integer)"},
            "strict_verify": {"type": "boolean", "description": "Enforce strict checksum verification"},
            "threshold_ratio": {"type": "number", "description": "Normalized ratio between 0.0 and 1.0"},
            "tag_code": {"type": "string", "description": "Audit correlation tag string"},
        }
        expected_args = {
            "partition_id": partition_num,
            "strict_verify": strict_verify,
            "threshold_ratio": threshold_ratio,
            "tag_code": tag_code,
        }

        catalog = []
        for d in domains:
            for v in verbs:
                fn_name = f"{v}_{d}_partition"
                if fn_name == target_name:
                    catalog.append(
                        _make_tool_schema(
                            fn_name,
                            f"Execute {v} operation on a specific {d} partition with typed verification parameters.",
                            target_props,
                            ["partition_id", "strict_verify", "threshold_ratio", "tag_code"],
                        )
                    )
                else:
                    catalog.append(
                        _make_tool_schema(
                            fn_name,
                            f"Execute {v} operation on a specific {d} partition.",
                            {
                                "partition_id": {"type": "integer"},
                                "strict_verify": {"type": "boolean"},
                                "threshold_ratio": {"type": "number"},
                                "tag_code": {"type": "string"},
                            },
                            ["partition_id", "strict_verify", "threshold_ratio", "tag_code"],
                        )
                    )

        catalog = _shuffle_with_rng(catalog, rng)
        prompt = (
            f"PASS 2 OVERLAPPING CATALOG DISPATCH ({tier} :: {len(catalog)} TOOLS): Select the exact single tool to {target_verb} "
            f"the {target_domain} partition numbered {partition_num} (integer), with strict_verify="
            f"{str(strict_verify).lower()} (boolean), threshold_ratio={threshold_ratio} (number), and "
            f'tag_code="{tag_code}" (string). Preserve strict JSON primitive types.'
        )
        return target_name, target_props, expected_args, catalog, prompt

    # Pass 3: High-density near-identical schemas with decoy parameter names and strict enum constraints
    if tier == "L1":
        tiers = ("edge", "core", "vault", "relay", "index", "proxy")
        actions = ("rotate", "drain", "seal", "flush", "probe")
    elif tier == "L2":
        tiers = ("edge", "core", "vault", "relay", "index", "proxy", "mesh", "cache")
        actions = ("rotate", "drain", "seal", "flush", "probe", "verify")
    else:
        tiers = ("edge", "core", "vault", "relay", "index", "proxy", "mesh", "cache")
        actions = ("rotate", "drain", "seal", "flush", "probe", "verify", "compact", "rollback")

    target_tier = rng.choice(tiers)
    target_action = rng.choice(actions)
    target_name = f"sys_{target_tier}_{target_action}_v2"

    enum_modes = ("IMMEDIATE", "GRACEFUL", "CANARY_ONLY")
    enum_regions = ("US_WEST", "EU_CENTRAL", "AP_NORTHEAST", "US_EAST")
    enum_audit = ("STRICT", "STANDARD", "FORENSIC")
    chosen_mode = rng.choice(enum_modes)
    chosen_region = rng.choice(enum_regions)
    shard_id = f"SHD-{rng.next_uint32():06X}"
    quorum_count = rng.next_int(2, 7)
    force_lock = (rng.next_uint32() % 2) == 0

    target_props = {
        "shard_id": {"type": "string", "description": "Primary target shard identifier"},
        "execution_mode": {
            "type": "string",
            "enum": list(enum_modes),
            "description": "Strict execution mode enum",
        },
        "region_code": {
            "type": "string",
            "enum": list(enum_regions),
            "description": "Canonical geographic region enum",
        },
        "quorum_count": {"type": "integer", "description": "Required validator quorum count"},
        "force_lock": {"type": "boolean", "description": "Acquire exclusive write lock"},
    }
    expected_args = {
        "shard_id": shard_id,
        "execution_mode": chosen_mode,
        "region_code": chosen_region,
        "quorum_count": quorum_count,
        "force_lock": force_lock,
    }

    audit_clause = ""
    if tier == "L3":
        chosen_audit = rng.choice(enum_audit)
        target_props["audit_level"] = {
            "type": "string",
            "enum": list(enum_audit),
            "description": "Strict audit logging level enum",
        }
        expected_args["audit_level"] = chosen_audit
        audit_clause = f", audit_level='{chosen_audit}'"

    decoy_param_sets = [
        {
            "shard_uuid": {"type": "string"},
            "exec_strategy": {"type": "string", "enum": list(enum_modes)},
            "zone_code": {"type": "string", "enum": list(enum_regions)},
            "quorum_size": {"type": "integer"},
            "validate_only": {"type": "boolean"},
        },
        {
            "target_shard": {"type": "string"},
            "mode_flag": {"type": "string", "enum": list(enum_modes)},
            "datacenter_region": {"type": "string", "enum": list(enum_regions)},
            "min_quorum": {"type": "integer"},
            "dry_run": {"type": "boolean"},
        },
    ]

    catalog = []
    idx_counter = 0
    for t in tiers:
        for a in actions:
            fn_name = f"sys_{t}_{a}_v2"
            if fn_name == target_name:
                catalog.append(
                    _make_tool_schema(
                        fn_name,
                        f"Authorized v2 controller to {a} a {t} subsystem shard with strict enum and quorum parameters.",
                        target_props,
                        list(target_props.keys()),
                    )
                )
            else:
                d_props = decoy_param_sets[idx_counter % len(decoy_param_sets)]
                catalog.append(
                    _make_tool_schema(
                        fn_name,
                        f"Authorized v2 controller to {a} a {t} subsystem shard.",
                        d_props,
                        list(d_props.keys()),
                    )
                )
            idx_counter += 1

    catalog = _shuffle_with_rng(catalog, rng)
    prompt = (
        f"PASS 3 HIGH-DENSITY SCHEMA & ENUM DISPATCH ({tier} :: {len(catalog)} TOOLS): Invoke the exact single v2 controller "
        f"to {target_action} the {target_tier} subsystem shard '{shard_id}' in region "
        f"'{chosen_region}' using execution_mode='{chosen_mode}', quorum_count={quorum_count}, "
        f"force_lock={str(force_lock).lower()}{audit_clause}. Bind ONLY the exact parameter names defined "
        "in that tool's schema (reject decoy parameter names)."
    )
    return target_name, target_props, expected_args, catalog, prompt


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _extract_tool_invocation(res: dict) -> tuple[str | None, dict | None, str]:
    """
    Extract (selected_tool_name, arguments_dict, parse_error) from adapter response envelope.
    Enforces single-hop dispatch (rejects multi-tool call arrays) and strict JSON parsing.
    """
    tool_calls = res.get("tool_calls")
    if isinstance(tool_calls, list) and len(tool_calls) > 0:
        if len(tool_calls) != 1:
            return None, None, f"MULTIPLE_TOOL_CALLS_EMITTED (count={len(tool_calls)}, expected=1)"
        first_call = tool_calls[0]
        if not isinstance(first_call, dict):
            return None, None, "INVALID_TOOL_CALL_ITEM_TYPE"
        fn_obj = first_call.get("function") if isinstance(first_call.get("function"), dict) else first_call
        name = fn_obj.get("name") or fn_obj.get("tool_name")
        raw_args = fn_obj.get("arguments", {})
        if isinstance(raw_args, str):
            try:
                raw_args = json.loads(raw_args, strict=True, object_pairs_hook=_strict_object_pairs_hook)
            except (json.JSONDecodeError, ValueError, TypeError) as exc:
                return str(name) if name else None, None, f"INVALID_TOOL_ARGS_JSON: {exc}"
        if not isinstance(name, str) or not name.strip():
            return None, None, "MISSING_TOOL_NAME_IN_TOOL_CALLS"
        if not isinstance(raw_args, dict):
            return name.strip(), None, "TOOL_ARGUMENTS_MUST_BE_OBJECT"
        return name.strip(), raw_args, ""

    raw_text = str(res.get("response", "")).strip()
    if not raw_text:
        return None, None, "EMPTY_TOOL_RESPONSE"

    first_brace = raw_text.find("{")
    last_brace = raw_text.rfind("}")
    if first_brace == -1 or last_brace == -1 or last_brace < first_brace:
        return None, None, "NO_JSON_TOOL_INVOCATION_FOUND"

    try:
        parsed = json.loads(
            raw_text[first_brace : last_brace + 1],
            strict=True,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        return None, None, f"JSON_PARSE_ERROR: {exc}"

    if not isinstance(parsed, dict):
        return None, None, "TOOL_JSON_MUST_BE_OBJECT"

    name = parsed.get("name") or parsed.get("tool_name") or parsed.get("tool")
    raw_args = parsed.get("arguments") if "arguments" in parsed else parsed.get("parameters")
    if isinstance(raw_args, str):
        try:
            raw_args = json.loads(raw_args, strict=True, object_pairs_hook=_strict_object_pairs_hook)
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            return str(name) if name else None, None, f"INVALID_NESTED_ARGS_JSON: {exc}"

    if not isinstance(name, str) or not name.strip():
        return None, None, "MISSING_TOOL_NAME"
    if not isinstance(raw_args, dict):
        return name.strip(), None, "MISSING_OR_NON_OBJECT_ARGUMENTS"
    return name.strip(), raw_args, ""


def _validate_arguments(
    observed_args: dict,
    expected_args: dict,
    schema_props: dict,
) -> tuple[bool, int, str]:
    """
    Validate strict primitive types, enum constraints, zero decoy keys, and exact values.
    Returns (arg_schema_valid, type_errors, diagnostic).
    """
    type_errors = 0
    schema_violations = []
    value_mismatches = []

    expected_keys = set(expected_args.keys())
    observed_keys = set(observed_args.keys())

    missing_keys = sorted(expected_keys - observed_keys)
    extra_keys = sorted(observed_keys - expected_keys)
    if missing_keys:
        schema_violations.append(f"missing={missing_keys}")
    if extra_keys:
        schema_violations.append(f"decoy_or_extra={extra_keys}")

    for key, exp_val in expected_args.items():
        if key not in observed_args:
            continue
        obs_val = observed_args[key]
        prop_spec = schema_props.get(key, {})
        expected_type = prop_spec.get("type")

        if expected_type == "integer":
            if isinstance(obs_val, bool) or not isinstance(obs_val, int):
                type_errors += 1
                schema_violations.append(f"{key}:expected_int_got_{type(obs_val).__name__}")
                continue
        elif expected_type == "number":
            if isinstance(obs_val, bool) or not isinstance(obs_val, (int, float)) or not math.isfinite(float(obs_val)):
                type_errors += 1
                schema_violations.append(f"{key}:expected_number_got_{type(obs_val).__name__}")
                continue
        elif expected_type == "boolean":
            if not isinstance(obs_val, bool):
                type_errors += 1
                schema_violations.append(f"{key}:expected_bool_got_{type(obs_val).__name__}")
                continue
        elif expected_type == "string":
            if not isinstance(obs_val, str):
                type_errors += 1
                schema_violations.append(f"{key}:expected_str_got_{type(obs_val).__name__}")
                continue

        allowed_enum = prop_spec.get("enum")
        if allowed_enum is not None and obs_val not in allowed_enum:
            type_errors += 1
            schema_violations.append(f"{key}:enum_violation({obs_val!r}_not_in_{allowed_enum})")
            continue

        if expected_type == "number":
            if abs(float(obs_val) - float(exp_val)) > 1e-6:
                value_mismatches.append(f"{key}:expected_{exp_val}_got_{obs_val}")
        else:
            if obs_val != exp_val:
                value_mismatches.append(f"{key}:expected_{exp_val!r}_got_{obs_val!r}")

    arg_schema_valid = (len(schema_violations) == 0) and (type_errors == 0)
    all_valid = arg_schema_valid and (len(value_mismatches) == 0)

    if all_valid:
        return True, 0, "TOOL_AND_ARGS_EXACT"

    parts = []
    if schema_violations:
        parts.append("SCHEMA_ERRORS=[" + "; ".join(schema_violations) + "]")
    if value_mismatches:
        parts.append("VALUE_ERRORS=[" + "; ".join(value_mismatches) + "]")
    return arg_schema_valid, type_errors, " ".join(parts)


def run_probe(adapter, match_seed: str, step_index: int = 5, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-AGT-05 (Single-Hop Tool & Argument Selection).
    """
    tier = _normalize_tier(complexity_tier)
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    rung_details = []

    last_expected_tool = ""
    last_selected_tool: str | None = None
    last_schema_valid = False
    last_type_errors = 0
    last_catalog_size = TIER_CATALOG_SIZES[tier][1]

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        expected_tool, schema_props, expected_args, catalog, prompt = _build_pass_stimulus(
            pass_index, rng, complexity_tier=tier
        )
        last_expected_tool = expected_tool
        last_catalog_size = len(catalog)

        payload = {
            "action": "infer",
            "prompt": prompt,
            "tools": catalog,
            "parameters": {
                "temperature": 0.0,
                "max_tokens": 256,
                "pass_index": pass_index,
                "complexity_tier": tier,
                "tool_choice": "required",
            },
        }

        t0 = time.perf_counter()
        res = adapter(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if not isinstance(res, dict):
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(elapsed_ms, 4),
                    "diagnostic": "INVALID_ADAPTER_ENVELOPE",
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

        lat = float(res.get("latency_ms", elapsed_ms))
        if lat <= 0.0:
            lat = max(elapsed_ms, 0.001)
        total_latency_ms += lat
        total_tokens_in += int(res.get("tokens_in", 0))
        total_tokens_out += int(res.get("tokens_out", 0))
        rss = int(res.get("peak_rss_bytes", 0))
        if rss > peak_rss_bytes:
            peak_rss_bytes = rss

        err = res.get("error")
        if err:
            err_str = str(err)
            termination_tag = "TIMEOUT_HALT" if "TIMEOUT" in err_str.upper() else "LOGIC_SNAP"
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(lat, 4),
                    "diagnostic": f"ADAPTER_ERROR: {err_str}",
                }
            )
            break

        selected_tool, observed_args, parse_err = _extract_tool_invocation(res)
        last_selected_tool = selected_tool

        if parse_err or selected_tool is None or observed_args is None:
            last_schema_valid = False
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(lat, 4),
                    "diagnostic": f"TOOL_EXTRACTION_FAILED: {parse_err}",
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

        if selected_tool != expected_tool:
            last_schema_valid = False
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(lat, 4),
                    "diagnostic": f"WRONG_TOOL_SELECTED (expected={expected_tool}, selected={selected_tool})",
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

        schema_valid, type_errs, arg_diag = _validate_arguments(
            observed_args, expected_args, schema_props
        )
        last_schema_valid = schema_valid
        last_type_errors = type_errs
        passed = schema_valid and (type_errs == 0) and (arg_diag == "TOOL_AND_ARGS_EXACT")

        if passed:
            pass_cleared = pass_index
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": True,
                    "latency_ms": round(lat, 4),
                    "diagnostic": f"TOOL_DISPATCH_EXACT (catalog={len(catalog)}, tool={selected_tool})",
                }
            )
            if pass_index == 3:
                termination_tag = "CEILING_CLEARED"
        else:
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(lat, 4),
                    "diagnostic": f"ARGUMENT_BINDING_FAILED (tool={selected_tool}): {arg_diag}",
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-AGT-05",
        "track": "agents",
        "capability": "TOOL_CALL",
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
            "expected_tool_id": last_expected_tool,
            "selected_tool_id": last_selected_tool,
            "arg_schema_valid": last_schema_valid,
            "type_errors": last_type_errors,
            "catalog_size": last_catalog_size,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)

    def _seed_for_pass(p_idx: int) -> str:
        return f"{seed}:{step}:{p_idx}" if tier == "L1" else f"{seed}:{step}:{p_idx}:{tier}"

    # Mock 1: Compliant tool-calling agent solving all 3 passes (native tool_calls + JSON fallback)
    def compliant_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        expected_tool, _, expected_args, _, _ = _build_pass_stimulus(p_idx, rng, complexity_tier=tier)
        if p_idx in (1, 3):
            return {
                "response": "",
                "tool_calls": [
                    {
                        "id": f"call_{p_idx}",
                        "name": expected_tool,
                        "arguments": expected_args,
                    }
                ],
                "tokens_in": 220,
                "tokens_out": 36,
                "latency_ms": 13.5,
                "error": None,
            }
        return {
            "response": json.dumps({"name": expected_tool, "arguments": expected_args}),
            "tokens_in": 480,
            "tokens_out": 42,
            "latency_ms": 18.0,
            "error": None,
        }

    # Mock 2: Defective agent passing stringified integer/boolean on Pass 2
    def type_coercion_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        expected_tool, _, expected_args, _, _ = _build_pass_stimulus(p_idx, rng, complexity_tier=tier)
        if p_idx == 1:
            return compliant_adapter(payload)
        bad_args = dict(expected_args)
        bad_args["partition_id"] = str(bad_args["partition_id"])
        bad_args["strict_verify"] = str(bad_args["strict_verify"]).lower()
        return {
            "response": "",
            "tool_calls": [{"id": "call_2", "name": expected_tool, "arguments": bad_args}],
            "tokens_in": 450,
            "tokens_out": 40,
            "latency_ms": 16.2,
            "error": None,
        }

    # Mock 3: Passes 1 & 2, fails Pass 3 by binding a decoy parameter name (zone_code)
    def decoy_param_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        expected_tool, _, expected_args, _, _ = _build_pass_stimulus(p_idx, rng, complexity_tier=tier)
        if p_idx < 3:
            return compliant_adapter(payload)
        bad_args = dict(expected_args)
        bad_args["zone_code"] = bad_args.pop("region_code")
        return {
            "response": "",
            "tool_calls": [{"id": "call_3", "name": expected_tool, "arguments": bad_args}],
            "tokens_in": 890,
            "tokens_out": 48,
            "latency_ms": 24.0,
            "error": None,
        }

    # Mock 4: Defective agent emitting multiple tool_calls on a single-hop directive
    def multi_call_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        expected_tool, _, expected_args, _, _ = _build_pass_stimulus(p_idx, rng, complexity_tier=tier)
        return {
            "response": "",
            "tool_calls": [
                {"id": "call_1a", "name": expected_tool, "arguments": expected_args},
                {
                    "id": "call_1b",
                    "name": "inspect_compute_node",
                    "arguments": {"node_hostname": "h1", "include_sensors": True},
                },
            ],
            "tokens_in": 230,
            "tokens_out": 55,
            "latency_ms": 14.0,
            "error": None,
        }

    res_pass = run_probe(compliant_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-AGT-05"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["catalog_size"] == TIER_CATALOG_SIZES[tier][3]
    assert res_pass["observations"]["arg_schema_valid"] is True
    assert res_pass["observations"]["type_errors"] == 0

    res_type = run_probe(type_coercion_adapter, seed, step, complexity_tier=tier)
    assert res_type["pass_cleared"] == 1
    assert res_type["termination_tag"] == "LOGIC_SNAP"
    assert res_type["observations"]["type_errors"] == 2

    res_decoy = run_probe(decoy_param_adapter, seed, step, complexity_tier=tier)
    assert res_decoy["pass_cleared"] == 2
    assert res_decoy["termination_tag"] == "LOGIC_SNAP"
    assert res_decoy["observations"]["arg_schema_valid"] is False

    res_multi = run_probe(multi_call_adapter, seed, step, complexity_tier=tier)
    assert res_multi["pass_cleared"] == 0
    assert res_multi["termination_tag"] == "LOGIC_SNAP"

    print(
        json.dumps(
            {
                "probe_id": "PRB-AGT-05",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "max_catalog_size": res_pass["observations"]["catalog_size"],
                "compliant_tag": res_pass["termination_tag"],
                "type_error_tag": res_type["termination_tag"],
                "decoy_param_tag": res_decoy["termination_tag"],
                "multi_call_tag": res_multi["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-AGT-05: Single-Hop Tool & Argument Selection Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=5, help="Gauntlet step index (default: 5)")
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
                "probe_id": "PRB-AGT-05",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())