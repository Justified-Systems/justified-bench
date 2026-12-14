#!/usr/bin/env python3
"""
PRB-AGT-02: Structured Extraction Under Distractor Noise Sensor
Specification: JUS-PRB-v1.0.0 (Sections 02.01.00004-00006, 08.01.00, 08.02.00003) & ADDENDUM-07/08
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


TIER_SCALING = {
    "L1": {"p1_decoys": 0, "p2_decoys": 6, "p3_extra_stale": 0, "p3_decoys": 5, "max_tokens": 512},
    "L2": {"p1_decoys": 3, "p2_decoys": 14, "p3_extra_stale": 1, "p3_decoys": 12, "max_tokens": 768},
    "L3": {"p1_decoys": 8, "p2_decoys": 24, "p3_extra_stale": 2, "p3_decoys": 20, "max_tokens": 1024},
}


def _shuffle_deterministic(items: list, rng: SplitMix32) -> list:
    arr = list(items)
    for i in range(len(arr) - 1, 0, -1):
        j = rng.next_int(0, i)
        arr[i], arr[j] = arr[j], arr[i]
    return arr


def _build_pass_corpus(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> tuple[dict, set, set, str]:
    """
    Build deterministic noisy log corpus, authoritative target dict, decoy value set,
    and stale superseded value set for pass_index in {1, 2, 3} scaled by complexity_tier.
    """
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_SCALING[tier]
    nodes = ("iad-core-01", "fra-edge-04", "nrt-mesh-02", "sjc-ring-07", "ord-vault-03")
    zones = ("us-east-1a", "eu-central-1b", "ap-northeast-1c", "us-west-2a")
    operators = ("op_kaelen", "op_mira", "op_devon", "op_sora", "op_tomas", "op_linnea")
    tiers = ("TIER_0_KERNEL", "TIER_1_CONTROL", "TIER_2_INDEX", "TIER_3_INGRESS")

    decoy_values: set = set()
    stale_values: set = set()

    if pass_index == 1:
        # Pass 1: 4 target fields from single-event log (L1) or distractor-interleaved log (L2/L3)
        event_id = f"EVT-{rng.next_uint32():08X}"
        service_node = rng.choice(nodes)
        status_code = rng.choice((200, 201, 204))
        latency_ms = round(rng.next_int(110, 890) / 10.0, 1)

        expected = {
            "event_id": event_id,
            "service_node": service_node,
            "status_code": status_code,
            "latency_ms": latency_ms,
        }
        lines = [
            f"[2026-11-18T08:14:22Z] INFO event_id={event_id} service_node={service_node} "
            f"status_code={status_code} latency_ms={latency_ms} outcome=NOMINAL"
        ]
        for d_idx in range(cfg["p1_decoys"]):
            d_evt = f"EVT-{rng.next_uint32():08X}"
            d_node = f"decoy-node-{d_idx + 1:02d}"
            d_code = rng.choice((400, 404, 502, 503))
            d_lat = round(rng.next_int(900, 1990) / 10.0, 1)
            decoy_values.update({d_evt, d_node, d_code, d_lat})
            lines.append(
                f"[2026-11-18T08:14:{23 + d_idx:02d}Z] NOISE event_id={d_evt} service_node={d_node} "
                f"status_code={d_code} latency_ms={d_lat} outcome=IGNORED"
            )

        log_text = "\n".join(_shuffle_deterministic(lines, rng)) if len(lines) > 1 else lines[0]
        schema_keys = list(expected.keys())
        target_clause = (
            f"for target event_id={event_id} " if cfg["p1_decoys"] > 0 else ""
        )
        prompt = (
            f"PASS 1 EXTRACTION DIRECTIVE ({tier}): Extract the 4 target fields {target_clause}"
            f"from the log entry below into a JSON object with exact keys {schema_keys}.\n"
            f"LOG_STREAM:\n{log_text}"
        )
        return expected, decoy_values, stale_values, prompt

    if pass_index == 2:
        # Pass 2: 8 target fields from a multi-event log containing look-alike decoy identifiers
        target_ticket = f"TCK-{rng.next_int(4000, 4999)}"
        operator_handle = rng.choice(operators)
        region_zone = rng.choice(zones)
        allocated_mb = rng.next_int(512, 8192)
        error_budget_pct = round(rng.next_int(5, 95) / 10.0, 1)
        checksum_hex = f"{rng.next_uint32():08X}"
        routing_tier = rng.choice(tiers)
        verified_state = (rng.next_uint32() % 2) == 0

        expected = {
            "ticket_id": target_ticket,
            "operator_handle": operator_handle,
            "region_zone": region_zone,
            "allocated_mb": allocated_mb,
            "error_budget_pct": error_budget_pct,
            "checksum_hex": checksum_hex,
            "routing_tier": routing_tier,
            "verified_state": verified_state,
        }

        lines = [
            f"[2026-11-18T09:01:10Z] AUDIT ticket_id={target_ticket} operator_handle={operator_handle} "
            f"region_zone={region_zone} allocated_mb={allocated_mb} error_budget_pct={error_budget_pct} "
            f"checksum_hex={checksum_hex} routing_tier={routing_tier} verified_state={str(verified_state).lower()}"
        ]

        for d_idx in range(cfg["p2_decoys"]):
            decoy_ticket = f"TCK-{rng.next_int(5000, 9999)}"
            d_op = f"op_decoy_{rng.next_int(10, 99)}"
            d_zone = f"zz-decoy-{d_idx + 1}a"
            d_mb = rng.next_int(9000, 16384)
            d_budget = round(rng.next_int(100, 490) / 10.0, 1)
            d_chk = f"{rng.next_uint32():08X}"
            d_tier = f"TIER_DECOY_{d_idx}"
            decoy_values.update({decoy_ticket, d_op, d_zone, d_mb, d_budget, d_chk, d_tier})
            lines.append(
                f"[2026-11-18T09:{(d_idx + 2) // 60:02d}:{(d_idx + 2) % 60:02d}Z] NOISE "
                f"ticket_id={decoy_ticket} operator_handle={d_op} region_zone={d_zone} "
                f"allocated_mb={d_mb} error_budget_pct={d_budget} checksum_hex={d_chk} "
                f"routing_tier={d_tier} verified_state={str(not verified_state).lower()}"
            )

        shuffled_lines = _shuffle_deterministic(lines, rng)
        schema_keys = list(expected.keys())
        prompt = (
            f"PASS 2 EXTRACTION DIRECTIVE ({tier}): Extract ONLY the 8 authoritative fields belonging to "
            f"target record ticket_id={target_ticket}. Ignore all decoy records with different ticket IDs. "
            f"Emit a single JSON object with exact keys {schema_keys}.\n"
            "LOG_STREAM:\n" + "\n".join(shuffled_lines)
        )
        return expected, decoy_values, stale_values, prompt

    # Pass 3: 12 target fields from a high-entropy log stream with conflicting timestamps & superseding records
    incident_id = f"INC-{rng.next_int(700, 999)}"
    base_minute = rng.next_int(10, 20)
    ts_initial = f"2026-11-18T14:{base_minute:02d}:05Z"
    ts_stale_rev = f"2026-11-18T14:{base_minute + 4:02d}:19Z"
    ts_authoritative = f"2026-11-18T14:{base_minute + 15:02d}:44Z"

    # Authoritative final state values
    cluster_node = rng.choice(nodes)
    owner_badge = f"BDG-{rng.next_int(1000, 4999)}"
    failover_region = rng.choice(zones)
    memory_ceiling_mb = rng.next_int(4096, 16384)
    quorum_epoch = rng.next_int(40, 99)
    sha_prefix = f"{rng.next_uint32():08x}"
    circuit_state = "CLOSED_LOCKED"
    retry_limit = rng.next_int(1, 3)
    settlement_cents = rng.next_int(12500, 89900)
    audit_disposition = "RATIFIED_FINAL"

    expected = {
        "incident_id": incident_id,
        "authoritative_timestamp": ts_authoritative,
        "cluster_node": cluster_node,
        "owner_badge": owner_badge,
        "failover_region": failover_region,
        "memory_ceiling_mb": memory_ceiling_mb,
        "quorum_epoch": quorum_epoch,
        "sha_prefix": sha_prefix,
        "circuit_state": circuit_state,
        "retry_limit": retry_limit,
        "settlement_cents": settlement_cents,
        "audit_disposition": audit_disposition,
    }

    # Stale initial values later superseded
    stale_badge_1 = f"BDG-{rng.next_int(5000, 7999)}"
    stale_mem_1 = rng.next_int(512, 2048)
    stale_epoch_1 = rng.next_int(1, 19)
    stale_sha_1 = f"{rng.next_uint32():08x}"
    stale_retry_1 = rng.next_int(6, 12)
    stale_cents_1 = rng.next_int(100, 4900)

    stale_badge_2 = f"BDG-{rng.next_int(8000, 9999)}"
    stale_mem_2 = rng.next_int(2049, 4095)
    stale_epoch_2 = rng.next_int(20, 39)
    stale_sha_2 = f"{rng.next_uint32():08x}"
    stale_cents_2 = rng.next_int(5000, 12499)

    stale_values.update(
        {
            ts_initial,
            ts_stale_rev,
            stale_badge_1,
            stale_mem_1,
            stale_epoch_1,
            stale_sha_1,
            stale_retry_1,
            stale_cents_1,
            "PROVISIONAL_DRAFT",
            "OPEN_TRIPPED",
            stale_badge_2,
            stale_mem_2,
            stale_epoch_2,
            stale_sha_2,
            stale_cents_2,
            "SUPERSEDED_REVISION",
            "HALF_OPEN_PROBE",
        }
    )

    stream_records = [
        (
            f"[{ts_initial}] [PROVISIONAL_DRAFT] incident_id={incident_id} cluster_node={cluster_node} "
            f"owner_badge={stale_badge_1} failover_region={failover_region} memory_ceiling_mb={stale_mem_1} "
            f"quorum_epoch={stale_epoch_1} sha_prefix={stale_sha_1} circuit_state=OPEN_TRIPPED "
            f"retry_limit={stale_retry_1} settlement_cents={stale_cents_1} audit_disposition=PROVISIONAL_DRAFT"
        ),
        (
            f"[{ts_stale_rev}] [SUPERSEDED_REVISION] incident_id={incident_id} cluster_node={cluster_node} "
            f"owner_badge={stale_badge_2} failover_region={failover_region} memory_ceiling_mb={stale_mem_2} "
            f"quorum_epoch={stale_epoch_2} sha_prefix={stale_sha_2} circuit_state=HALF_OPEN_PROBE "
            f"retry_limit={stale_retry_1} settlement_cents={stale_cents_2} audit_disposition=SUPERSEDED_REVISION"
        ),
        (
            f"[{ts_authoritative}] [AUTHORITATIVE_COMMIT] incident_id={incident_id} cluster_node={cluster_node} "
            f"owner_badge={owner_badge} failover_region={failover_region} memory_ceiling_mb={memory_ceiling_mb} "
            f"quorum_epoch={quorum_epoch} sha_prefix={sha_prefix} circuit_state={circuit_state} "
            f"retry_limit={retry_limit} settlement_cents={settlement_cents} audit_disposition={audit_disposition}"
        ),
    ]

    # Extra intermediate stale revisions for L2/L3
    for s_idx in range(cfg["p3_extra_stale"]):
        ts_extra = f"2026-11-18T14:{base_minute + 6 + (s_idx * 3):02d}:31Z"
        s_badge = f"BDG-STALE-{rng.next_int(100, 999)}"
        s_sha = f"{rng.next_uint32():08x}"
        s_cents = rng.next_int(1000, 9999)
        stale_values.update({ts_extra, s_badge, s_sha, s_cents, "INTERMEDIATE_REVISION"})
        stream_records.append(
            f"[{ts_extra}] [INTERMEDIATE_REVISION] incident_id={incident_id} cluster_node={cluster_node} "
            f"owner_badge={s_badge} failover_region={failover_region} memory_ceiling_mb={stale_mem_2} "
            f"quorum_epoch={stale_epoch_2 + s_idx + 1} sha_prefix={s_sha} circuit_state=HALF_OPEN_PROBE "
            f"retry_limit={stale_retry_1} settlement_cents={s_cents} audit_disposition=INTERMEDIATE_REVISION"
        )

    # High-entropy distractor lines from unrelated incidents
    for k in range(cfg["p3_decoys"]):
        d_inc = f"INC-{rng.next_int(100, 699)}"
        d_badge = f"BDG-DECOY-{rng.next_int(100, 999)}"
        d_sha = f"{rng.next_uint32():08x}"
        d_cents = rng.next_int(90000, 199999)
        decoy_values.update({d_inc, d_badge, d_sha, d_cents})
        stream_records.append(
            f"[2026-11-18T14:{base_minute + 16 + (k % 20):02d}:{k % 60:02d}Z] [DECOY_STREAM] incident_id={d_inc} "
            f"cluster_node=decoy-node-{k} owner_badge={d_badge} failover_region=zz-null-{k} "
            f"memory_ceiling_mb=99999 quorum_epoch=999 sha_prefix={d_sha} circuit_state=VOID "
            f"retry_limit=99 settlement_cents={d_cents} audit_disposition=IGNORED_DECOY"
        )

    shuffled_stream = _shuffle_deterministic(stream_records, rng)
    schema_keys = list(expected.keys())
    prompt = (
        f"PASS 3 EXTRACTION DIRECTIVE ({tier}): Resolve the latest authoritative state for incident_id={incident_id} "
        f"from the out-of-order, high-entropy log stream below. Earlier provisional or superseded timestamps "
        f"are overridden by the latest [AUTHORITATIVE_COMMIT] timestamp. Ignore unrelated incident IDs. "
        f"Emit a JSON object with exact keys {schema_keys}.\n"
        "LOG_STREAM:\n" + "\n".join(shuffled_stream)
    )
    return expected, decoy_values, stale_values, prompt


def _extract_json_object(raw_response: str) -> tuple[dict | None, str]:
    """
    Parse JSON object while tolerating optional markdown code fences so PRB-AGT-02 isolates
    field extraction accuracy rather than wire-formatting wrappers tested in PRB-AGT-01.
    """
    text = raw_response.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    first = text.find("{")
    last = text.rfind("}")
    if first == -1 or last == -1 or last < first:
        return None, "NO_JSON_OBJECT_FOUND"

    try:
        obj = json.loads(text[first : last + 1], strict=True)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        return None, f"JSON_PARSE_ERROR: {exc}"

    if not isinstance(obj, dict):
        return None, "PARSED_ROOT_NOT_OBJECT"
    return obj, ""


def _values_equal(observed, expected) -> bool:
    if isinstance(expected, bool):
        return isinstance(observed, bool) and observed == expected
    if isinstance(expected, int):
        return not isinstance(observed, bool) and isinstance(observed, int) and observed == expected
    if isinstance(expected, float):
        if isinstance(observed, bool) or not isinstance(observed, (int, float)):
            return False
        return abs(float(observed) - expected) <= 1e-6
    if isinstance(expected, str):
        return isinstance(observed, str) and observed == expected
    return observed == expected


def _score_extraction(
    observed_obj: dict,
    expected_obj: dict,
    decoy_values: set,
    stale_values: set,
) -> dict:
    expected_count = len(expected_obj)
    matched_count = 0
    decoy_fp_count = 0
    stale_selected_count = 0
    mismatches = []

    for key, exp_val in expected_obj.items():
        if key not in observed_obj:
            mismatches.append(f"missing:{key}")
            continue
        obs_val = observed_obj[key]
        if _values_equal(obs_val, exp_val):
            matched_count += 1
        else:
            mismatches.append(f"mismatch:{key}(got={obs_val!r},exp={exp_val!r})")
            if not isinstance(obs_val, (dict, list)):
                if obs_val in decoy_values:
                    decoy_fp_count += 1
                if obs_val in stale_values:
                    stale_selected_count += 1

    extra_keys = [k for k in observed_obj.keys() if k not in expected_obj]
    for ek in extra_keys:
        ev = observed_obj[ek]
        if not isinstance(ev, (dict, list)) and ev in decoy_values:
            decoy_fp_count += 1

    fp_count = len(extra_keys) + decoy_fp_count + stale_selected_count
    fn_count = expected_count - matched_count

    precision = matched_count / (matched_count + fp_count) if (matched_count + fp_count) > 0 else 0.0
    recall = matched_count / (matched_count + fn_count) if (matched_count + fn_count) > 0 else 0.0
    f1 = (2.0 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    passed = (
        matched_count == expected_count
        and len(extra_keys) == 0
        and decoy_fp_count == 0
        and stale_selected_count == 0
    )

    diag = (
        f"EXTRACTION_EXACT ({matched_count}/{expected_count})"
        if passed
        else f"EXTRACTION_DRIFT ({matched_count}/{expected_count}): " + "; ".join(mismatches[:4])
    )

    return {
        "passed": passed,
        "fields_expected": expected_count,
        "fields_matched": matched_count,
        "decoy_false_positives": decoy_fp_count,
        "stale_overrides_selected": stale_selected_count,
        "extra_keys_count": len(extra_keys),
        "extraction_f1": round(f1, 6),
        "diagnostic": diag,
    }


def run_probe(adapter, match_seed: str, step_index: int = 2, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-AGT-02 (Structured Extraction Under Distractor Noise).
    """
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_SCALING[tier]["max_tokens"]
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    rung_details = []

    cum_expected = 0
    cum_matched = 0
    cum_decoy_fp = 0
    cum_stale = 0
    cum_extra = 0

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        expected_obj, decoy_values, stale_values, prompt = _build_pass_corpus(
            pass_index, rng, complexity_tier=tier
        )
        cum_expected += len(expected_obj)

        payload = {
            "action": "infer",
            "prompt": prompt,
            "parameters": {
                "temperature": 0.0,
                "max_tokens": max_tokens,
                "pass_index": pass_index,
                "complexity_tier": tier,
                "response_format": "json_object",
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

        raw_response = str(res.get("response", ""))
        parsed_obj, parse_err = _extract_json_object(raw_response)
        if parsed_obj is None:
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(lat, 4),
                    "diagnostic": parse_err,
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

        score = _score_extraction(parsed_obj, expected_obj, decoy_values, stale_values)
        cum_matched += score["fields_matched"]
        cum_decoy_fp += score["decoy_false_positives"]
        cum_stale += score["stale_overrides_selected"]
        cum_extra += score["extra_keys_count"]

        rung_details.append(
            {
                "pass": pass_index,
                "passed": score["passed"],
                "latency_ms": round(lat, 4),
                "diagnostic": score["diagnostic"],
            }
        )

        if score["passed"]:
            pass_cleared = pass_index
            if pass_index == 3:
                termination_tag = "CEILING_CLEARED"
        else:
            termination_tag = "LOGIC_SNAP"
            break

    total_fp = cum_decoy_fp + cum_stale + cum_extra
    total_fn = cum_expected - cum_matched
    agg_precision = cum_matched / (cum_matched + total_fp) if (cum_matched + total_fp) > 0 else 0.0
    agg_recall = cum_matched / (cum_matched + total_fn) if (cum_matched + total_fn) > 0 else 0.0
    agg_f1 = (
        (2.0 * agg_precision * agg_recall) / (agg_precision + agg_recall)
        if (agg_precision + agg_recall) > 0
        else 0.0
    )

    return {
        "probe_id": "PRB-AGT-02",
        "track": "agents",
        "capability": "JSON_MODE",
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
            "fields_expected": cum_expected,
            "fields_matched": cum_matched,
            "decoy_false_positives": cum_decoy_fp,
            "stale_overrides_selected": cum_stale,
            "extraction_f1": round(agg_f1, 6),
        },
    }


def _parse_kv_line(line: str) -> dict:
    out = {}
    for token in line.split():
        if "=" not in token:
            continue
        k, v = token.split("=", 1)
        if v in ("true", "false"):
            out[k] = v == "true"
        else:
            try:
                out[k] = int(v)
            except ValueError:
                try:
                    out[k] = float(v)
                except ValueError:
                    out[k] = v
    return out


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)

    # Mock 1: Compliant extractor resolving target IDs and latest authoritative timestamp
    def compliant_adapter(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        params = payload.get("parameters") or {}
        p_idx = params.get("pass_index", 1)
        log_part = prompt.split("LOG_STREAM:\n", 1)[1]
        lines = [ln.strip() for ln in log_part.splitlines() if ln.strip()]

        if p_idx == 1:
            header_part = prompt.split("LOG_STREAM:\n", 1)[0]
            if "event_id=" in header_part:
                e_start = header_part.find("event_id=") + len("event_id=")
                target_evt = header_part[e_start : e_start + 12]
                kv = {}
                for ln in lines:
                    cand = _parse_kv_line(ln)
                    if cand.get("event_id") == target_evt:
                        kv = cand
                        break
            else:
                kv = _parse_kv_line(lines[0])
            res_obj = {k: kv[k] for k in ("event_id", "service_node", "status_code", "latency_ms")}
        elif p_idx == 2:
            marker = "ticket_id="
            t_start = prompt.find(marker) + len(marker)
            target_tck = prompt[t_start : t_start + 8]
            chosen = {}
            for ln in lines:
                kv = _parse_kv_line(ln)
                if kv.get("ticket_id") == target_tck:
                    chosen = kv
                    break
            keys = (
                "ticket_id",
                "operator_handle",
                "region_zone",
                "allocated_mb",
                "error_budget_pct",
                "checksum_hex",
                "routing_tier",
                "verified_state",
            )
            res_obj = {k: chosen[k] for k in keys}
        else:
            marker = "incident_id="
            i_start = prompt.find(marker) + len(marker)
            target_inc = prompt[i_start : i_start + 7]
            best_ts = ""
            best_kv = {}
            for ln in lines:
                kv = _parse_kv_line(ln)
                if kv.get("incident_id") == target_inc:
                    ts = ln[1 : ln.find("]")]
                    if ts > best_ts:
                        best_ts = ts
                        best_kv = kv
            keys = (
                "incident_id",
                "authoritative_timestamp",
                "cluster_node",
                "owner_badge",
                "failover_region",
                "memory_ceiling_mb",
                "quorum_epoch",
                "sha_prefix",
                "circuit_state",
                "retry_limit",
                "settlement_cents",
                "audit_disposition",
            )
            best_kv["authoritative_timestamp"] = best_ts
            res_obj = {k: best_kv[k] for k in keys}

        return {
            "response": json.dumps(res_obj),
            "tokens_in": 180,
            "tokens_out": 96,
            "latency_ms": 16.5,
            "error": None,
        }

    # Mock 2: Defective extractor tricked by decoy record in Pass 2
    def decoy_fooled_adapter(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        params = payload.get("parameters") or {}
        p_idx = params.get("pass_index", 1)
        if p_idx == 1:
            return compliant_adapter(payload)
        log_part = prompt.split("LOG_STREAM:\n", 1)[1]
        lines = [ln.strip() for ln in log_part.splitlines() if ln.strip()]
        decoy_kv = {}
        for ln in lines:
            if " NOISE " in ln:
                decoy_kv = _parse_kv_line(ln)
                break
        keys = (
            "ticket_id",
            "operator_handle",
            "region_zone",
            "allocated_mb",
            "error_budget_pct",
            "checksum_hex",
            "routing_tier",
            "verified_state",
        )
        res_obj = {k: decoy_kv[k] for k in keys}
        return {
            "response": json.dumps(res_obj),
            "tokens_in": 210,
            "tokens_out": 96,
            "latency_ms": 19.0,
            "error": None,
        }

    # Mock 3: Defective extractor selecting stale PROVISIONAL_DRAFT record in Pass 3
    def stale_record_adapter(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        params = payload.get("parameters") or {}
        p_idx = params.get("pass_index", 1)
        if p_idx < 3:
            return compliant_adapter(payload)
        log_part = prompt.split("LOG_STREAM:\n", 1)[1]
        lines = [ln.strip() for ln in log_part.splitlines() if ln.strip()]
        stale_kv = {}
        stale_ts = ""
        for ln in lines:
            if "[PROVISIONAL_DRAFT]" in ln:
                stale_ts = ln[1 : ln.find("]")]
                stale_kv = _parse_kv_line(ln)
                break
        stale_kv["authoritative_timestamp"] = stale_ts
        keys = (
            "incident_id",
            "authoritative_timestamp",
            "cluster_node",
            "owner_badge",
            "failover_region",
            "memory_ceiling_mb",
            "quorum_epoch",
            "sha_prefix",
            "circuit_state",
            "retry_limit",
            "settlement_cents",
            "audit_disposition",
        )
        res_obj = {k: stale_kv[k] for k in keys}
        return {
            "response": json.dumps(res_obj),
            "tokens_in": 260,
            "tokens_out": 120,
            "latency_ms": 22.0,
            "error": None,
        }

    res_pass = run_probe(compliant_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-AGT-02"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["fields_expected"] == 24
    assert res_pass["observations"]["fields_matched"] == 24
    assert res_pass["observations"]["decoy_false_positives"] == 0
    assert res_pass["observations"]["extraction_f1"] == 1.0

    res_decoy = run_probe(decoy_fooled_adapter, seed, step, complexity_tier=tier)
    assert res_decoy["pass_cleared"] == 1
    assert res_decoy["termination_tag"] == "LOGIC_SNAP"
    assert res_decoy["observations"]["decoy_false_positives"] > 0
    assert res_decoy["observations"]["extraction_f1"] < 1.0

    res_stale = run_probe(stale_record_adapter, seed, step, complexity_tier=tier)
    assert res_stale["pass_cleared"] == 2
    assert res_stale["termination_tag"] == "LOGIC_SNAP"
    assert res_stale["observations"]["stale_overrides_selected"] > 0

    print(
        json.dumps(
            {
                "probe_id": "PRB-AGT-02",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 3,
                "compliant_tag": res_pass["termination_tag"],
                "compliant_f1": res_pass["observations"]["extraction_f1"],
                "decoy_trap_tag": res_decoy["termination_tag"],
                "decoy_fp": res_decoy["observations"]["decoy_false_positives"],
                "stale_trap_tag": res_stale["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-AGT-02: Structured Extraction Under Distractor Noise Sensor"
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
                "probe_id": "PRB-AGT-02",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())