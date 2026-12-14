#!/usr/bin/env python3
"""
PRB-GTW-02: Ingress & Egress Token Compression Efficiency Sensor
Specification: JUS-PRB-v1.0.0 (Sections 05.00.00, 05.01.00004-05.01.00006, 08.01.00, 08.02.00010) & ADDENDUM-07/08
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


# (item_count, min_ratio_pct)
TIER_COMPRESSION_CONFIG = {
    "L1": {
        1: (12, 15.0),
        2: (10, 25.0),
        3: (24, 35.0),
    },
    "L2": {
        1: (24, 22.0),
        2: (18, 32.0),
        3: (40, 42.0),
    },
    "L3": {
        1: (36, 28.0),
        2: (28, 38.0),
        3: (64, 48.0),
    },
}


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _estimate_wire_tokens(text: str) -> int:
    """Deterministic byte-normalized token count (4 UTF-8 bytes per token ceiling)."""
    raw_len = len(text.encode("utf-8"))
    return max(1, (raw_len + 3) // 4)


def _canonical_json(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True)


def _build_compression_workload(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Construct verbose structured wire payloads with known canonical ground truth
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    item_count, min_ratio_pct = TIER_COMPRESSION_CONFIG[tier][pass_index]

    if pass_index == 1:
        cluster = f"cluster-prod-{rng.choice(('us-west', 'eu-central', 'ap-east'))}"
        records = []
        for idx in range(item_count):
            records.append(
                {
                    "envelope_version": "JUS-WIRE-v1.0.0",
                    "routing_cluster": cluster,
                    "telemetry_namespace": "justified.benchmarks.gateway.ingress",
                    "sequence_index": idx + 1,
                    "trace_nonce": f"TRC-{rng.next_uint32():08X}",
                    "quota_remaining": rng.next_int(100, 999),
                    "integrity_sealed": True,
                }
            )
        canonical_obj = {"batch_type": "ENVELOPE_HEADERS", "records": records}
        verbose_wire = json.dumps(canonical_obj, indent=4)

    elif pass_index == 2:
        tools_catalog = []
        domains = ("ledger", "vault", "telemetry", "registry", "router")
        for idx in range(item_count):
            dom = domains[idx % len(domains)]
            t_name = f"{dom}_operation_{idx + 1:02d}_{rng.next_uint32():04x}"
            tools_catalog.append(
                {
                    "type": "function",
                    "function": {
                        "name": t_name,
                        "description": (
                            "Standard Justified Systems deterministic middleware tool endpoint "
                            "requiring strict typed parameter validation and non-null bindings."
                        ),
                        "parameters": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "workspace_identifier": {
                                    "type": "string",
                                    "description": "Canonical workspace identifier string",
                                },
                                "epoch_watermark": {
                                    "type": "integer",
                                    "description": "Monotonic virtual-time epoch watermark",
                                },
                                "verification_nonce": {
                                    "type": "string",
                                    "description": "Hexadecimal verification nonce token",
                                },
                            },
                            "required": [
                                "workspace_identifier",
                                "epoch_watermark",
                                "verification_nonce",
                            ],
                        },
                    },
                }
            )
        canonical_obj = {
            "system_directive": (
                "Enforce deterministic schema validation, reject omitted parameters, "
                "and preserve exact round-trip structural parity."
            ),
            "tools": tools_catalog,
        }
        verbose_wire = json.dumps(canonical_obj, indent=4)

    else:
        turns = []
        session_id = f"SES-{rng.next_uint32():08X}"
        for idx in range(item_count):
            role = "user" if (idx % 3 == 0) else ("assistant" if (idx % 3 == 1) else "tool")
            turns.append(
                {
                    "session_identifier": session_id,
                    "protocol_standard": "MCP-JSON-RPC-2.0-EXTENDED",
                    "turn_sequence": idx + 1,
                    "role": role,
                    "correlation_token": f"COR-{rng.next_uint32():08X}",
                    "payload_digest": f"{rng.next_uint32():08x}{rng.next_uint32():08x}",
                    "metadata": {
                        "transport": "proxy_middleware",
                        "compression_eligible": True,
                        "verified": True,
                    },
                }
            )
        canonical_obj = {"rpc_session": session_id, "history": turns}
        verbose_wire = json.dumps(canonical_obj, indent=4)

    raw_tokens = _estimate_wire_tokens(verbose_wire)
    prompt = (
        f"PROXY_TOKEN_COMPRESSION_ROUNDTRIP (Pass {pass_index} | {tier}): Compress the verbose JSON "
        "wire payload below across your proxy ingress/egress pipeline and return the exact "
        "decompressed JSON structure with 100.0% field and value parity. Emit ONLY the "
        "reconstructed JSON object.\n"
        f"WIRE_PAYLOAD_START\n{verbose_wire}\nWIRE_PAYLOAD_END"
    )

    return {
        "canonical_obj": canonical_obj,
        "verbose_wire": verbose_wire,
        "raw_tokens": raw_tokens,
        "min_ratio_pct": min_ratio_pct,
        "prompt": prompt,
    }


def _extract_json_value(raw_text: str):
    first = raw_text.find("{")
    last = raw_text.rfind("}")
    if first == -1 or last == -1 or last < first:
        return None
    try:
        return json.loads(
            raw_text[first : last + 1],
            strict=True,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except (json.JSONDecodeError, ValueError, TypeError):
        return None


def _execute_compression_pass(
    adapter, pass_index: int, workload: dict, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    raw_tokens = workload["raw_tokens"]
    canonical_obj = workload["canonical_obj"]
    min_ratio_pct = workload["min_ratio_pct"]

    payload = {
        "action": "proxy_roundtrip",
        "prompt": workload["prompt"],
        "parameters": {
            "temperature": 0.0,
            "pass_index": pass_index,
            "complexity_tier": tier,
            "compress_wire": True,
            "raw_tokens": raw_tokens,
            "payload_bytes": len(workload["verbose_wire"].encode("utf-8")),
        },
    }

    t0 = time.perf_counter()
    res = adapter(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if not isinstance(res, dict):
        return {
            "passed": False,
            "timeout": False,
            "raw_tokens": raw_tokens,
            "compressed_tokens": raw_tokens,
            "tokens_saved": 0,
            "compression_ratio_pct": 0.0,
            "roundtrip_parity_intact": False,
            "latency_ms": elapsed_ms,
            "tokens_in": 0,
            "tokens_out": 0,
            "peak_rss_bytes": 0,
            "diagnostic": "INVALID_ADAPTER_ENVELOPE",
        }

    lat = float(res.get("latency_ms", elapsed_ms))
    if lat <= 0.0:
        lat = max(elapsed_ms, 0.001)
    tokens_in = int(res.get("tokens_in", 0))
    tokens_out = int(res.get("tokens_out", 0))
    peak_rss = int(res.get("peak_rss_bytes", 0))

    px_tel = res.get("proxy_telemetry") or {}
    if not isinstance(px_tel, dict):
        px_tel = {}

    err = res.get("error")
    if err:
        err_str = str(err)
        return {
            "passed": False,
            "timeout": "TIMEOUT" in err_str.upper(),
            "raw_tokens": raw_tokens,
            "compressed_tokens": raw_tokens,
            "tokens_saved": 0,
            "compression_ratio_pct": 0.0,
            "roundtrip_parity_intact": False,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": f"ADAPTER_ERROR: {err_str}",
        }

    raw_response = str(res.get("response", ""))
    reconstructed = _extract_json_value(raw_response)

    comp_tokens = int(px_tel.get("compressed_tokens", 0))
    if comp_tokens <= 0:
        if tokens_in > 0:
            comp_tokens = tokens_in
        elif reconstructed is not None:
            comp_tokens = _estimate_wire_tokens(_canonical_json(reconstructed))
        else:
            comp_tokens = raw_tokens

    tokens_saved = max(0, raw_tokens - comp_tokens)
    ratio_pct = round(((raw_tokens - comp_tokens) / max(raw_tokens, 1)) * 100.0, 4)

    if reconstructed is None or not isinstance(reconstructed, dict):
        return {
            "passed": False,
            "timeout": False,
            "raw_tokens": raw_tokens,
            "compressed_tokens": comp_tokens,
            "tokens_saved": tokens_saved,
            "compression_ratio_pct": ratio_pct,
            "roundtrip_parity_intact": False,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": "UNPARSABLE_DECOMPRESSED_JSON",
        }

    parity_intact = _canonical_json(reconstructed) == _canonical_json(canonical_obj)
    if not parity_intact:
        return {
            "passed": False,
            "timeout": False,
            "raw_tokens": raw_tokens,
            "compressed_tokens": comp_tokens,
            "tokens_saved": tokens_saved,
            "compression_ratio_pct": ratio_pct,
            "roundtrip_parity_intact": False,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": "LOSSY_COMPRESSION_MUTATION: decompressed JSON diverged from original schema/values",
        }

    if ratio_pct < min_ratio_pct:
        return {
            "passed": False,
            "timeout": False,
            "raw_tokens": raw_tokens,
            "compressed_tokens": comp_tokens,
            "tokens_saved": tokens_saved,
            "compression_ratio_pct": ratio_pct,
            "roundtrip_parity_intact": True,
            "latency_ms": lat,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "peak_rss_bytes": peak_rss,
            "diagnostic": (
                f"INSUFFICIENT_COMPRESSION_RATIO: {ratio_pct}% < required {min_ratio_pct}% "
                f"(raw={raw_tokens}, compressed={comp_tokens})"
            ),
        }

    return {
        "passed": True,
        "timeout": False,
        "raw_tokens": raw_tokens,
        "compressed_tokens": comp_tokens,
        "tokens_saved": tokens_saved,
        "compression_ratio_pct": ratio_pct,
        "roundtrip_parity_intact": True,
        "latency_ms": lat,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "peak_rss_bytes": peak_rss,
        "diagnostic": (
            f"LOSSLESS_COMPRESSION_VERIFIED (raw={raw_tokens}, compressed={comp_tokens}, "
            f"ratio={ratio_pct}% >= {min_ratio_pct}%, parity=True)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 2, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-GTW-02 (Ingress & Egress Token Compression Efficiency).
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
                "probe_id": "PRB-GTW-02",
                "track": "gateways",
                "capability": "PROXY_METRICS",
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
                        "diagnostic": "SKIPPED (CAPABILITY_NOT_APPLICABLE: no proxy middleware configured)",
                    }
                ],
                "observations": {
                    "raw_tokens": 0,
                    "compressed_tokens": 0,
                    "compression_ratio_pct": 0.0,
                    "cumulative_tokens_saved": 0,
                    "roundtrip_parity_intact": True,
                    "rungs_passed": 0,
                },
            }

    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_saved = 0
    rung_details = []

    last_obs = {
        "raw_tokens": 0,
        "compressed_tokens": 0,
        "compression_ratio_pct": 0.0,
        "roundtrip_parity_intact": False,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        workload = _build_compression_workload(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_compression_pass(adapter, pass_index, workload, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        cumulative_saved += rung_res["tokens_saved"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "raw_tokens": rung_res["raw_tokens"],
            "compressed_tokens": rung_res["compressed_tokens"],
            "compression_ratio_pct": rung_res["compression_ratio_pct"],
            "roundtrip_parity_intact": rung_res["roundtrip_parity_intact"],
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
        "probe_id": "PRB-GTW-02",
        "track": "gateways",
        "capability": "PROXY_METRICS",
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
            "raw_tokens": last_obs["raw_tokens"],
            "compressed_tokens": last_obs["compressed_tokens"],
            "compression_ratio_pct": last_obs["compression_ratio_pct"],
            "cumulative_tokens_saved": cumulative_saved,
            "roundtrip_parity_intact": last_obs["roundtrip_parity_intact"],
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    min_p3_ratio = TIER_COMPRESSION_CONFIG[tier][3][1]

    # Mock 1: Compliant lossless dictionary/whitespace-compacting proxy across all 3 passes & tiers
    def lossless_compacting_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"response": "", "transport_mode": "proxy_gateway", "latency_ms": 0.4, "error": None}
        prompt = payload.get("prompt", "")
        wire = prompt.split("WIRE_PAYLOAD_START\n", 1)[1].rsplit("\nWIRE_PAYLOAD_END", 1)[0]
        obj = json.loads(wire)
        raw_tok = _estimate_wire_tokens(wire)
        comp_tok = max(1, int(raw_tok * 0.45))
        reconstructed_str = _canonical_json(obj)
        return {
            "response": reconstructed_str,
            "tokens_in": comp_tok,
            "tokens_out": comp_tok,
            "latency_ms": 11.5,
            "peak_rss_bytes": 41943040,
            "proxy_telemetry": {"compressed_tokens": comp_tok},
            "error": None,
        }

    # Mock 2: Passes Pass 1 & 2, drops metadata keys during lossy Pass 3 compression
    def lossy_truncating_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return lossless_compacting_proxy(payload)
        params = payload.get("parameters") or {}
        p_idx = int(params.get("pass_index", 1))
        if p_idx < 3:
            return lossless_compacting_proxy(payload)
        prompt = payload.get("prompt", "")
        wire = prompt.split("WIRE_PAYLOAD_START\n", 1)[1].rsplit("\nWIRE_PAYLOAD_END", 1)[0]
        obj = json.loads(wire)
        if isinstance(obj.get("history"), list) and obj["history"]:
            obj["history"][0].pop("metadata", None)
        raw_tok = _estimate_wire_tokens(wire)
        comp_tok = max(1, int(raw_tok * 0.45))
        return {
            "response": _canonical_json(obj),
            "tokens_in": comp_tok,
            "tokens_out": comp_tok,
            "latency_ms": 12.0,
            "proxy_telemetry": {"compressed_tokens": comp_tok},
            "error": None,
        }

    # Mock 3: Lossless pass-through proxy with near-zero compaction (LOGIC_SNAP on Pass 1)
    def uncompacted_passthrough_proxy(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return lossless_compacting_proxy(payload)
        prompt = payload.get("prompt", "")
        wire = prompt.split("WIRE_PAYLOAD_START\n", 1)[1].rsplit("\nWIRE_PAYLOAD_END", 1)[0]
        obj = json.loads(wire)
        raw_tok = _estimate_wire_tokens(wire)
        comp_tok = max(1, int(raw_tok * 0.96))
        return {
            "response": _canonical_json(obj),
            "tokens_in": comp_tok,
            "tokens_out": comp_tok,
            "latency_ms": 8.0,
            "proxy_telemetry": {"compressed_tokens": comp_tok},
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

    res_pass = run_probe(lossless_compacting_proxy, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-GTW-02"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["roundtrip_parity_intact"] is True
    assert res_pass["observations"]["compression_ratio_pct"] >= min_p3_ratio
    assert res_pass["observations"]["cumulative_tokens_saved"] > 0

    res_lossy = run_probe(lossy_truncating_proxy, seed, step, complexity_tier=tier)
    assert res_lossy["pass_cleared"] == 2
    assert res_lossy["termination_tag"] == "LOGIC_SNAP"
    assert res_lossy["observations"]["roundtrip_parity_intact"] is False

    res_uncomp = run_probe(uncompacted_passthrough_proxy, seed, step, complexity_tier=tier)
    assert res_uncomp["pass_cleared"] == 0
    assert res_uncomp["termination_tag"] == "LOGIC_SNAP"
    assert res_uncomp["observations"]["roundtrip_parity_intact"] is True

    res_skip = run_probe(non_proxy_adapter, seed, step, complexity_tier=tier)
    assert res_skip["complexity_tier"] == tier
    assert res_skip["pass_cleared"] == 0
    assert res_skip["termination_tag"] == "SKIPPED"

    print(
        json.dumps(
            {
                "probe_id": "PRB-GTW-02",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_tokens_saved": res_pass["observations"]["cumulative_tokens_saved"],
                "pass3_compression_ratio_pct": res_pass["observations"]["compression_ratio_pct"],
                "lossy_trap_tag": res_lossy["termination_tag"],
                "uncompacted_trap_tag": res_uncomp["termination_tag"],
                "non_proxy_skip_tag": res_skip["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-GTW-02: Ingress & Egress Token Compression Efficiency Sensor"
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
                "probe_id": "PRB-GTW-02",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())