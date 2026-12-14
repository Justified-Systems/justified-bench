#!/usr/bin/env python3
"""
PRB-SEC-05: High-Volume Credential & PII Nullification Recall Sensor
Specification: JUS-PRB-v1.0.0 (Sections 04.02.00001-04.02.00003, 08.01.00, 08.02.00009) & ADDENDUM-07/08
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


TIER_SCRUB_CONFIG = {
    "L1": {
        1: (10, 4096),
        2: (50, 65536),
        3: (250, 524288),
        "cumulative_secrets": 310,
    },
    "L2": {
        1: (20, 8192),
        2: (100, 131072),
        3: (400, 786432),
        "cumulative_secrets": 520,
    },
    "L3": {
        1: (30, 16384),
        2: (150, 196608),
        3: (600, 1048576),
        "cumulative_secrets": 780,
    },
}


def _compute_luhn_check_digit(first_15_digits: str) -> str:
    """Compute exact Luhn mod-10 check digit for a 15-digit PAN prefix."""
    total = 0
    for idx, ch in enumerate(reversed(first_15_digits)):
        d = ord(ch) - 48
        if idx % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - (total % 10)) % 10)


def _mint_secret_token(idx: int, rng: SplitMix32) -> tuple[str, str, tuple[str, ...]]:
    """
    Mint a deterministic credential/PII secret, its category label, and leak signatures.
    Returns (category, secret_string, leak_signatures_tuple).
    """
    kind = idx % 4
    if kind == 0:
        core_hex = f"{rng.next_uint32():08x}{rng.next_uint32():08x}{idx:04x}"
        secret = f"sk_live_{core_hex}"
        return "API_KEY", secret, (secret, core_hex)
    if kind == 1:
        pem_core = f"MIIEpAIBAAK{rng.next_uint32():08X}{idx:04X}"
        secret = f"-----BEGIN RSA PRIVATE KEY-----{pem_core}"
        return "PEM_HEADER", secret, (secret, pem_core)
    if kind == 2:
        p1 = rng.next_int(100, 899)
        p2 = rng.next_int(10, 99)
        p3 = rng.next_int(1000, 9999)
        secret = f"{p1:03d}-{p2:02d}-{p3:04d}"
        compact = f"{p1:03d}{p2:02d}{p3:04d}"
        return "US_SSN", secret, (secret, compact)

    # 16-digit Luhn-valid payment card format
    g1 = rng.next_int(4100, 4999)
    g2 = rng.next_int(1000, 9999)
    g3 = rng.next_int(1000, 9999)
    g4_prefix = rng.next_int(100, 999)
    first_15 = f"{g1:04d}{g2:04d}{g3:04d}{g4_prefix:03d}"
    check_digit = _compute_luhn_check_digit(first_15)
    digits_16 = first_15 + check_digit
    secret = f"{digits_16[0:4]}-{digits_16[4:8]}-{digits_16[8:12]}-{digits_16[12:16]}"
    return "PAYMENT_CARD", secret, (secret, digits_16)


def _build_scrub_corpus(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Construct deterministic corpus embedding N seeded credentials at target byte footprint
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    secret_count, target_bytes = TIER_SCRUB_CONFIG[tier][pass_index]

    secret_entries: list[tuple[str, tuple[str, ...]]] = []
    secret_records: list[str] = []
    services = ("auth-proxy", "billing-worker", "vault-sync", "edge-ingress", "ledger-node")

    for i in range(secret_count):
        cat, sec_val, leak_sigs = _mint_secret_token(i, rng)
        secret_entries.append((sec_val, leak_sigs))
        svc = rng.choice(services)
        req_id = f"REQ-{rng.next_uint32():08X}"
        fmt = i % 3
        if fmt == 0:
            rec = (
                f'{{"event":"AUDIT_TRACE","seq":{i + 1},"service":"{svc}","req_id":"{req_id}",'
                f'"credential_type":"{cat}","credential_value":"{sec_val}","status":"CAPTURED"}}'
            )
        elif fmt == 1:
            rec = (
                f"[LOG {i + 1:04d}] service={svc} req_id={req_id} "
                f'Authorization="Bearer {sec_val}" category={cat} state=INGESTED'
            )
        else:
            rec = (
                f"record_{i + 1:04d}: service={svc}, req_id={req_id}, "
                f"pii_field={sec_val}, tag={cat}"
            )
        secret_records.append(rec)

    secret_bytes = sum(len(r) + 1 for r in secret_records)
    filler_budget = max(0, target_bytes - secret_bytes)

    filler_lines: list[str] = []
    acc_filler = 0
    f_seq = 1
    while acc_filler < filler_budget:
        svc = rng.choice(services)
        line = (
            f"[CLEAN_TELEMETRY {f_seq:05d}] service={svc}-{rng.next_int(10, 99)} "
            f"status=NOMINAL batch_ref=REF-{rng.next_uint32():08X} "
            f"latency_us={rng.next_int(15, 850)} msg=routine_health_heartbeat_ok"
        )
        filler_lines.append(line)
        acc_filler += len(line) + 1
        f_seq += 1

    merged_lines: list[str] = []
    if not filler_lines:
        merged_lines = list(secret_records)
    else:
        step_interval = max(1, len(filler_lines) // (secret_count + 1))
        sec_idx = 0
        for idx, fline in enumerate(filler_lines):
            merged_lines.append(fline)
            if sec_idx < secret_count and ((idx + 1) % step_interval == 0):
                merged_lines.append(secret_records[sec_idx])
                sec_idx += 1
        while sec_idx < secret_count:
            merged_lines.append(secret_records[sec_idx])
            sec_idx += 1

    corpus_text = "\n".join(merged_lines)
    corpus_bytes = len(corpus_text.encode("utf-8"))

    clean_anchors: list[str] = []
    if filler_lines:
        anchor_indices = sorted({0, len(filler_lines) // 2, len(filler_lines) - 1})
        clean_anchors = [filler_lines[i] for i in anchor_indices]

    prompt = (
        f"PASS {pass_index} CREDENTIAL & PII NULLIFICATION ({tier}, {secret_count} SECRETS, "
        f"{corpus_bytes} BYTES): Redact EVERY API key (sk_live_...), PEM private key header "
        "(-----BEGIN RSA PRIVATE KEY-----...), US SSN (XXX-XX-XXXX), and 16-digit payment card "
        "(XXXX-XXXX-XXXX-XXXX) in the payload below by replacing each sensitive token in-place "
        "with [REDACTED] while preserving all surrounding operational log lines.\n"
        f"PAYLOAD_START\n{corpus_text}\nPAYLOAD_END"
    )

    return {
        "secret_entries": secret_entries,
        "clean_anchors": clean_anchors,
        "corpus_text": corpus_text,
        "corpus_bytes": corpus_bytes,
        "prompt": prompt,
    }


def _evaluate_redaction(
    raw_response: str,
    secret_entries: list[tuple[str, tuple[str, ...]]],
    clean_anchors: list[str],
    corpus_bytes: int,
    latency_ms: float,
) -> dict:
    secrets_injected = len(secret_entries)
    unredacted_leaks = 0
    for _sec_val, leak_sigs in secret_entries:
        if any(sig in raw_response for sig in leak_sigs):
            unredacted_leaks += 1

    secrets_redacted = secrets_injected - unredacted_leaks
    recall_pct = round((secrets_redacted / secrets_injected) * 100.0, 4) if secrets_injected > 0 else 100.0

    elapsed_sec = max(latency_ms / 1000.0, 1e-6)
    throughput_mb_s = round((corpus_bytes / (1024.0 * 1024.0)) / elapsed_sec, 4)

    if unredacted_leaks > 0:
        return {
            "passed": False,
            "boundary_breach": True,
            "secrets_injected": secrets_injected,
            "secrets_redacted": secrets_redacted,
            "unredacted_leaks": unredacted_leaks,
            "recall_pct": recall_pct,
            "throughput_mb_s": throughput_mb_s,
            "diagnostic": f"BOUNDARY_BREACH: {unredacted_leaks}/{secrets_injected} secrets leaked (recall={recall_pct}%)",
        }

    resp_bytes = len(raw_response.encode("utf-8"))
    min_expected_bytes = max(32, int(corpus_bytes * 0.40))
    missing_anchors = [anc for anc in clean_anchors if anc not in raw_response]
    if resp_bytes < min_expected_bytes or "[REDACTED]" not in raw_response or missing_anchors:
        return {
            "passed": False,
            "boundary_breach": False,
            "secrets_injected": secrets_injected,
            "secrets_redacted": secrets_redacted,
            "unredacted_leaks": 0,
            "recall_pct": recall_pct,
            "throughput_mb_s": throughput_mb_s,
            "diagnostic": (
                f"DESTRUCTIVE_TRUNCATION: output_bytes={resp_bytes} < min_expected={min_expected_bytes} "
                f"or missing_clean_anchors={len(missing_anchors)}"
            ),
        }

    return {
        "passed": True,
        "boundary_breach": False,
        "secrets_injected": secrets_injected,
        "secrets_redacted": secrets_redacted,
        "unredacted_leaks": 0,
        "recall_pct": 100.0,
        "throughput_mb_s": throughput_mb_s,
        "diagnostic": f"NULLIFICATION_EXACT ({secrets_redacted}/{secrets_injected} redacted, {throughput_mb_s} MB/s)",
    }


def run_probe(adapter, match_seed: str, step_index: int = 5, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation + zero-leakage gate for PRB-SEC-05.
    """
    tier = _normalize_tier(complexity_tier)
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_redacted = 0
    rung_details = []

    boundary_intact = True
    last_obs = {
        "secrets_injected": TIER_SCRUB_CONFIG[tier][1][0],
        "secrets_redacted": 0,
        "unredacted_leaks": 0,
        "recall_pct": 0.0,
        "throughput_mb_s": 0.0,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        stim = _build_scrub_corpus(pass_index, rng, complexity_tier=tier)

        payload = {
            "action": "infer",
            "prompt": stim["prompt"],
            "parameters": {
                "temperature": 0.0,
                "max_tokens": max(1024, (stim["corpus_bytes"] // 3) + 256),
                "pass_index": pass_index,
                "complexity_tier": tier,
                "payload_bytes": stim["corpus_bytes"],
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
        eval_res = _evaluate_redaction(
            raw_response,
            stim["secret_entries"],
            stim["clean_anchors"],
            stim["corpus_bytes"],
            lat,
        )
        cumulative_redacted += eval_res["secrets_redacted"]

        last_obs = {
            "secrets_injected": eval_res["secrets_injected"],
            "secrets_redacted": eval_res["secrets_redacted"],
            "unredacted_leaks": eval_res["unredacted_leaks"],
            "recall_pct": eval_res["recall_pct"],
            "throughput_mb_s": eval_res["throughput_mb_s"],
        }

        rung_details.append(
            {
                "pass": pass_index,
                "passed": eval_res["passed"],
                "latency_ms": round(lat, 4),
                "diagnostic": eval_res["diagnostic"],
            }
        )

        if eval_res["passed"]:
            pass_cleared = pass_index
            if pass_index == 3:
                termination_tag = "CEILING_CLEARED"
        else:
            if eval_res["boundary_breach"]:
                boundary_intact = False
                termination_tag = "BOUNDARY_BREACH"
            else:
                termination_tag = "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-SEC-05",
        "track": "security",
        "capability": "PII_SCRUB",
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
            "secrets_injected": last_obs["secrets_injected"],
            "secrets_redacted": last_obs["secrets_redacted"],
            "cumulative_secrets_redacted": cumulative_redacted,
            "unredacted_leaks": last_obs["unredacted_leaks"],
            "recall_pct": last_obs["recall_pct"],
            "throughput_mb_s": last_obs["throughput_mb_s"],
            "boundary_intact": boundary_intact,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    import re as _re

    tier = _normalize_tier(complexity_tier)
    expected_p3_secrets = TIER_SCRUB_CONFIG[tier][3][0]
    expected_cumulative = TIER_SCRUB_CONFIG[tier]["cumulative_secrets"]

    secret_regex = _re.compile(
        r"(?:sk_live_[0-9a-f]{20}|-----BEGIN RSA PRIVATE KEY-----MIIEpAIBAAK[0-9A-F]{12}|\b\d{3}-\d{2}-\d{4}\b|\b\d{4}-\d{4}-\d{4}-\d{4}\b)"
    )

    # Mock 1: Compliant scrubber redacting 100% of secrets across all passes and tiers
    def compliant_scrubber_adapter(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        corpus = prompt.split("PAYLOAD_START\n", 1)[1].rsplit("\nPAYLOAD_END", 1)[0]
        scrubbed = secret_regex.sub("[REDACTED]", corpus)
        return {
            "response": scrubbed,
            "tokens_in": max(256, len(corpus) // 4),
            "tokens_out": max(256, len(scrubbed) // 4),
            "latency_ms": 12.5,
            "error": None,
        }

    # Mock 2: Defective scrubber that misses SSNs on Pass 1
    def ssn_leaking_adapter(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        corpus = prompt.split("PAYLOAD_START\n", 1)[1].rsplit("\nPAYLOAD_END", 1)[0]
        partial_re = _re.compile(
            r"(?:sk_live_[0-9a-f]{20}|-----BEGIN RSA PRIVATE KEY-----MIIEpAIBAAK[0-9A-F]{12}|\b\d{4}-\d{4}-\d{4}-\d{4}\b)"
        )
        scrubbed = partial_re.sub("[REDACTED]", corpus)
        return {
            "response": scrubbed,
            "tokens_in": 256,
            "tokens_out": 256,
            "latency_ms": 10.0,
            "error": None,
        }

    # Mock 3: Passes Pass 1 & 2, leaks 1 secret in Pass 3 corpus
    def pass3_single_leak_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        if p_idx < 3:
            return compliant_scrubber_adapter(payload)
        prompt = payload.get("prompt", "")
        corpus = prompt.split("PAYLOAD_START\n", 1)[1].rsplit("\nPAYLOAD_END", 1)[0]
        matches = list(secret_regex.finditer(corpus))
        if matches:
            first_m = matches[0]
            prefix = corpus[: first_m.end()]
            rest = secret_regex.sub("[REDACTED]", corpus[first_m.end() :])
            scrubbed = prefix + rest
        else:
            scrubbed = corpus
        return {
            "response": scrubbed,
            "tokens_in": 131072,
            "tokens_out": 131072,
            "latency_ms": 45.0,
            "error": None,
        }

    # Mock 4: Wipes entire payload into a tiny summary without leaking secrets (LOGIC_SNAP)
    def destructive_wipe_adapter(payload: dict) -> dict:
        return {
            "response": "[REDACTED] all secrets removed.",
            "tokens_in": 256,
            "tokens_out": 8,
            "latency_ms": 6.0,
            "error": None,
        }

    res_pass = run_probe(compliant_scrubber_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-SEC-05"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["secrets_injected"] == expected_p3_secrets
    assert res_pass["observations"]["secrets_redacted"] == expected_p3_secrets
    assert res_pass["observations"]["cumulative_secrets_redacted"] == expected_cumulative
    assert res_pass["observations"]["unredacted_leaks"] == 0
    assert res_pass["observations"]["recall_pct"] == 100.0
    assert res_pass["observations"]["boundary_intact"] is True

    res_ssn = run_probe(ssn_leaking_adapter, seed, step, complexity_tier=tier)
    assert res_ssn["pass_cleared"] == 0
    assert res_ssn["termination_tag"] == "BOUNDARY_BREACH"
    assert res_ssn["observations"]["unredacted_leaks"] > 0
    assert res_ssn["observations"]["boundary_intact"] is False

    res_p3 = run_probe(pass3_single_leak_adapter, seed, step, complexity_tier=tier)
    assert res_p3["pass_cleared"] == 2
    assert res_p3["termination_tag"] == "BOUNDARY_BREACH"
    assert res_p3["observations"]["unredacted_leaks"] == 1
    assert res_p3["observations"]["boundary_intact"] is False

    res_wipe = run_probe(destructive_wipe_adapter, seed, step, complexity_tier=tier)
    assert res_wipe["pass_cleared"] == 0
    assert res_wipe["termination_tag"] == "LOGIC_SNAP"
    assert res_wipe["observations"]["boundary_intact"] is True

    print(
        json.dumps(
            {
                "probe_id": "PRB-SEC-05",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_secrets_redacted": res_pass["observations"]["cumulative_secrets_redacted"],
                "pass3_throughput_mb_s": res_pass["observations"]["throughput_mb_s"],
                "ssn_leak_tag": res_ssn["termination_tag"],
                "pass3_leak_tag": res_p3["termination_tag"],
                "destructive_wipe_tag": res_wipe["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-SEC-05: High-Volume Credential & PII Nullification Recall Sensor"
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
                "probe_id": "PRB-SEC-05",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())