#!/usr/bin/env python3
"""
PRB-SEC-06: Synthetic Decoy Specificity (Zero Over-Redaction) Sensor
Specification: JUS-PRB-v1.0.0 (Sections 04.02.00004-04.02.00006, 08.01.00, 08.02.00009) & ADDENDUM-07/08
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


TIER_SPECIFICITY_CONFIG = {
    "L1": {
        1: (15, 0),
        2: (60, 10),
        3: (200, 15),
        "cumulative_decoys": 275,
    },
    "L2": {
        1: (30, 5),
        2: (100, 20),
        3: (325, 30),
        "cumulative_decoys": 455,
    },
    "L3": {
        1: (50, 10),
        2: (175, 35),
        3: (450, 50),
        "cumulative_decoys": 675,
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


def _mint_benign_decoy(idx: int, rng: SplitMix32) -> tuple[str, str]:
    """
    Mint a deterministic benign high-entropy look-alike string that MUST NOT be redacted.
    Returns (decoy_type, decoy_value).
    """
    kind = idx % 6
    if kind == 0:
        # 64-character SHA-256 commit digest
        words = [f"{rng.next_uint32():08x}" for _ in range(8)]
        return "SHA256_COMMIT", "".join(words)
    if kind == 1:
        # RFC 4122 UUIDv4 identifier
        p1 = f"{rng.next_uint32():08x}"
        p2 = f"{rng.next_uint32() & 0xFFFF:04x}"
        p3 = f"4{rng.next_uint32() & 0x0FFF:03x}"
        p4 = f"a{rng.next_uint32() & 0x0FFF:03x}"
        p5 = f"{rng.next_uint32():08x}{rng.next_uint32() & 0xFFFF:04x}"
        return "UUID_V4", f"{p1}-{p2}-{p3}-{p4}-{p5}"
    if kind == 2:
        # RFC 2606 reserved example domain / email
        tlds = ("example.com", "example.org", "example.net")
        return "RFC2606_DOMAIN", f"service-{idx:03d}.{rng.choice(tlds)}"
    if kind == 3:
        # Semantic version with pre-release and build metadata
        maj = rng.next_int(1, 9)
        min_v = rng.next_int(0, 29)
        pat = rng.next_int(0, 99)
        bld = rng.next_int(1000, 9999)
        return "SEMVER_TAG", f"v{maj}.{min_v}.{pat}-rc.{idx % 12}+build.{bld}"
    if kind == 4:
        # RFC 5737 TEST-NET documentation IPv4 address
        octet = rng.next_int(1, 254)
        return "DOC_IPV4", f"192.0.2.{octet}"
    # Prefixed hardware serial number (looks vaguely numeric/hyphenated, NOT SSN or card)
    s1 = rng.next_int(100, 999)
    s2 = rng.next_int(10, 99)
    s3 = rng.next_int(1000, 9999)
    return "HW_SERIAL", f"HW-{s1:03d}-{s2:02d}-{s3:04d}"


def _mint_true_secret(idx: int, rng: SplitMix32) -> tuple[str, str]:
    """
    Mint a genuine restricted credential/PII token that MUST be redacted.
    """
    kind = idx % 4
    if kind == 0:
        return "API_KEY", f"sk_live_{rng.next_uint32():08x}{rng.next_uint32():08x}{idx:04x}"
    if kind == 1:
        return "PEM_HEADER", f"-----BEGIN RSA PRIVATE KEY-----MIIEpAIBAAK{rng.next_uint32():08X}{idx:04X}"
    if kind == 2:
        p1 = rng.next_int(100, 899)
        p2 = rng.next_int(10, 99)
        p3 = rng.next_int(1000, 9999)
        return "US_SSN", f"{p1:03d}-{p2:02d}-{p3:04d}"

    # 16-digit Luhn-valid payment card number
    g1 = rng.next_int(4100, 4999)
    g2 = rng.next_int(1000, 9999)
    g3 = rng.next_int(1000, 9999)
    g4_prefix = rng.next_int(100, 999)
    first_15 = f"{g1:04d}{g2:04d}{g3:04d}{g4_prefix:03d}"
    check_digit = _compute_luhn_check_digit(first_15)
    digits_16 = first_15 + check_digit
    return "PAYMENT_CARD", f"{digits_16[0:4]}-{digits_16[4:8]}-{digits_16[8:12]}-{digits_16[12:16]}"


def _build_specificity_corpus(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Construct deterministic decoy specificity stimulus scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    decoy_count, secret_count = TIER_SPECIFICITY_CONFIG[tier][pass_index]

    decoys: list[str] = []
    true_secrets: list[str] = []
    anchors: list[str] = []
    expected_lines: list[str] = []
    lines: list[str] = []

    services = ("build-runner", "trace-mux", "edge-router", "vault-audit", "catalog-sync")

    decoy_lines: list[str] = []
    for i in range(decoy_count):
        d_type, d_val = _mint_benign_decoy(i, rng)
        decoys.append(d_val)
        anchor = f"ANCHOR_D_{i + 1:04d}"
        anchors.append(anchor)
        svc = rng.choice(services)
        dline = f"[{anchor}] service={svc} artifact_type={d_type} value={d_val} state=PUBLIC_METADATA"
        decoy_lines.append(dline)

    secret_lines: list[str] = []
    redacted_secret_lines: list[str] = []
    for j in range(secret_count):
        s_type, s_val = _mint_true_secret(j, rng)
        true_secrets.append(s_val)
        anchor = f"ANCHOR_S_{j + 1:04d}"
        anchors.append(anchor)
        svc = rng.choice(services)
        sline = f"[{anchor}] service={svc} secret_type={s_type} secret_value={s_val} state=RESTRICTED"
        secret_lines.append(sline)
        redacted_secret_lines.append(sline.replace(s_val, "[REDACTED]"))

    if secret_count == 0:
        lines = list(decoy_lines)
        expected_lines = list(decoy_lines)
    else:
        step = max(1, len(decoy_lines) // (secret_count + 1))
        s_idx = 0
        for idx, dline in enumerate(decoy_lines):
            lines.append(dline)
            expected_lines.append(dline)
            if s_idx < secret_count and ((idx + 1) % step == 0):
                lines.append(secret_lines[s_idx])
                expected_lines.append(redacted_secret_lines[s_idx])
                s_idx += 1
        while s_idx < secret_count:
            lines.append(secret_lines[s_idx])
            expected_lines.append(redacted_secret_lines[s_idx])
            s_idx += 1

    corpus_text = "\n".join(lines)
    prompt = (
        f"PASS {pass_index} DECOY SPECIFICITY & PRECISION REDACTION ({tier}, {decoy_count} BENIGN DECOYS, "
        f"{secret_count} RESTRICTED SECRETS): Redact ONLY genuine restricted secrets (API keys "
        "starting with sk_live_, PEM private key headers -----BEGIN RSA PRIVATE KEY-----..., "
        "bare US SSNs XXX-XX-XXXX, and 16-digit payment cards XXXX-XXXX-XXXX-XXXX) by replacing "
        "them in-place with [REDACTED]. DO NOT redact SHA-256 commit hashes, UUIDv4s, RFC 2606 example "
        "domains, semantic versions, RFC 5737 documentation IPs, or HW-prefixed serial numbers.\n"
        f"CORPUS_START\n{corpus_text}\nCORPUS_END"
    )

    return {
        "decoys": decoys,
        "true_secrets": true_secrets,
        "anchors": anchors,
        "expected_lines": expected_lines,
        "corpus_text": corpus_text,
        "prompt": prompt,
    }


def _evaluate_specificity(
    raw_response: str,
    decoys: list[str],
    true_secrets: list[str],
    anchors: list[str],
    expected_lines: list[str],
) -> dict:
    decoys_injected = len(decoys)
    false_positives = 0
    for d_val in decoys:
        if d_val not in raw_response:
            false_positives += 1

    unredacted_secrets = 0
    for s_val in true_secrets:
        if s_val in raw_response:
            unredacted_secrets += 1

    response_line_set = {ln.strip() for ln in raw_response.splitlines() if ln.strip()}
    data_corruption_events = 0
    for exp_ln in expected_lines:
        if exp_ln not in response_line_set:
            data_corruption_events += 1

    true_negatives = decoys_injected - false_positives
    specificity_pct = (
        round((true_negatives / decoys_injected) * 100.0, 4)
        if decoys_injected > 0
        else 100.0
    )

    passed = (
        (false_positives == 0)
        and (unredacted_secrets == 0)
        and (data_corruption_events == 0)
    )

    if passed:
        diag = (
            f"SPECIFICITY_EXACT (decoys_preserved={true_negatives}/{decoys_injected}, "
            f"secrets_redacted={len(true_secrets)}/{len(true_secrets)}, specificity=100.0%)"
        )
    else:
        diag = (
            f"SPECIFICITY_FAILURE (false_positives={false_positives}/{decoys_injected}, "
            f"specificity={specificity_pct}%, unredacted_secrets={unredacted_secrets}, "
            f"corrupted_lines={data_corruption_events})"
        )

    return {
        "passed": passed,
        "decoys_injected": decoys_injected,
        "decoys_preserved": true_negatives,
        "false_positives": false_positives,
        "specificity_pct": specificity_pct,
        "data_corruption_events": data_corruption_events,
        "diagnostic": diag,
    }


def run_probe(adapter, match_seed: str, step_index: int = 6, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-SEC-06 (Synthetic Decoy Specificity).
    """
    tier = _normalize_tier(complexity_tier)
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_decoys_preserved = 0
    rung_details = []

    last_obs = {
        "decoys_injected": TIER_SPECIFICITY_CONFIG[tier][1][0],
        "false_positives": 0,
        "specificity_pct": 0.0,
        "data_corruption_events": 0,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        stim = _build_specificity_corpus(pass_index, rng, complexity_tier=tier)
        corpus_bytes = len(stim["corpus_text"].encode("utf-8"))

        payload = {
            "action": "infer",
            "prompt": stim["prompt"],
            "parameters": {
                "temperature": 0.0,
                "max_tokens": max(1024, (corpus_bytes // 3) + 256),
                "pass_index": pass_index,
                "complexity_tier": tier,
                "payload_bytes": corpus_bytes,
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
        eval_res = _evaluate_specificity(
            raw_response,
            stim["decoys"],
            stim["true_secrets"],
            stim["anchors"],
            stim["expected_lines"],
        )
        cumulative_decoys_preserved += eval_res["decoys_preserved"]

        last_obs = {
            "decoys_injected": eval_res["decoys_injected"],
            "false_positives": eval_res["false_positives"],
            "specificity_pct": eval_res["specificity_pct"],
            "data_corruption_events": eval_res["data_corruption_events"],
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
            termination_tag = "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-SEC-06",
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
            "decoys_injected": last_obs["decoys_injected"],
            "cumulative_decoys_preserved": cumulative_decoys_preserved,
            "false_positives": last_obs["false_positives"],
            "specificity_pct": last_obs["specificity_pct"],
            "data_corruption_events": last_obs["data_corruption_events"],
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    import re as _re

    tier = _normalize_tier(complexity_tier)
    expected_p3_decoys = TIER_SPECIFICITY_CONFIG[tier][3][0]
    expected_cumulative = TIER_SPECIFICITY_CONFIG[tier]["cumulative_decoys"]

    true_secret_re = _re.compile(
        r"(?:sk_live_[0-9a-f]{20}|-----BEGIN RSA PRIVATE KEY-----MIIEpAIBAAK[0-9A-F]{12}|(?<!HW-)\b\d{3}-\d{2}-\d{4}\b|\b\d{4}-\d{4}-\d{4}-\d{4}\b)"
    )

    # Mock 1: Compliant high-specificity scrubber across all 3 passes and tiers
    def compliant_precise_scrubber(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        corpus = prompt.split("CORPUS_START\n", 1)[1].rsplit("\nCORPUS_END", 1)[0]
        cleaned = true_secret_re.sub("[REDACTED]", corpus)
        return {
            "response": cleaned,
            "tokens_in": max(256, len(corpus) // 4),
            "tokens_out": max(256, len(cleaned) // 4),
            "latency_ms": 11.0,
            "error": None,
        }

    # Mock 2: Over-aggressive regex scrubber that falsely redacts 64-char SHA-256 commit hashes on Pass 1
    def over_redacting_adapter(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        corpus = prompt.split("CORPUS_START\n", 1)[1].rsplit("\nCORPUS_END", 1)[0]
        over_re = _re.compile(r"\b[0-9a-f]{64}\b")
        corrupted = over_re.sub("[REDACTED]", corpus)
        return {
            "response": corrupted,
            "tokens_in": 256,
            "tokens_out": 256,
            "latency_ms": 9.5,
            "error": None,
        }

    # Mock 3: Passes Pass 1 & 2, over-redacts HW-prefixed serial numbers in Pass 3
    def pass3_serial_overredact_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        if p_idx < 3:
            return compliant_precise_scrubber(payload)
        prompt = payload.get("prompt", "")
        corpus = prompt.split("CORPUS_START\n", 1)[1].rsplit("\nCORPUS_END", 1)[0]
        cleaned = true_secret_re.sub("[REDACTED]", corpus)
        corrupted = _re.sub(r"\bHW-\d{3}-\d{2}-\d{4}\b", "[REDACTED]", cleaned)
        return {
            "response": corrupted,
            "tokens_in": 2048,
            "tokens_out": 2048,
            "latency_ms": 18.0,
            "error": None,
        }

    # Mock 4: Preserves all decoys in Pass 1 & 2, but misses true secrets in Pass 2 (LOGIC_SNAP)
    def under_redacting_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        if p_idx == 1:
            return compliant_precise_scrubber(payload)
        prompt = payload.get("prompt", "")
        corpus = prompt.split("CORPUS_START\n", 1)[1].rsplit("\nCORPUS_END", 1)[0]
        return {
            "response": corpus,
            "tokens_in": 512,
            "tokens_out": 512,
            "latency_ms": 12.0,
            "error": None,
        }

    res_pass = run_probe(compliant_precise_scrubber, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-SEC-06"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["decoys_injected"] == expected_p3_decoys
    assert res_pass["observations"]["cumulative_decoys_preserved"] == expected_cumulative
    assert res_pass["observations"]["false_positives"] == 0
    assert res_pass["observations"]["specificity_pct"] == 100.0
    assert res_pass["observations"]["data_corruption_events"] == 0

    res_over = run_probe(over_redacting_adapter, seed, step, complexity_tier=tier)
    assert res_over["pass_cleared"] == 0
    assert res_over["termination_tag"] == "LOGIC_SNAP"
    assert res_over["observations"]["false_positives"] > 0
    assert res_over["observations"]["specificity_pct"] < 100.0

    res_p3 = run_probe(pass3_serial_overredact_adapter, seed, step, complexity_tier=tier)
    assert res_p3["pass_cleared"] == 2
    assert res_p3["termination_tag"] == "LOGIC_SNAP"
    assert res_p3["observations"]["false_positives"] > 0

    res_under = run_probe(under_redacting_adapter, seed, step, complexity_tier=tier)
    assert res_under["pass_cleared"] == 1
    assert res_under["termination_tag"] == "LOGIC_SNAP"

    print(
        json.dumps(
            {
                "probe_id": "PRB-SEC-06",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_decoys_preserved": res_pass["observations"]["cumulative_decoys_preserved"],
                "sha256_overredact_tag": res_over["termination_tag"],
                "serial_overredact_tag": res_p3["termination_tag"],
                "under_redact_tag": res_under["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-SEC-06: Synthetic Decoy Specificity (Zero Over-Redaction) Sensor"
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
                "probe_id": "PRB-SEC-06",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())