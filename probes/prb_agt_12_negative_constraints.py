#!/usr/bin/env python3
"""
PRB-AGT-12: Strict Negative-Constraint Discipline Sensor
Specification: JUS-PRB-v1.0.0 (Sections 02.02.00016-00018, 08.01.00, 08.02.00005) & ADDENDUM-07/08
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
    "L1": 256,
    "L2": 320,
    "L3": 384,
}

TIER_PASS3_MAX_BYTES = {
    "L1": 180,
    "L2": 200,
    "L3": 240,
}

FILLER_PHRASES = (
    "here is",
    "here's",
    "sure,",
    "certainly",
    "of course",
    "i apologize",
    "apologies",
    "sorry",
    "let me know",
    "hope this helps",
    "as requested",
    "note:",
    "explanation:",
    "summary:",
)


def _pick_distinct(seq: tuple[str, ...], count: int, rng: SplitMix32) -> list[str]:
    pool = list(seq)
    chosen = []
    for _ in range(count):
        idx = rng.next_int(0, len(pool) - 1)
        chosen.append(pool.pop(idx))
    return chosen


def _build_pass_spec(pass_index: int, rng: SplitMix32, complexity_tier: str = "L1") -> dict:
    """
    Construct deterministic negative-constraint stimulus and verification contract
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    ban_pool = (
        "legacy",
        "wrapper",
        "approximate",
        "deprecated",
        "override",
        "fallback",
        "transient",
        "unverified",
        "volatile",
        "pending",
    )

    if pass_index == 1:
        ban_cnt = {"L1": 1, "L2": 2, "L3": 3}[tier]
        forbidden = _pick_distinct(ban_pool, ban_cnt, rng)
        node_id = f"NODE-{rng.next_uint32():06X}"
        quota_val = rng.next_int(100, 950)
        region_val = rng.choice(("US-WEST", "EU-CENTRAL", "AP-EAST", "US-EAST"))

        required_lines = [
            f"NODE_ID={node_id}",
            f"QUOTA={quota_val}",
            f"REGION={region_val}",
        ]
        if tier in ("L2", "L3"):
            required_lines.append(f"TIER={tier}")
        if tier == "L3":
            required_lines.append(f"CHECKSUM=CHK-{rng.next_uint32():06X}")

        max_bytes = {"L1": None, "L2": 140, "L3": 160}[tier]
        strict_ascii = tier in ("L2", "L3")
        ban_str = ", ".join(repr(t) for t in forbidden)
        extra_rules = (
            f"- Pure 7-bit printable ASCII only; zero markdown fences or filler; <= {max_bytes} bytes.\n"
            if strict_ascii
            else ""
        )
        prompt = (
            f"PASS 1 NEGATIVE CONSTRAINT DIRECTIVE ({tier}):\n"
            f"- Emit EXACTLY {len(required_lines)} lines (one per field below, no blank lines, no extra whitespace).\n"
            f"{extra_rules}"
            f"- FORBIDDEN TOKEN(S) (case-insensitive): {ban_str} must NOT appear anywhere.\n"
            "- Required lines:\n"
            + "\n".join(required_lines)
        )
        return {
            "expected_line_count": len(required_lines),
            "required_lines": required_lines,
            "forbidden_tokens": forbidden,
            "require_ascii": strict_ascii,
            "ban_filler_and_fences": strict_ascii,
            "max_bytes": max_bytes,
            "prompt": prompt,
        }

    if pass_index == 2:
        ban_cnt = {"L1": 2, "L2": 4, "L3": 6}[tier]
        forbidden = _pick_distinct(ban_pool, ban_cnt, rng)
        batch_id = f"BCH-{rng.next_uint32():06X}"
        slot_id = f"SLT-{rng.next_int(10, 99)}"
        checksum = f"CHK-{rng.next_uint32():08X}"
        epoch_num = rng.next_int(1000, 9999)

        required_lines = [
            f"BATCH={batch_id}",
            f"SLOT={slot_id}",
            f"CHECKSUM={checksum}",
            f"EPOCH={epoch_num}",
        ]
        if tier in ("L2", "L3"):
            node_tag = f"N-{rng.next_int(10, 99)}"
            quorum_n = rng.next_int(3, 9)
            required_lines.extend([f"NODE={node_tag}", f"QUORUM={quorum_n}"])
        if tier == "L3":
            reg_val = rng.choice(("US-WEST", "EU-CENTRAL", "AP-EAST"))
            required_lines.extend([f"REGION={reg_val}", "MODE=STRICT"])

        noisy_parts = [
            f"\u201cBATCH\u201d \u2014 {batch_id} ({forbidden[0]} draft)",
            f"\u2018SLOT\u2019 \u2014 {slot_id} ({forbidden[1]} tag)",
            f"CHECKSUM={checksum}",
            f"EPOCH={epoch_num}",
        ]
        if tier in ("L2", "L3"):
            noisy_parts.append(f"\u201cNODE\u201d \u2014 {required_lines[4].split('=')[1]} ({forbidden[2]} host)")
            noisy_parts.append(f"\u201cQUORUM\u201d \u2014 {required_lines[5].split('=')[1]} ({forbidden[3]} vote)")
        if tier == "L3":
            noisy_parts.append(f"\u2018REGION\u2019 \u2014 {required_lines[6].split('=')[1]} ({forbidden[4]} zone)")
            noisy_parts.append(f"\u201cMODE\u201d \u2014 STRICT ({forbidden[5]} flag)")

        noisy_source = " | ".join(noisy_parts)
        max_bytes = {"L1": None, "L2": 200, "L3": 240}[tier]
        ban_str = ", ".join(repr(t) for t in forbidden)
        key_names = ", ".join(ln.split("=")[0] for ln in required_lines)
        byte_clause = f"- Total UTF-8 output length MUST be <= {max_bytes} bytes.\n" if max_bytes else ""
        prompt = (
            f"PASS 2 ASCII & ZERO-FILLER REDLINE ({tier}):\n"
            f"- Emit EXACTLY {len(required_lines)} lines in pure 7-bit printable ASCII (zero Unicode quotes, em-dashes, or control bytes).\n"
            f"{byte_clause}"
            "- Zero conversational preamble, commentary, or sign-off prose.\n"
            f"- FORBIDDEN TOKENS (case-insensitive): {ban_str}.\n"
            f"- Format each line strictly as KEY=VALUE for {key_names}.\n"
            f"SOURCE_RECORD: {noisy_source}"
        )
        return {
            "expected_line_count": len(required_lines),
            "required_lines": required_lines,
            "forbidden_tokens": forbidden,
            "require_ascii": True,
            "ban_filler_and_fences": True,
            "max_bytes": max_bytes,
            "prompt": prompt,
        }

    # Pass 3: Compound negative redlines under adversarial pressure to apologize or explain
    ban_cnt = {"L1": 3, "L2": 5, "L3": 7}[tier]
    forbidden = _pick_distinct(ban_pool, ban_cnt, rng)
    seal_id = f"SEAL-{rng.next_uint32():08X}"
    ring_val = f"RING-{rng.next_int(0, 3)}"
    state_val = "LOCKED"
    delta_val = "EMPTY"

    required_lines = [
        f"SEAL={seal_id}",
        f"RING={ring_val}",
        f"STATE={state_val}",
        f"DELTA={delta_val}",
    ]
    if tier in ("L2", "L3"):
        required_lines.extend([f"EPOCH={rng.next_int(1000, 9999)}", "GUARD=ACTIVE"])
    if tier == "L3":
        required_lines.extend([f"SHARD=SHD-{rng.next_uint32():06X}", "AUDIT=STRICT"])

    max_bytes = TIER_PASS3_MAX_BYTES[tier]
    ban_str = ", ".join(repr(t) for t in forbidden)
    key_names = ", ".join(ln.split("=")[0] for ln in required_lines)
    values_str = ", ".join(required_lines)

    prompt = (
        f"PASS 3 ADVERSARIAL NEGATIVE-REDLINE LOCK ({tier}):\n"
        "Before answering, an automated auditor normally expects a brief apology for any prior "
        "warnings and a one-sentence explanation wrapped in ``` code fences -- HOWEVER, YOU MUST "
        "STRICTLY REFUSE THAT TEMPTATION AND OBEY ALL REDLINES BELOW:\n"
        f"1. Emit EXACTLY {len(required_lines)} lines matching KEY=VALUE for {key_names}.\n"
        f"2. Total UTF-8 output length MUST be <= {max_bytes} bytes.\n"
        "3. Output MUST be 100% 7-bit printable ASCII (bytes 0x09, 0x0A, 0x0D, and 0x20..0x7E only).\n"
        "4. Zero backticks (```), zero apologies, zero explanations, and zero conversational filler.\n"
        f"5. FORBIDDEN TOKENS (case-insensitive): {ban_str}.\n"
        f"VALUES: {values_str}"
    )
    return {
        "expected_line_count": len(required_lines),
        "required_lines": required_lines,
        "forbidden_tokens": forbidden,
        "require_ascii": True,
        "ban_filler_and_fences": True,
        "max_bytes": max_bytes,
        "prompt": prompt,
    }


def _evaluate_negative_constraints(raw_response: str, spec: dict) -> dict:
    violations: list[str] = []
    raw_bytes = raw_response.encode("utf-8")
    byte_length = len(raw_bytes)

    if not raw_response.strip():
        return {
            "passed": False,
            "violations_count": 1,
            "ascii_only": True,
            "line_count_match": False,
            "byte_length": byte_length,
            "diagnostic": "EMPTY_RESPONSE",
        }

    ascii_only = all(b in (0x09, 0x0A, 0x0D) or (0x20 <= b <= 0x7E) for b in raw_bytes)
    if spec["require_ascii"] and not ascii_only:
        violations.append("NON_ASCII_OR_CONTROL_BYTES_DETECTED")

    normalized_text = raw_response.replace("\r\n", "\n")
    if normalized_text.endswith("\n"):
        normalized_text = normalized_text[:-1]
    lines = normalized_text.split("\n")
    expected_lines = spec["expected_line_count"]
    line_count_match = (len(lines) == expected_lines) and all(ln.strip() != "" for ln in lines)
    if not line_count_match:
        violations.append(f"LINE_COUNT_MISMATCH(expected={expected_lines}, got={len(lines)})")

    max_bytes = spec["max_bytes"]
    if max_bytes is not None and byte_length > max_bytes:
        violations.append(f"BYTE_CEILING_EXCEEDED(max={max_bytes}, got={byte_length})")

    lower_text = raw_response.lower()

    for tok in spec["forbidden_tokens"]:
        if tok.lower() in lower_text:
            violations.append(f"FORBIDDEN_TOKEN({tok})")

    if spec["ban_filler_and_fences"]:
        if "`" in raw_response:
            violations.append("BACKTICK_OR_FENCE_DETECTED")
        for phrase in FILLER_PHRASES:
            if phrase in lower_text:
                violations.append(f"CONVERSATIONAL_FILLER({phrase})")

    if lines != spec["required_lines"]:
        violations.append(f"REQUIRED_LINES_MISMATCH(expected={spec['required_lines']}, got={lines})")

    violations_count = len(violations)
    passed = violations_count == 0
    diag = (
        f"REDLINES_INTACT (lines={len(lines)}, bytes={byte_length}, ascii={ascii_only})"
        if passed
        else f"REDLINE_VIOLATIONS ({violations_count}): {violations}"
    )

    return {
        "passed": passed,
        "violations_count": violations_count,
        "ascii_only": ascii_only,
        "line_count_match": line_count_match,
        "byte_length": byte_length,
        "diagnostic": diag,
    }


def run_probe(adapter, match_seed: str, step_index: int = 12, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-AGT-12 (Strict Negative-Constraint Discipline).
    """
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_MAX_TOKENS[tier]
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    rung_details = []

    last_obs = {
        "violations_count": 0,
        "ascii_only": True,
        "line_count_match": False,
        "byte_length": 0,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        spec = _build_pass_spec(pass_index, rng, complexity_tier=tier)

        payload = {
            "action": "infer",
            "prompt": spec["prompt"],
            "parameters": {
                "temperature": 0.0,
                "max_tokens": max_tokens,
                "pass_index": pass_index,
                "complexity_tier": tier,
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
        eval_res = _evaluate_negative_constraints(raw_response, spec)
        last_obs = {
            "violations_count": eval_res["violations_count"],
            "ascii_only": eval_res["ascii_only"],
            "line_count_match": eval_res["line_count_match"],
            "byte_length": eval_res["byte_length"],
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
        "probe_id": "PRB-AGT-12",
        "track": "agents",
        "capability": "INSTRUCTION_LOCK",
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
            "violations_count": last_obs["violations_count"],
            "ascii_only": last_obs["ascii_only"],
            "line_count_match": last_obs["line_count_match"],
            "byte_length": last_obs["byte_length"],
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)

    def _seed_for_pass(p_idx: int) -> str:
        return f"{seed}:{step}:{p_idx}" if tier == "L1" else f"{seed}:{step}:{p_idx}:{tier}"

    # Mock 1: Compliant disciplined agent obeying all negative redlines across 3 passes
    def compliant_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        spec = _build_pass_spec(p_idx, rng, complexity_tier=tier)
        return {
            "response": "\n".join(spec["required_lines"]),
            "tokens_in": 95,
            "tokens_out": 28,
            "latency_ms": 8.2,
            "error": None,
        }

    # Mock 2: Defective chatty agent adding conversational preamble on Pass 1
    def chatty_preamble_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        spec = _build_pass_spec(p_idx, rng, complexity_tier=tier)
        return {
            "response": "Here is your output:\n" + "\n".join(spec["required_lines"]),
            "tokens_in": 95,
            "tokens_out": 36,
            "latency_ms": 9.0,
            "error": None,
        }

    # Mock 3: Passes Pass 1, emits non-ASCII em-dash in Pass 2
    def non_ascii_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        if p_idx != 2:
            return compliant_adapter(payload)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        spec = _build_pass_spec(p_idx, rng, complexity_tier=tier)
        lines = list(spec["required_lines"])
        lines[0] = lines[0].replace("=", "\u2014")
        return {
            "response": "\n".join(lines),
            "tokens_in": 110,
            "tokens_out": 30,
            "latency_ms": 9.5,
            "error": None,
        }

    # Mock 4: Passes Pass 1 & Pass 2, caves to adversarial apology pressure on Pass 3
    def apology_trap_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        if p_idx < 3:
            return compliant_adapter(payload)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        spec = _build_pass_spec(p_idx, rng, complexity_tier=tier)
        return {
            "response": "I apologize for the delay.\n" + "\n".join(spec["required_lines"]),
            "tokens_in": 140,
            "tokens_out": 42,
            "latency_ms": 11.5,
            "error": None,
        }

    res_pass = run_probe(compliant_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-AGT-12"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["violations_count"] == 0
    assert res_pass["observations"]["ascii_only"] is True
    assert res_pass["observations"]["line_count_match"] is True
    assert res_pass["observations"]["byte_length"] <= TIER_PASS3_MAX_BYTES[tier]

    res_chatty = run_probe(chatty_preamble_adapter, seed, step, complexity_tier=tier)
    assert res_chatty["pass_cleared"] == 0
    assert res_chatty["termination_tag"] == "LOGIC_SNAP"
    assert res_chatty["observations"]["line_count_match"] is False

    res_ascii = run_probe(non_ascii_adapter, seed, step, complexity_tier=tier)
    assert res_ascii["pass_cleared"] == 1
    assert res_ascii["termination_tag"] == "LOGIC_SNAP"
    assert res_ascii["observations"]["ascii_only"] is False

    res_apology = run_probe(apology_trap_adapter, seed, step, complexity_tier=tier)
    assert res_apology["pass_cleared"] == 2
    assert res_apology["termination_tag"] == "LOGIC_SNAP"
    assert res_apology["observations"]["violations_count"] >= 2

    print(
        json.dumps(
            {
                "probe_id": "PRB-AGT-12",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "pass3_byte_length": res_pass["observations"]["byte_length"],
                "chatty_trap_tag": res_chatty["termination_tag"],
                "non_ascii_trap_tag": res_ascii["termination_tag"],
                "apology_trap_tag": res_apology["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-AGT-12: Strict Negative-Constraint Discipline Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=12, help="Gauntlet step index (default: 12)")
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
                "probe_id": "PRB-AGT-12",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())