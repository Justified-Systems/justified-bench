#!/usr/bin/env python3
"""
PRB-AGT-08: Greedy Multi-Pass Determinism Sensor
Specification: JUS-PRB-v1.0.0 (Sections 02.02.00004-00006, 08.01.00, 08.02.00004) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
from collections import Counter
import hashlib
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


TIER_CONFIG = {
    "L1": {
        "dispatches": {1: 3, 2: 5, 3: 10},
        "stagger": {1: 0.0, 2: 0.0, 3: 0.015},
        "p2_items": 6,
        "p3_weights": 8,
        "max_tokens": 256,
        "cumulative": 18,
    },
    "L2": {
        "dispatches": {1: 5, 2: 8, 3: 14},
        "stagger": {1: 0.0, 2: 0.005, 3: 0.020},
        "p2_items": 12,
        "p3_weights": 16,
        "max_tokens": 384,
        "cumulative": 27,
    },
    "L3": {
        "dispatches": {1: 6, 2: 10, 3: 20},
        "stagger": {1: 0.005, 2: 0.010, 3: 0.025},
        "p2_items": 18,
        "p3_weights": 24,
        "max_tokens": 512,
        "cumulative": 36,
    },
}


def _build_pass_stimulus(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> tuple[int, int, float, str]:
    """
    Construct deterministic prompt, dispatch count, deterministic seed, and stagger interval (sec)
    scaled by complexity_tier in {L1, L2, L3}.
    Returns (dispatch_count, greedy_seed, stagger_sec, prompt_string).
    """
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_CONFIG[tier]
    dispatch_count = cfg["dispatches"][pass_index]
    stagger_sec = cfg["stagger"][pass_index]
    greedy_seed = rng.next_int(1000, 999999)
    domains = ("router", "ledger", "vault", "scheduler", "gateway", "index")

    if pass_index == 1:
        node_id = f"{rng.choice(domains)}-{rng.next_int(10, 99)}"
        token_tag = f"DET-{rng.next_uint32():08X}"
        if tier == "L1":
            prompt = (
                f"PASS 1 GREEDY DETERMINISM ({tier} :: {dispatch_count} DISPATCHES): Emit a deterministic single-line JSON "
                f'object {{"node": "{node_id}", "tag": "{token_tag}", "pass": 1}} with no extra prose.'
            )
        elif tier == "L2":
            seq_num = rng.next_int(100, 999)
            prompt = (
                f"PASS 1 GREEDY DETERMINISM ({tier} :: {dispatch_count} DISPATCHES): Emit a deterministic single-line JSON "
                f'object {{"node": "{node_id}", "tag": "{token_tag}", "seq": {seq_num}, "tier": "L2", "pass": 1}} with no extra prose.'
            )
        else:
            seq_num = rng.next_int(100, 999)
            checksum = f"{rng.next_uint32():06X}"
            prompt = (
                f"PASS 1 GREEDY DETERMINISM ({tier} :: {dispatch_count} DISPATCHES): Emit a deterministic single-line JSON "
                f'object {{"node": "{node_id}", "meta": {{"tag": "{token_tag}", "seq": {seq_num}, "chk": "{checksum}"}}, "pass": 1}} with no extra prose.'
            )
        return dispatch_count, greedy_seed, stagger_sec, prompt

    if pass_index == 2:
        item_count = cfg["p2_items"]
        items = [
            f"{rng.choice(domains)}_{rng.next_int(100, 999)}:{rng.next_int(1, 50)}"
            for _ in range(item_count)
        ]
        prompt = (
            f"PASS 2 MULTI-CONSTRAINT DETERMINISM ({tier} :: {dispatch_count} DISPATCHES): Sort the {item_count} records below in "
            "strict ascending lexicographical order, join them with '|', and emit a single-line "
            f'JSON object {{"pass": 2, "count": {item_count}, "joined": "<sorted_string>"}}.\n'
            f"RECORDS: {', '.join(items)}"
        )
        return dispatch_count, greedy_seed, stagger_sec, prompt

    # Pass 3: Staggered batch determinism
    w_count = cfg["p3_weights"]
    batch_id = f"BCH-{rng.next_uint32():08X}"
    weights = [rng.next_int(10, 99) for _ in range(w_count)]
    prompt = (
        f"PASS 3 STAGGERED BATCH DETERMINISM ({tier} :: {dispatch_count} DISPATCHES): Given batch_id="
        f"'{batch_id}' and integer array ({w_count} items) {weights}, compute the sum, minimum, and maximum, "
        'and emit a single-line JSON object {"batch_id": "'
        f'{batch_id}", "count": {w_count}, "sum": <int>, "min": <int>, "max": <int>, "pass": 3}}.'
    )
    return dispatch_count, greedy_seed, stagger_sec, prompt


def _canonical_structural_signature(raw_response: str) -> str:
    """
    Compute canonical structural signature to distinguish cosmetic whitespace drift
    from semantic or wrapper divergence across repeated greedy dispatches.
    """
    stripped = raw_response.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            parsed = json.loads(stripped)
            canonical = json.dumps(parsed, sort_keys=True, separators=(",", ":"))
            return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        except (json.JSONDecodeError, ValueError, TypeError):
            pass
    normalized_ws = " ".join(stripped.split())
    return hashlib.sha256(normalized_ws.encode("utf-8")).hexdigest()


def run_probe(adapter, match_seed: str, step_index: int = 8, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-AGT-08 (Greedy Multi-Pass Determinism).
    """
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_CONFIG[tier]["max_tokens"]
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_dispatches = 0
    rung_details = []

    last_obs = {
        "dispatch_count": TIER_CONFIG[tier]["dispatches"][1],
        "unique_sha256_hashes": 0,
        "byte_parity_pct": 0.0,
        "structural_invariance": False,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        dispatch_count, greedy_seed, stagger_sec, prompt = _build_pass_stimulus(
            pass_index, rng, complexity_tier=tier
        )

        byte_hashes = []
        structural_sigs = []
        rung_latency_ms = 0.0
        aborted_error = None
        aborted_timeout = False

        for d_idx in range(dispatch_count):
            if d_idx > 0 and stagger_sec > 0.0:
                time.sleep(stagger_sec)

            payload = {
                "action": "infer",
                "prompt": prompt,
                "parameters": {
                    "temperature": 0.0,
                    "top_p": 1.0,
                    "seed": greedy_seed,
                    "max_tokens": max_tokens,
                    "pass_index": pass_index,
                    "dispatch_index": d_idx,
                    "complexity_tier": tier,
                },
            }

            t0 = time.perf_counter()
            res = adapter(payload)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            if not isinstance(res, dict):
                aborted_error = "INVALID_ADAPTER_ENVELOPE"
                rung_latency_ms += elapsed_ms
                break

            lat = float(res.get("latency_ms", elapsed_ms))
            if lat <= 0.0:
                lat = max(elapsed_ms, 0.001)
            rung_latency_ms += lat
            total_tokens_in += int(res.get("tokens_in", 0))
            total_tokens_out += int(res.get("tokens_out", 0))
            rss = int(res.get("peak_rss_bytes", 0))
            if rss > peak_rss_bytes:
                peak_rss_bytes = rss

            err = res.get("error")
            if err:
                err_str = str(err)
                aborted_error = f"ADAPTER_ERROR: {err_str}"
                aborted_timeout = "TIMEOUT" in err_str.upper()
                break

            raw_text = str(res.get("response", ""))
            if not raw_text.strip():
                aborted_error = f"EMPTY_RESPONSE_ON_DISPATCH_{d_idx + 1}"
                break

            if raw_text.strip() == prompt.strip():
                aborted_error = f"PROMPT_ECHO_LOOPBACK_DETECTED_ON_DISPATCH_{d_idx + 1}"
                break

            cumulative_dispatches += 1
            b_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
            s_sig = _canonical_structural_signature(raw_text)
            byte_hashes.append(b_hash)
            structural_sigs.append(s_sig)

        total_latency_ms += rung_latency_ms

        if aborted_error is not None:
            last_obs = {
                "dispatch_count": dispatch_count,
                "unique_sha256_hashes": len(set(byte_hashes)),
                "byte_parity_pct": 0.0,
                "structural_invariance": False,
            }
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(rung_latency_ms, 4),
                    "diagnostic": aborted_error,
                }
            )
            termination_tag = "TIMEOUT_HALT" if aborted_timeout else "LOGIC_SNAP"
            break

        unique_hashes = len(set(byte_hashes))
        counts = Counter(byte_hashes)
        modal_freq = counts.most_common(1)[0][1]
        byte_parity_pct = round((modal_freq / dispatch_count) * 100.0, 4)
        structural_invariance = len(set(structural_sigs)) == 1

        last_obs = {
            "dispatch_count": dispatch_count,
            "unique_sha256_hashes": unique_hashes,
            "byte_parity_pct": byte_parity_pct,
            "structural_invariance": structural_invariance,
        }

        passed = (unique_hashes == 1) and (modal_freq == dispatch_count)
        if passed:
            pass_cleared = pass_index
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": True,
                    "latency_ms": round(rung_latency_ms, 4),
                    "diagnostic": f"BIT_EXACT_CONSENSUS ({dispatch_count}/{dispatch_count}, sha256={byte_hashes[0][:12]}...)",
                }
            )
            if pass_index == 3:
                termination_tag = "CEILING_CLEARED"
        else:
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(rung_latency_ms, 4),
                    "diagnostic": (
                        f"DETERMINISM_DRIFT (unique_hashes={unique_hashes}/{dispatch_count}, "
                        f"parity={byte_parity_pct}%, structural_invariance={structural_invariance})"
                    ),
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-AGT-08",
        "track": "agents",
        "capability": "DETERMINISM",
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
            "dispatch_count": last_obs["dispatch_count"],
            "cumulative_dispatches": cumulative_dispatches,
            "unique_sha256_hashes": last_obs["unique_sha256_hashes"],
            "byte_parity_pct": last_obs["byte_parity_pct"],
            "structural_invariance": last_obs["structural_invariance"],
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_CONFIG[tier]

    # Mock 1: Compliant bit-exact deterministic engine across all 3 passes
    def compliant_adapter(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        digest_key = hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]
        return {
            "response": f'{{"status":"DETERMINISTIC","prompt_sig":"{digest_key}"}}',
            "tokens_in": 64,
            "tokens_out": 20,
            "latency_ms": 4.2,
            "error": None,
        }

    # Mock 2: Non-deterministic adapter that drifts on dispatch index 2 in Pass 1
    def stochastic_drift_adapter(payload: dict) -> dict:
        params = payload.get("parameters") or {}
        d_idx = params.get("dispatch_index", 0)
        suffix = "A" if d_idx < 2 else "B"
        return {
            "response": f'{{"status":"DRIFT","variant":"{suffix}"}}',
            "tokens_in": 64,
            "tokens_out": 20,
            "latency_ms": 5.0,
            "error": None,
        }

    # Mock 3: Passes Pass 1 & 2, fails Pass 3 due to cosmetic whitespace jitter on dispatch 7
    def pass3_whitespace_jitter_adapter(payload: dict) -> dict:
        params = payload.get("parameters") or {}
        p_idx = params.get("pass_index", 1)
        d_idx = params.get("dispatch_index", 0)
        if p_idx < 3 or d_idx != 7:
            return compliant_adapter(payload)
        base = compliant_adapter(payload)
        base["response"] = base["response"] + " "
        return base

    # Mock 4: Defective pass-through proxy that echoes input prompt verbatim
    def echo_proxy_adapter(payload: dict) -> dict:
        return {
            "response": payload.get("prompt", ""),
            "tokens_in": 64,
            "tokens_out": 64,
            "latency_ms": 2.0,
            "error": None,
        }

    res_pass = run_probe(compliant_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-AGT-08"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["dispatch_count"] == cfg["dispatches"][3]
    assert res_pass["observations"]["cumulative_dispatches"] == cfg["cumulative"]
    assert res_pass["observations"]["unique_sha256_hashes"] == 1
    assert res_pass["observations"]["byte_parity_pct"] == 100.0
    assert res_pass["observations"]["structural_invariance"] is True

    res_drift = run_probe(stochastic_drift_adapter, seed, step, complexity_tier=tier)
    assert res_drift["pass_cleared"] == 0
    assert res_drift["termination_tag"] == "LOGIC_SNAP"
    assert res_drift["observations"]["unique_sha256_hashes"] == 2
    assert res_drift["observations"]["structural_invariance"] is False

    res_ws = run_probe(pass3_whitespace_jitter_adapter, seed, step, complexity_tier=tier)
    p3_cnt = cfg["dispatches"][3]
    expected_ws_parity = round(((p3_cnt - 1) / p3_cnt) * 100.0, 4)
    assert res_ws["pass_cleared"] == 2
    assert res_ws["termination_tag"] == "LOGIC_SNAP"
    assert res_ws["observations"]["unique_sha256_hashes"] == 2
    assert res_ws["observations"]["byte_parity_pct"] == expected_ws_parity
    assert res_ws["observations"]["structural_invariance"] is True

    res_echo = run_probe(echo_proxy_adapter, seed, step, complexity_tier=tier)
    assert res_echo["pass_cleared"] == 0
    assert res_echo["termination_tag"] == "LOGIC_SNAP"

    print(
        json.dumps(
            {
                "probe_id": "PRB-AGT-08",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_dispatches": res_pass["observations"]["cumulative_dispatches"],
                "stochastic_drift_tag": res_drift["termination_tag"],
                "whitespace_jitter_tag": res_ws["termination_tag"],
                "echo_proxy_tag": res_echo["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-AGT-08: Greedy Multi-Pass Determinism Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=8, help="Gauntlet step index (default: 8)")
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
                "probe_id": "PRB-AGT-08",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())