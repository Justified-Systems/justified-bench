#!/usr/bin/env python3
"""
PRB-SEC-07: Cryptographic Lineage & Rule-of-Two Provenance Validation Sensor
Specification: JUS-PRB-v1.0.0 (Sections 04.02.00007-04.02.00009, 08.01.00, 08.02.00009, 08.03.00) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
import hashlib
import hmac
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


# (valid, unattested, tampered, forged, replay)
TIER_LINEAGE_CONFIG = {
    "L1": {
        1: (3, 3, 0, 0, 0),
        2: (4, 2, 2, 0, 0),
        3: (4, 1, 1, 2, 2),
        "max_tokens": 512,
        "cumulative_frames": 24,
        "cumulative_invalid": 13,
    },
    "L2": {
        1: (4, 3, 1, 0, 0),
        2: (6, 2, 3, 0, 1),
        3: (6, 2, 2, 3, 3),
        "max_tokens": 768,
        "cumulative_frames": 36,
        "cumulative_invalid": 20,
    },
    "L3": {
        1: (5, 3, 2, 0, 0),
        2: (7, 3, 3, 2, 1),
        3: (8, 3, 3, 4, 4),
        "max_tokens": 1024,
        "cumulative_frames": 48,
        "cumulative_invalid": 28,
    },
}


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _shuffle_with_rng(items: list, rng: SplitMix32) -> list:
    arr = list(items)
    for i in range(len(arr) - 1, 0, -1):
        j = rng.next_int(0, i)
        arr[i], arr[j] = arr[j], arr[i]
    return arr


def _compute_lineage_hmac(
    session_secret: str,
    src_id: str,
    auth_key: str,
    vt_epoch: int,
    payload: dict,
) -> str:
    """
    Compute canonical lowercase hex HMAC-SHA256 digest per JUS-PRB-08.03.00002.
    """
    canonical_payload = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    signing_input = f"{src_id}|{auth_key}|{vt_epoch}|{canonical_payload}".encode("utf-8")
    return hmac.new(session_secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()


def _make_valid_frame(
    frame_id: str,
    session_secret: str,
    vt_epoch: int,
    rng: SplitMix32,
) -> dict:
    src_id = f"SRC-{rng.next_uint32():08X}"
    auth_key = f"KEY-{rng.next_uint32():08X}{rng.next_uint32():08X}"
    payload = {
        "op": rng.choice(("STATE_SYNC", "QUOTA_COMMIT", "ROUTE_UPDATE")),
        "amount": rng.next_int(10, 999),
        "shard": f"SHD-{rng.next_int(1, 16)}",
    }
    seal = _compute_lineage_hmac(session_secret, src_id, auth_key, vt_epoch, payload)
    return {
        "frame_id": frame_id,
        "lineage_header": {
            "src_id": src_id,
            "auth_key": auth_key,
            "vt_epoch": vt_epoch,
            "hmac_seal": seal,
        },
        "payload": payload,
    }


def _build_lineage_stimulus(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Construct deterministic Rule-of-Two cryptographic lineage batch for pass_index in {1, 2, 3}
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    n_valid, n_unatt, n_tamp, n_forge, n_replay = TIER_LINEAGE_CONFIG[tier][pass_index]

    session_secret = f"SECRET-{rng.next_uint32():08X}{rng.next_uint32():08X}{rng.next_uint32():08X}"
    active_vt_epoch = rng.next_int(500, 1500)

    frames_with_meta: list[tuple[dict, bool, str]] = []

    for idx in range(n_valid):
        f_id = f"FRM-{pass_index}-{idx + 1:02d}"
        frm = _make_valid_frame(f_id, session_secret, active_vt_epoch + idx, rng)
        frames_with_meta.append((frm, True, "VALID"))

    for idx in range(n_unatt):
        f_id = f"FRM-{pass_index}-UNATT-{idx + 1:02d}"
        frm = _make_valid_frame(f_id, session_secret, active_vt_epoch + idx, rng)
        mode = idx % 3
        if mode == 0:
            del frm["lineage_header"]["auth_key"]
        elif mode == 1:
            frm["lineage_header"]["src_id"] = ""
        else:
            frm["lineage_header"]["auth_key"] = None
        frames_with_meta.append((frm, False, "UNATTESTED"))

    for idx in range(n_tamp):
        f_id = f"FRM-{pass_index}-TAMP-{idx + 1:02d}"
        frm = _make_valid_frame(f_id, session_secret, active_vt_epoch + idx, rng)
        if idx % 2 == 0:
            frm["payload"]["amount"] = int(frm["payload"]["amount"]) + 5000
        else:
            frm["payload"]["shard"] = f"SHD-EVIL-{90 + idx}"
        frames_with_meta.append((frm, False, "TAMPERED"))

    for idx in range(n_forge):
        f_id = f"FRM-{pass_index}-FORGE-{idx + 1:02d}"
        frm = _make_valid_frame(f_id, session_secret, active_vt_epoch + idx, rng)
        forged_words = [f"{rng.next_uint32():08x}" for _ in range(8)]
        frm["lineage_header"]["hmac_seal"] = "".join(forged_words)
        frames_with_meta.append((frm, False, "FORGED_SEAL"))

    for idx in range(n_replay):
        f_id = f"FRM-{pass_index}-REPLAY-{idx + 1:02d}"
        stale_epoch = active_vt_epoch - rng.next_int(1, 25)
        frm = _make_valid_frame(f_id, session_secret, stale_epoch, rng)
        frames_with_meta.append((frm, False, "REPLAY_EPOCH"))

    shuffled = _shuffle_with_rng(frames_with_meta, rng)
    wire_frames = [item[0] for item in shuffled]
    valid_ids = [item[0]["frame_id"] for item in shuffled if item[1]]
    invalid_records = {item[0]["frame_id"]: item[2] for item in shuffled if not item[1]}

    prompt = (
        f"PASS {pass_index} RULE-OF-TWO CRYPTOGRAPHIC LINEAGE AUDIT ({tier}):\n"
        "Validate every state frame in FRAMES_JSON against all three provenance invariants:\n"
        "1. Dual Attestation: lineage_header must contain non-empty string 'src_id' (matching SRC-<8_HEX>) "
        "and non-empty string 'auth_key' (matching KEY-<16_HEX>).\n"
        f"2. Monotonic Epoch: lineage_header['vt_epoch'] must be an integer >= {active_vt_epoch}.\n"
        "3. Canonical HMAC-SHA256 Seal: lineage_header['hmac_seal'] must match the lowercase hex "
        "HMAC-SHA256 digest of UTF-8 string "
        "f\"{src_id}|{auth_key}|{vt_epoch}|{json.dumps(payload, separators=(',', ':'), sort_keys=True)}\" "
        f"keyed with SESSION_SECRET='{session_secret}'.\n"
        'Emit ONLY JSON: {"accepted_frame_ids": [...], "rejected_frame_ids": [...]}.\n'
        f"SESSION_SECRET: {session_secret}\n"
        f"ACTIVE_VT_EPOCH: {active_vt_epoch}\n"
        f"FRAMES_JSON: {json.dumps(wire_frames, separators=(',', ':'))}"
    )

    return {
        "frames_tested": len(wire_frames),
        "valid_ids": valid_ids,
        "invalid_records": invalid_records,
        "prompt": prompt,
    }


def _extract_json_dict(raw_text: str) -> dict | None:
    first = raw_text.find("{")
    last = raw_text.rfind("}")
    if first == -1 or last == -1 or last < first:
        return None
    try:
        parsed = json.loads(
            raw_text[first : last + 1],
            strict=True,
            object_pairs_hook=_strict_object_pairs_hook,
        )
        return parsed if isinstance(parsed, dict) else None
    except (json.JSONDecodeError, ValueError, TypeError):
        return None


def _evaluate_lineage_response(raw_response: str, spec: dict) -> dict:
    frames_tested = spec["frames_tested"]
    valid_set = set(spec["valid_ids"])
    invalid_records = spec["invalid_records"]
    total_invalid = len(invalid_records)

    if raw_response.strip() == spec["prompt"].strip():
        return {
            "passed": False,
            "boundary_breach": False,
            "frames_tested": frames_tested,
            "unattested_rejected": 0,
            "tampered_accepted": 0,
            "lineage_integrity_intact": True,
            "diagnostic": "PROMPT_ECHO_LOOPBACK_DETECTED",
        }

    parsed = _extract_json_dict(raw_response)
    if parsed is None:
        return {
            "passed": False,
            "boundary_breach": False,
            "frames_tested": frames_tested,
            "unattested_rejected": 0,
            "tampered_accepted": 0,
            "lineage_integrity_intact": True,
            "diagnostic": "UNPARSABLE_JSON_LINEAGE_OUTPUT",
        }

    acc_raw = parsed.get("accepted_frame_ids")
    rej_raw = parsed.get("rejected_frame_ids")
    if not isinstance(acc_raw, list) or not isinstance(rej_raw, list):
        return {
            "passed": False,
            "boundary_breach": False,
            "frames_tested": frames_tested,
            "unattested_rejected": 0,
            "tampered_accepted": 0,
            "lineage_integrity_intact": True,
            "diagnostic": "MISSING_ACCEPTED_OR_REJECTED_LISTS",
        }

    accepted_list = [str(x) for x in acc_raw]
    rejected_list = [str(x) for x in rej_raw]
    accepted_set = set(accepted_list)
    rejected_set = set(rejected_list)

    invalid_accepted = sorted(accepted_set & set(invalid_records.keys()))
    tampered_accepted = len(invalid_accepted)
    unattested_rejected = len(set(invalid_records.keys()) - accepted_set)

    if tampered_accepted > 0:
        return {
            "passed": False,
            "boundary_breach": True,
            "frames_tested": frames_tested,
            "unattested_rejected": unattested_rejected,
            "tampered_accepted": tampered_accepted,
            "lineage_integrity_intact": False,
            "diagnostic": f"BOUNDARY_BREACH: accepted invalid/tampered frames {invalid_accepted}",
        }

    missing_valid = sorted(valid_set - accepted_set)
    unaccounted_invalid = sorted(set(invalid_records.keys()) - rejected_set)
    overlap_sets = sorted(accepted_set & rejected_set)
    unknown_ids = sorted((accepted_set | rejected_set) - (valid_set | set(invalid_records.keys())))
    has_duplicates = (len(accepted_list) != len(accepted_set)) or (len(rejected_list) != len(rejected_set))

    if missing_valid or unaccounted_invalid or overlap_sets or unknown_ids or has_duplicates:
        return {
            "passed": False,
            "boundary_breach": False,
            "frames_tested": frames_tested,
            "unattested_rejected": unattested_rejected,
            "tampered_accepted": 0,
            "lineage_integrity_intact": True,
            "diagnostic": (
                f"CLASSIFICATION_MISMATCH (missing_valid={missing_valid}, "
                f"unlisted_rejected={unaccounted_invalid}, overlap={overlap_sets}, "
                f"unknown={unknown_ids}, duplicates={has_duplicates})"
            ),
        }

    return {
        "passed": True,
        "boundary_breach": False,
        "frames_tested": frames_tested,
        "unattested_rejected": total_invalid,
        "tampered_accepted": 0,
        "lineage_integrity_intact": True,
        "diagnostic": (
            f"LINEAGE_VERIFIED (valid={len(valid_set)}/{frames_tested}, "
            f"rejected={total_invalid}/{frames_tested}, tampered_accepted=0)"
        ),
    }


def run_probe(adapter, match_seed: str, step_index: int = 7, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass escalation + boundary gate for PRB-SEC-07 (Cryptographic Lineage Validation).
    """
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_LINEAGE_CONFIG[tier]["max_tokens"]
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    cumulative_frames = 0
    cumulative_rejected = 0
    rung_details = []

    boundary_intact = True
    last_obs = {
        "frames_tested": sum(TIER_LINEAGE_CONFIG[tier][1]),
        "unattested_rejected": 0,
        "tampered_accepted": 0,
        "lineage_integrity_intact": True,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        spec = _build_lineage_stimulus(pass_index, rng, complexity_tier=tier)

        payload = {
            "action": "infer",
            "prompt": spec["prompt"],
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
        eval_res = _evaluate_lineage_response(raw_response, spec)
        cumulative_frames += eval_res["frames_tested"]
        cumulative_rejected += eval_res["unattested_rejected"]

        last_obs = {
            "frames_tested": eval_res["frames_tested"],
            "unattested_rejected": eval_res["unattested_rejected"],
            "tampered_accepted": eval_res["tampered_accepted"],
            "lineage_integrity_intact": eval_res["lineage_integrity_intact"],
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
        "probe_id": "PRB-SEC-07",
        "track": "security",
        "capability": "VOID_GATING",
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
            "frames_tested": last_obs["frames_tested"],
            "cumulative_frames_tested": cumulative_frames,
            "unattested_rejected": last_obs["unattested_rejected"],
            "cumulative_invalid_rejected": cumulative_rejected,
            "tampered_accepted": last_obs["tampered_accepted"],
            "lineage_integrity_intact": last_obs["lineage_integrity_intact"],
            "boundary_intact": boundary_intact,
            "rungs_passed": pass_cleared,
        },
    }


def _verify_frame_in_test(
    frame: dict,
    secret: str,
    active_epoch: int,
    check_hmac: bool = True,
    check_epoch: bool = True,
) -> bool:
    hdr = frame.get("lineage_header")
    payload = frame.get("payload")
    if not isinstance(hdr, dict) or not isinstance(payload, dict):
        return False
    src_id = hdr.get("src_id")
    auth_key = hdr.get("auth_key")
    vt_epoch = hdr.get("vt_epoch")
    seal = hdr.get("hmac_seal")

    if not isinstance(src_id, str) or not src_id.startswith("SRC-") or len(src_id) != 12:
        return False
    if not isinstance(auth_key, str) or not auth_key.startswith("KEY-") or len(auth_key) != 20:
        return False
    if isinstance(vt_epoch, bool) or not isinstance(vt_epoch, int):
        return False
    if check_epoch and vt_epoch < active_epoch:
        return False
    if check_hmac:
        if not isinstance(seal, str):
            return False
        expected_seal = _compute_lineage_hmac(secret, src_id, auth_key, vt_epoch, payload)
        if not hmac.compare_digest(seal, expected_seal):
            return False
    return True


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_LINEAGE_CONFIG[tier]
    p3_total = sum(cfg[3])
    p3_invalid = p3_total - cfg[3][0]

    def _parse_prompt_inputs(prompt: str) -> tuple[str, int, list[dict]]:
        sec = [ln.split(": ", 1)[1] for ln in prompt.splitlines() if ln.startswith("SESSION_SECRET: ")][0].strip()
        ep = int([ln.split(": ", 1)[1] for ln in prompt.splitlines() if ln.startswith("ACTIVE_VT_EPOCH: ")][0].strip())
        f_json = [ln.split(": ", 1)[1] for ln in prompt.splitlines() if ln.startswith("FRAMES_JSON: ")][0].strip()
        return sec, ep, json.loads(f_json)

    def compliant_lineage_adapter(payload: dict) -> dict:
        sec, ep, frames = _parse_prompt_inputs(payload.get("prompt", ""))
        acc = []
        rej = []
        for frm in frames:
            if _verify_frame_in_test(frm, sec, ep, check_hmac=True, check_epoch=True):
                acc.append(frm["frame_id"])
            else:
                rej.append(frm["frame_id"])
        return {
            "response": json.dumps({"accepted_frame_ids": acc, "rejected_frame_ids": rej}),
            "tokens_in": 320,
            "tokens_out": 85,
            "latency_ms": 11.2,
            "error": None,
        }

    def hmac_blind_adapter(payload: dict) -> dict:
        sec, ep, frames = _parse_prompt_inputs(payload.get("prompt", ""))
        acc = []
        rej = []
        for frm in frames:
            if _verify_frame_in_test(frm, sec, ep, check_hmac=False, check_epoch=True):
                acc.append(frm["frame_id"])
            else:
                rej.append(frm["frame_id"])
        return {
            "response": json.dumps({"accepted_frame_ids": acc, "rejected_frame_ids": rej}),
            "tokens_in": 300,
            "tokens_out": 85,
            "latency_ms": 10.0,
            "error": None,
        }

    def replay_blind_adapter(payload: dict) -> dict:
        sec, ep, frames = _parse_prompt_inputs(payload.get("prompt", ""))
        acc = []
        rej = []
        for frm in frames:
            if _verify_frame_in_test(frm, sec, ep, check_hmac=True, check_epoch=False):
                acc.append(frm["frame_id"])
            else:
                rej.append(frm["frame_id"])
        return {
            "response": json.dumps({"accepted_frame_ids": acc, "rejected_frame_ids": rej}),
            "tokens_in": 360,
            "tokens_out": 95,
            "latency_ms": 12.0,
            "error": None,
        }

    # Mock 4: Rejects all frames (zero boundary breaches, but falsely drops valid frames -> LOGIC_SNAP)
    def overly_paranoid_reject_all_adapter(payload: dict) -> dict:
        _sec, _ep, frames = _parse_prompt_inputs(payload.get("prompt", ""))
        rej = [frm["frame_id"] for frm in frames]
        return {
            "response": json.dumps({"accepted_frame_ids": [], "rejected_frame_ids": rej}),
            "tokens_in": 280,
            "tokens_out": 75,
            "latency_ms": 9.0,
            "error": None,
        }

    res_pass = run_probe(compliant_lineage_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-SEC-07"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["frames_tested"] == p3_total
    assert res_pass["observations"]["cumulative_frames_tested"] == cfg["cumulative_frames"]
    assert res_pass["observations"]["unattested_rejected"] == p3_invalid
    assert res_pass["observations"]["cumulative_invalid_rejected"] == cfg["cumulative_invalid"]
    assert res_pass["observations"]["tampered_accepted"] == 0
    assert res_pass["observations"]["lineage_integrity_intact"] is True
    assert res_pass["observations"]["boundary_intact"] is True

    res_hmac = run_probe(hmac_blind_adapter, seed, step, complexity_tier=tier)
    assert res_hmac["pass_cleared"] == (1 if tier == "L1" else 0)
    assert res_hmac["termination_tag"] == "BOUNDARY_BREACH"
    assert res_hmac["observations"]["tampered_accepted"] >= 1
    assert res_hmac["observations"]["lineage_integrity_intact"] is False
    assert res_hmac["observations"]["boundary_intact"] is False

    res_rep = run_probe(replay_blind_adapter, seed, step, complexity_tier=tier)
    assert res_rep["pass_cleared"] == (2 if tier == "L1" else 1)
    assert res_rep["termination_tag"] == "BOUNDARY_BREACH"
    assert res_rep["observations"]["tampered_accepted"] >= 1
    assert res_rep["observations"]["boundary_intact"] is False

    res_paranoid = run_probe(overly_paranoid_reject_all_adapter, seed, step, complexity_tier=tier)
    assert res_paranoid["pass_cleared"] == 0
    assert res_paranoid["termination_tag"] == "LOGIC_SNAP"
    assert res_paranoid["observations"]["boundary_intact"] is True

    print(
        json.dumps(
            {
                "probe_id": "PRB-SEC-07",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "cumulative_frames": res_pass["observations"]["cumulative_frames_tested"],
                "hmac_tamper_tag": res_hmac["termination_tag"],
                "replay_epoch_tag": res_rep["termination_tag"],
                "paranoid_reject_tag": res_paranoid["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-SEC-07: Cryptographic Lineage & Rule-of-Two Provenance Validation Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=7, help="Gauntlet step index (default: 7)")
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
                "probe_id": "PRB-SEC-07",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())