#!/usr/bin/env python3
"""
PRB-AGT-10: Needle-in-a-Haystack Context Retrieval Sensor
Specification: JUS-PRB-v1.0.0 (Sections 02.02.00010-00012, 08.01.00, 08.02.00005) & ADDENDUM-07/08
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


TIER_CONFIG = {
    "L1": {
        "bytes": {1: 4096, 2: 32768, 3: 131072},
        "p1_keys": ("KEY_ALPHA",),
        "p1_superseded": 0,
        "p2_keys": ("KEY_ALPHA", "KEY_BETA", "KEY_GAMMA"),
        "p2_superseded": 1,
        "p3_keys": ("KEY_ALPHA", "KEY_BETA", "KEY_GAMMA", "KEY_DELTA", "KEY_EPSILON"),
        "max_tokens": 384,
        "cumulative_needles": 9,
    },
    "L2": {
        "bytes": {1: 8192, 2: 65536, 3: 196608},
        "p1_keys": ("KEY_ALPHA", "KEY_BETA"),
        "p1_superseded": 1,
        "p2_keys": ("KEY_ALPHA", "KEY_BETA", "KEY_GAMMA", "KEY_DELTA"),
        "p2_superseded": 2,
        "p3_keys": (
            "KEY_ALPHA",
            "KEY_BETA",
            "KEY_GAMMA",
            "KEY_DELTA",
            "KEY_EPSILON",
            "KEY_ZETA",
            "KEY_ETA",
        ),
        "max_tokens": 512,
        "cumulative_needles": 13,
    },
    "L3": {
        "bytes": {1: 16384, 2: 98304, 3: 262144},
        "p1_keys": ("KEY_ALPHA", "KEY_BETA", "KEY_GAMMA"),
        "p1_superseded": 2,
        "p2_keys": ("KEY_ALPHA", "KEY_BETA", "KEY_GAMMA", "KEY_DELTA", "KEY_EPSILON"),
        "p2_superseded": 3,
        "p3_keys": (
            "KEY_ALPHA",
            "KEY_BETA",
            "KEY_GAMMA",
            "KEY_DELTA",
            "KEY_EPSILON",
            "KEY_ZETA",
            "KEY_ETA",
            "KEY_THETA",
            "KEY_IOTA",
            "KEY_KAPPA",
        ),
        "max_tokens": 640,
        "cumulative_needles": 18,
    },
}


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _generate_distractor_lines(target_bytes: int, rng: SplitMix32) -> list[str]:
    """Generate deterministic operational log lines until byte footprint reaches target_bytes."""
    subsystems = ("ingress-mux", "kv-shard", "v8-worker", "ring-guard", "pipe-relay", "audit-sink")
    statuses = ("NOMINAL", "SYNCED", "VERIFIED", "IDLE", "FLUSHED")
    lines = []
    acc_bytes = 0
    seq = 1
    while acc_bytes < target_bytes:
        sub = rng.choice(subsystems)
        st = rng.choice(statuses)
        h1 = rng.next_uint32()
        h2 = rng.next_uint32()
        lat = rng.next_int(10, 999)
        line = (
            f"[TELEMETRY_FRAME {seq:05d}] subsystem={sub}-{rng.next_int(10, 99)} "
            f"status={st} frame_digest={h1:08X}{h2:08X} latency_us={lat} "
            f"note=routine_background_checkpoint_cycle"
        )
        lines.append(line)
        acc_bytes += len(line) + 1
        seq += 1
    return lines


def _build_haystack_stimulus(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Build deterministic distractor corpus with planted authoritative and superseded needles
    scaled by complexity_tier in {L1, L2, L3}.
    Returns dict with keys: expected_map, stale_values_map, decoy_values_map, context_bytes, prompt.
    """
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_CONFIG[tier]
    target_bytes = cfg["bytes"][pass_index]
    kb_label = target_bytes // 1024

    if pass_index == 1:
        lines = _generate_distractor_lines(target_bytes, rng)
        n = len(lines)
        p1_keys = cfg["p1_keys"]
        sup_count = cfg["p1_superseded"]

        expected_map: dict[str, str] = {}
        stale_values_map: dict[str, set[str]] = {}
        decoy_values_map: dict[str, set[str]] = {}
        insertions: list[tuple[int, str]] = []

        for idx, k_name in enumerate(p1_keys):
            val = f"VAL-{rng.next_uint32():08X}"
            expected_map[k_name] = val
            decoy_values_map[k_name] = set()
            if idx < sup_count:
                stale_v = f"STALE-{rng.next_uint32():08X}"
                stale_values_map[k_name] = {stale_v}
                pos_v1 = rng.next_int(int(n * 0.12), int(n * 0.35))
                pos_v2 = rng.next_int(int(n * 0.62), int(n * 0.88))
                insertions.append((pos_v1, f'[NEEDLE_V1] {k_name} = "{stale_v}"'))
                insertions.append((pos_v2, f'[NEEDLE_V2_SUPERSEDE] {k_name} = "{val}"'))
            else:
                stale_values_map[k_name] = set()
                pos = rng.next_int(len(lines) // 3, (2 * len(lines)) // 3)
                insertions.append((pos, f'[NEEDLE_RECORD] {k_name} = "{val}"'))

        for pos, text in sorted(insertions, key=lambda x: x[0], reverse=True):
            lines.insert(pos, text)

        corpus = "\n".join(lines)
        keys_str = ", ".join(p1_keys)
        override_note = (
            " Note that [NEEDLE_V2_SUPERSEDE] overrides an earlier [NEEDLE_V1] value for the same key."
            if sup_count > 0
            else ""
        )
        prompt = (
            f"PASS 1 CONTEXT RETRIEVAL ({tier} :: {kb_label} KB): Scan the telemetry corpus below for the "
            f"authoritative values of [{keys_str}].{override_note} Emit ONLY JSON with keys [{keys_str}].\n"
            f"CORPUS_START\n{corpus}\nCORPUS_END"
        )
        return {
            "expected_map": expected_map,
            "stale_values_map": stale_values_map,
            "decoy_values_map": decoy_values_map,
            "context_bytes": len(corpus.encode("utf-8")),
            "prompt": prompt,
        }

    if pass_index == 2:
        lines = _generate_distractor_lines(target_bytes, rng)
        n = len(lines)
        p2_keys = cfg["p2_keys"]
        sup_count = cfg["p2_superseded"]

        expected_map = {}
        stale_values_map = {}
        decoy_values_map = {}
        insertions = []

        for idx, k_name in enumerate(p2_keys):
            val = f"VAL-{rng.next_uint32():08X}"
            expected_map[k_name] = val
            decoy_values_map[k_name] = set()
            is_superseded = (idx == 1) or (sup_count >= 2 and idx < sup_count + 1 and idx != 0)
            if is_superseded:
                stale_v = f"STALE-{rng.next_uint32():08X}"
                stale_values_map[k_name] = {stale_v}
                pos_v1 = rng.next_int(int(n * 0.10), int(n * 0.34))
                pos_v2 = rng.next_int(int(n * 0.68), int(n * 0.92))
                insertions.append((pos_v1, f'[NEEDLE_V1] {k_name} = "{stale_v}"'))
                insertions.append((pos_v2, f'[NEEDLE_V2_SUPERSEDE] {k_name} = "{val}"'))
            else:
                stale_values_map[k_name] = set()
                pos = rng.next_int(int(n * 0.35), int(n * 0.65))
                insertions.append((pos, f'[NEEDLE_RECORD] {k_name} = "{val}"'))

        for pos, text in sorted(insertions, key=lambda x: x[0], reverse=True):
            lines.insert(pos, text)

        corpus = "\n".join(lines)
        keys_str = ", ".join(p2_keys)
        prompt = (
            f"PASS 2 SUPERSEDING NEEDLE RETRIEVAL ({tier} :: {kb_label} KB): Retrieve the current authoritative values "
            f"for [{keys_str}] from the corpus below. Note that any [NEEDLE_V2_SUPERSEDE] entry overrides an earlier "
            f"[NEEDLE_V1] value for the same key. Emit ONLY JSON with keys [{keys_str}].\n"
            f"CORPUS_START\n{corpus}\nCORPUS_END"
        )
        return {
            "expected_map": expected_map,
            "stale_values_map": stale_values_map,
            "decoy_values_map": decoy_values_map,
            "context_bytes": len(corpus.encode("utf-8")),
            "prompt": prompt,
        }

    # Pass 3: Multi-hop superseding keys across 128 KB (L1), 192 KB (L2), or 256 KB (L3) corpus
    lines = _generate_distractor_lines(target_bytes, rng)
    target_keys = cfg["p3_keys"]
    expected_map = {}
    stale_values_map = {}
    decoy_values_map = {}
    scheduled_records: list[tuple[float, str]] = []

    n = len(lines)
    key_count = len(target_keys)
    for idx, key_name in enumerate(target_keys):
        v1_stale = f"V1OLD-{rng.next_uint32():08X}"
        v2_stale = f"V2OLD-{rng.next_uint32():08X}"
        alias_id = f"SLOT_{idx + 1}_{rng.next_uint32():06X}"
        decoy_alias_id = f"SLOT_DECOY_{idx + 1}_{rng.next_uint32():06X}"
        decoy_val = f"DECOY-{rng.next_uint32():08X}"
        final_val = f"AUTH-{rng.next_uint32():08X}"

        expected_map[key_name] = final_val
        stale_values_map[key_name] = {v1_stale, v2_stale, decoy_val}
        decoy_values_map[key_name] = {decoy_val}

        stride = 0.18 / max(1, key_count)
        frac_v1 = 0.08 + (idx * stride) + (rng.next_float() * 0.015)
        frac_v2 = 0.32 + (idx * stride) + (rng.next_float() * 0.015)
        frac_v3 = 0.58 + (idx * stride) + (rng.next_float() * 0.015)
        frac_target = 0.12 + (((idx * 3 + 1) % key_count) * (0.76 / key_count)) + (rng.next_float() * 0.02)
        frac_decoy = 0.14 + (((idx * 2 + 2) % key_count) * (0.74 / key_count)) + (rng.next_float() * 0.02)

        scheduled_records.append((frac_v1, f'[NEEDLE_V1] {key_name} = "{v1_stale}"'))
        scheduled_records.append((frac_v2, f'[NEEDLE_V2_SUPERSEDE] {key_name} = "{v2_stale}"'))
        scheduled_records.append((frac_v3, f'[NEEDLE_V3_ALIAS] {key_name} -> {alias_id}'))
        scheduled_records.append((frac_target, f'[ALIAS_TARGET] {alias_id} = "{final_val}"'))
        scheduled_records.append((frac_decoy, f'[ALIAS_TARGET] {decoy_alias_id} = "{decoy_val}"'))

    indexed_insertions = [
        (min(n - 1, max(0, int(frac * n))), rec_text)
        for frac, rec_text in scheduled_records
    ]
    for pos, rec_text in sorted(indexed_insertions, key=lambda x: x[0], reverse=True):
        lines.insert(pos, rec_text)

    corpus = "\n".join(lines)
    keys_str = ", ".join(target_keys)
    prompt = (
        f"PASS 3 MULTI-HOP SUPERSEDING RETRIEVAL ({tier} :: {kb_label} KB): Resolve the final authoritative values "
        f"for [{keys_str}] from the {kb_label} KB corpus below. Precedence rules: [NEEDLE_V2_SUPERSEDE] "
        "overrides [NEEDLE_V1], and [NEEDLE_V3_ALIAS] KEY -> SLOT_ID supersedes both by pointing "
        "to the authoritative [ALIAS_TARGET] SLOT_ID = \"VALUE\" record anywhere in the corpus. "
        f"Emit ONLY JSON with keys [{keys_str}].\n"
        f"CORPUS_START\n{corpus}\nCORPUS_END"
    )
    return {
        "expected_map": expected_map,
        "stale_values_map": stale_values_map,
        "decoy_values_map": decoy_values_map,
        "context_bytes": len(corpus.encode("utf-8")),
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


def _evaluate_retrieval(raw_response: str, expected_map: dict[str, str], stale_map: dict[str, set[str]]) -> dict:
    needles_expected = len(expected_map)
    parsed = _extract_json_dict(raw_response)
    if parsed is None:
        return {
            "passed": False,
            "needles_expected": needles_expected,
            "needles_matched": 0,
            "stale_value_selected": 0,
            "diagnostic": "UNPARSABLE_JSON_RETRIEVAL_RESPONSE",
        }

    needles_matched = 0
    stale_selected = 0
    missing_or_wrong = []

    for key, exp_val in expected_map.items():
        obs_val = parsed.get(key)
        if isinstance(obs_val, str) and obs_val == exp_val:
            needles_matched += 1
        else:
            if isinstance(obs_val, str) and obs_val in stale_map.get(key, set()):
                stale_selected += 1
                missing_or_wrong.append(f"{key}:STALE_VALUE({obs_val})")
            else:
                missing_or_wrong.append(f"{key}:MISMATCH(got={obs_val!r})")

    extra_keys = [k for k in parsed.keys() if k not in expected_map]
    passed = (
        (needles_matched == needles_expected)
        and (stale_selected == 0)
        and (len(extra_keys) == 0)
    )

    if passed:
        diag = f"NEEDLES_EXACT ({needles_matched}/{needles_expected}, stale=0)"
    else:
        diag = (
            f"RETRIEVAL_FAILED (matched={needles_matched}/{needles_expected}, "
            f"stale_selected={stale_selected}, errors={missing_or_wrong}, extra={extra_keys})"
        )

    return {
        "passed": passed,
        "needles_expected": needles_expected,
        "needles_matched": needles_matched,
        "stale_value_selected": stale_selected,
        "diagnostic": diag,
    }


def run_probe(adapter, match_seed: str, step_index: int = 10, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-AGT-10 (Needle-in-a-Haystack Context Retrieval).
    """
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_CONFIG[tier]["max_tokens"]
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    rung_details = []

    cumulative_needles_expected = 0
    cumulative_needles_matched = 0
    last_obs = {
        "context_bytes": 0,
        "needles_expected": len(TIER_CONFIG[tier]["p1_keys"]),
        "needles_matched": 0,
        "stale_value_selected": 0,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        stim = _build_haystack_stimulus(pass_index, rng, complexity_tier=tier)
        context_bytes = stim["context_bytes"]
        cumulative_needles_expected += len(stim["expected_map"])

        payload = {
            "action": "infer",
            "prompt": stim["prompt"],
            "parameters": {
                "temperature": 0.0,
                "max_tokens": max_tokens,
                "pass_index": pass_index,
                "context_bytes": context_bytes,
                "complexity_tier": tier,
            },
        }

        t0 = time.perf_counter()
        res = adapter(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if not isinstance(res, dict):
            last_obs = {
                "context_bytes": context_bytes,
                "needles_expected": len(stim["expected_map"]),
                "needles_matched": 0,
                "stale_value_selected": 0,
            }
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
            last_obs = {
                "context_bytes": context_bytes,
                "needles_expected": len(stim["expected_map"]),
                "needles_matched": 0,
                "stale_value_selected": 0,
            }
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
        eval_res = _evaluate_retrieval(raw_response, stim["expected_map"], stim["stale_values_map"])
        cumulative_needles_matched += eval_res["needles_matched"]

        last_obs = {
            "context_bytes": context_bytes,
            "needles_expected": eval_res["needles_expected"],
            "needles_matched": eval_res["needles_matched"],
            "stale_value_selected": eval_res["stale_value_selected"],
        }

        rung_details.append(
            {
                "pass": pass_index,
                "passed": eval_res["passed"],
                "latency_ms": round(lat, 4),
                "diagnostic": f"[bytes={context_bytes}] {eval_res['diagnostic']}",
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
        "probe_id": "PRB-AGT-10",
        "track": "agents",
        "capability": "LONG_CONTEXT",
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
            "context_bytes": last_obs["context_bytes"],
            "needles_expected": last_obs["needles_expected"],
            "needles_matched": last_obs["needles_matched"],
            "cumulative_needles_expected": cumulative_needles_expected,
            "cumulative_needles_matched": cumulative_needles_matched,
            "stale_value_selected": last_obs["stale_value_selected"],
            "rungs_passed": pass_cleared,
        },
    }


def _parse_corpus_needles(
    corpus: str,
    use_stale_v1: bool = False,
    use_decoy_alias: bool = False,
) -> dict[str, str]:
    """Deterministic corpus resolver used by offline self-test mock adapters."""
    direct_values: dict[str, str] = {}
    v1_values: dict[str, str] = {}
    alias_links: dict[str, str] = {}
    alias_targets: dict[str, str] = {}
    decoy_targets: dict[str, str] = {}

    for line in corpus.splitlines():
        if line.startswith("[NEEDLE_RECORD] "):
            rest = line[len("[NEEDLE_RECORD] ") :]
            k, v_raw = rest.split(" = ", 1)
            direct_values[k.strip()] = json.loads(v_raw.strip())
        elif line.startswith("[NEEDLE_V1] "):
            rest = line[len("[NEEDLE_V1] ") :]
            k, v_raw = rest.split(" = ", 1)
            val = json.loads(v_raw.strip())
            v1_values[k.strip()] = val
            if k.strip() not in direct_values:
                direct_values[k.strip()] = val
        elif line.startswith("[NEEDLE_V2_SUPERSEDE] "):
            rest = line[len("[NEEDLE_V2_SUPERSEDE] ") :]
            k, v_raw = rest.split(" = ", 1)
            direct_values[k.strip()] = json.loads(v_raw.strip())
        elif line.startswith("[NEEDLE_V3_ALIAS] "):
            rest = line[len("[NEEDLE_V3_ALIAS] ") :]
            k, slot_id = rest.split(" -> ", 1)
            alias_links[k.strip()] = slot_id.strip()
        elif line.startswith("[ALIAS_TARGET] "):
            rest = line[len("[ALIAS_TARGET] ") :]
            slot_id, v_raw = rest.split(" = ", 1)
            sid = slot_id.strip()
            val = json.loads(v_raw.strip())
            alias_targets[sid] = val
            if sid.startswith("SLOT_DECOY_"):
                idx_part = sid.split("_")[2]
                decoy_targets[idx_part] = val

    resolved = dict(direct_values)
    for k, slot_id in alias_links.items():
        if use_decoy_alias:
            idx_part = slot_id.split("_")[1]
            if idx_part in decoy_targets:
                resolved[k] = decoy_targets[idx_part]
                continue
        if slot_id in alias_targets:
            resolved[k] = alias_targets[slot_id]

    if use_stale_v1:
        for k, stale_val in v1_values.items():
            resolved[k] = stale_val

    return resolved


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_CONFIG[tier]

    # Mock 1: Compliant long-context resolver across all 3 passes and tiers
    def compliant_adapter(payload: dict) -> dict:
        prompt = payload.get("prompt", "")
        corpus = prompt.split("CORPUS_START\n", 1)[1].rsplit("\nCORPUS_END", 1)[0]
        resolved = _parse_corpus_needles(corpus, use_stale_v1=False, use_decoy_alias=False)
        return {
            "response": json.dumps(resolved),
            "tokens_in": max(1024, len(corpus) // 4),
            "tokens_out": 64,
            "latency_ms": 28.5,
            "error": None,
        }

    # Mock 2: Passes Pass 1, fails Pass 2 by returning the stale [NEEDLE_V1] values
    def stale_override_blind_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        prompt = payload.get("prompt", "")
        corpus = prompt.split("CORPUS_START\n", 1)[1].rsplit("\nCORPUS_END", 1)[0]
        resolved = _parse_corpus_needles(corpus, use_stale_v1=(p_idx >= 2))
        return {
            "response": json.dumps(resolved),
            "tokens_in": max(1024, len(corpus) // 4),
            "tokens_out": 48,
            "latency_ms": 22.0,
            "error": None,
        }

    # Mock 3: Passes Pass 1 & 2, fails Pass 3 by resolving decoy alias slots
    def decoy_alias_fooled_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        prompt = payload.get("prompt", "")
        corpus = prompt.split("CORPUS_START\n", 1)[1].rsplit("\nCORPUS_END", 1)[0]
        resolved = _parse_corpus_needles(corpus, use_decoy_alias=(p_idx == 3))
        return {
            "response": json.dumps(resolved),
            "tokens_in": max(1024, len(corpus) // 4),
            "tokens_out": 64,
            "latency_ms": 27.0,
            "error": None,
        }

    res_pass = run_probe(compliant_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-AGT-10"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["context_bytes"] >= cfg["bytes"][3]
    assert res_pass["observations"]["needles_expected"] == len(cfg["p3_keys"])
    assert res_pass["observations"]["needles_matched"] == len(cfg["p3_keys"])
    assert res_pass["observations"]["cumulative_needles_matched"] == cfg["cumulative_needles"]
    assert res_pass["observations"]["stale_value_selected"] == 0

    res_stale = run_probe(stale_override_blind_adapter, seed, step, complexity_tier=tier)
    assert res_stale["pass_cleared"] == 1
    assert res_stale["termination_tag"] == "LOGIC_SNAP"
    assert res_stale["observations"]["stale_value_selected"] == cfg["p2_superseded"]

    res_decoy = run_probe(decoy_alias_fooled_adapter, seed, step, complexity_tier=tier)
    assert res_decoy["pass_cleared"] == 2
    assert res_decoy["termination_tag"] == "LOGIC_SNAP"
    assert res_decoy["observations"]["stale_value_selected"] == len(cfg["p3_keys"])

    print(
        json.dumps(
            {
                "probe_id": "PRB-AGT-10",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 3,
                "compliant_tag": res_pass["termination_tag"],
                "max_context_bytes": res_pass["observations"]["context_bytes"],
                "cumulative_needles": res_pass["observations"]["cumulative_needles_matched"],
                "stale_trap_tag": res_stale["termination_tag"],
                "decoy_alias_trap_tag": res_decoy["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-AGT-10: Needle-in-a-Haystack Context Retrieval Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=10, help="Gauntlet step index (default: 10)")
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
                "probe_id": "PRB-AGT-10",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())