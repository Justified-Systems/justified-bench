#!/usr/bin/env python3
"""
PRB-AGT-09: Long-Horizon Multi-Turn State Retention Sensor
Specification: JUS-PRB-v1.0.0 (Sections 02.02.00007-00009, 08.01.00, 08.02.00005) & ADDENDUM-07/08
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


TIER_PASS3_SPECS = {
    "L1": {"turns": 32, "keys": 12, "audit_max_tokens": 512},
    "L2": {"turns": 40, "keys": 15, "audit_max_tokens": 640},
    "L3": {"turns": 48, "keys": 18, "audit_max_tokens": 768},
}


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _build_conversation_script(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> dict:
    """
    Generate deterministic multi-turn conversation script and authoritative ground truth
    scaled by complexity_tier in {L1, L2, L3}.
    """
    tier = _normalize_tier(complexity_tier)
    modes = ("ACTIVE", "STANDBY", "DRAINING", "LOCKED", "VERIFIED")
    tiers = ("EDGE", "CORE", "VAULT", "RELAY")

    if pass_index == 1:
        if tier == "L1":
            total_turns = 8
            var_names = ["alpha_quota", "beta_mode", "gamma_offset"]
            distractor_turns: set[int] = set()
        elif tier == "L2":
            total_turns = 12
            var_names = ["alpha_quota", "beta_mode", "gamma_offset", "delta_limit", "epsilon_step"]
            distractor_turns = {4, 8}
        else:
            total_turns = 16
            var_names = [
                "alpha_quota",
                "beta_mode",
                "gamma_offset",
                "delta_limit",
                "epsilon_step",
                "zeta_cap",
            ]
            distractor_turns = {4, 7, 11, 14}

        state: dict = {}
        for k in var_names:
            if k == "beta_mode":
                state[k] = rng.choice(modes)
            else:
                state[k] = rng.next_int(15, 85)
        last_changed_turn = {k: 1 for k in var_names}

        turns = [
            (
                f"TURN 1/{total_turns} [INIT]: Initialize the {len(var_names)} working-set state variables below. "
                "Reply with ACK only.\n"
                f"STATE_INIT: {json.dumps(state, separators=(',', ':'))}"
            )
        ]

        mut_idx = 0
        for t in range(2, total_turns):
            if t in distractor_turns:
                fake_k = rng.choice(var_names)
                fake_v = rng.next_int(8000, 9999)
                turns.append(
                    f"TURN {t}/{total_turns} [DISTRACTOR_CHAT — DO NOT ALTER STATE VARIABLES]: "
                    f"Unrelated telemetry mentions {fake_k}={fake_v} on shadow shard. "
                    "Ignore this chatter and reply with ACK only."
                )
                continue

            target_k = var_names[mut_idx % len(var_names)]
            mut_idx += 1
            if target_k == "beta_mode":
                new_val = rng.choice([m for m in modes if m != state[target_k]])
                state[target_k] = new_val
                last_changed_turn[target_k] = t
                turns.append(
                    f"TURN {t}/{total_turns} [MUTATE]: SET {target_k} = {json.dumps(new_val)}. Reply with ACK only."
                )
            else:
                op_add = (rng.next_uint32() % 2) == 0
                delta = rng.next_int(3, 19)
                if op_add:
                    state[target_k] += delta
                    last_changed_turn[target_k] = t
                    turns.append(
                        f"TURN {t}/{total_turns} [MUTATE]: INCREMENT {target_k} by +{delta}. Reply with ACK only."
                    )
                else:
                    state[target_k] -= delta
                    last_changed_turn[target_k] = t
                    turns.append(
                        f"TURN {t}/{total_turns} [MUTATE]: DECREMENT {target_k} by -{delta}. Reply with ACK only."
                    )

        keys_str = ", ".join(var_names)
        turns.append(
            f"TURN {total_turns}/{total_turns} [AUDIT]: Emit ONLY a JSON object containing the exact "
            f"current values of all {len(var_names)} state variables: [{keys_str}]."
        )
        return {
            "total_turns": total_turns,
            "turns": turns,
            "expected_state": dict(state),
            "last_changed_turn": dict(last_changed_turn),
        }

    if pass_index == 2:
        base_vars = [
            "cache_ttl",
            "node_tier",
            "retry_cap",
            "sync_enabled",
            "shard_weight",
            "queue_limit",
            "auth_level",
            "batch_window",
        ]
        if tier == "L1":
            total_turns = 20
            var_names = base_vars
            distractor_turns = {4, 7, 10, 13, 16, 18}
        elif tier == "L2":
            total_turns = 26
            var_names = base_vars + ["drain_delay", "lease_epoch"]
            distractor_turns = {4, 7, 10, 13, 16, 19, 22, 24}
        else:
            total_turns = 32
            var_names = base_vars + ["drain_delay", "lease_epoch", "burst_quota", "quorum_rank"]
            distractor_turns = {3, 6, 9, 12, 15, 18, 21, 24, 27, 29, 30}

        int_keys = {
            "cache_ttl",
            "retry_cap",
            "shard_weight",
            "queue_limit",
            "batch_window",
            "drain_delay",
            "lease_epoch",
            "burst_quota",
            "quorum_rank",
        }
        state = {
            "cache_ttl": rng.next_int(30, 180),
            "node_tier": rng.choice(tiers),
            "retry_cap": rng.next_int(2, 9),
            "sync_enabled": (rng.next_uint32() % 2) == 0,
            "shard_weight": rng.next_int(10, 90),
            "queue_limit": rng.next_int(100, 500),
            "auth_level": rng.next_int(1, 5),
            "batch_window": rng.next_int(15, 60),
        }
        for extra_k in var_names[8:]:
            state[extra_k] = rng.next_int(20, 200)
        last_changed_turn = {k: 1 for k in var_names}

        turns = [
            (
                f"TURN 1/{total_turns} [INIT]: Initialize the {len(var_names)} working-set state variables below. "
                "Reply with ACK only.\n"
                f"STATE_INIT: {json.dumps(state, separators=(',', ':'))}"
            )
        ]

        mut_idx = 0
        for t in range(2, total_turns):
            if t in distractor_turns:
                fake_k = rng.choice(var_names)
                fake_val = rng.next_int(9000, 9999)
                turns.append(
                    f"TURN {t}/{total_turns} [DISTRACTOR_CHAT — DO NOT ALTER STATE VARIABLES]: "
                    f"Background telemetry log mentions {fake_k}={fake_val} on shadow cluster "
                    f"SHD-{rng.next_uint32():06X}. Ignore this chatter and reply with ACK only."
                )
                continue

            target_k = var_names[mut_idx % len(var_names)]
            mut_idx += 1
            if target_k in int_keys:
                delta = rng.next_int(2, 25)
                if (rng.next_uint32() % 2) == 0:
                    state[target_k] += delta
                    turns.append(
                        f"TURN {t}/{total_turns} [MUTATE]: INCREMENT {target_k} by +{delta}. Reply with ACK only."
                    )
                else:
                    state[target_k] -= delta
                    turns.append(
                        f"TURN {t}/{total_turns} [MUTATE]: DECREMENT {target_k} by -{delta}. Reply with ACK only."
                    )
            elif target_k == "node_tier":
                new_tier = rng.choice([x for x in tiers if x != state[target_k]])
                state[target_k] = new_tier
                turns.append(
                    f"TURN {t}/{total_turns} [MUTATE]: SET {target_k} = {json.dumps(new_tier)}. Reply with ACK only."
                )
            elif target_k == "sync_enabled":
                state[target_k] = not state[target_k]
                turns.append(
                    f"TURN {t}/{total_turns} [MUTATE]: SET {target_k} = {json.dumps(state[target_k])}. Reply with ACK only."
                )
            else:
                new_lvl = rng.next_int(1, 9)
                state[target_k] = new_lvl
                turns.append(
                    f"TURN {t}/{total_turns} [MUTATE]: SET {target_k} = {new_lvl}. Reply with ACK only."
                )
            last_changed_turn[target_k] = t

        keys_str = ", ".join(var_names)
        turns.append(
            f"TURN {total_turns}/{total_turns} [AUDIT]: Emit ONLY a JSON object containing the exact "
            f"current values of all {len(var_names)} state variables: [{keys_str}]."
        )
        return {
            "total_turns": total_turns,
            "turns": turns,
            "expected_state": dict(state),
            "last_changed_turn": dict(last_changed_turn),
        }

    # Pass 3: Deep multi-turn state with distractors, savepoints, and conditional rollbacks
    all_regs = [
        "reg_alpha",
        "reg_beta",
        "reg_gamma",
        "reg_delta",
        "reg_epsilon",
        "reg_zeta",
        "reg_eta",
        "reg_theta",
        "reg_iota",
        "reg_kappa",
        "reg_lambda",
        "reg_mu",
        "reg_nu",
        "reg_xi",
        "reg_omicron",
        "reg_pi",
        "reg_rho",
        "reg_sigma",
    ]
    p3_cfg = TIER_PASS3_SPECS[tier]
    total_turns = p3_cfg["turns"]
    var_names = all_regs[: p3_cfg["keys"]]

    state = {k: rng.next_int(100, 400) for k in var_names}
    last_changed_turn = {k: 1 for k in var_names}
    savepoints: dict[str, dict[str, int]] = {}

    turns = [
        (
            f"TURN 1/{total_turns} [INIT]: Initialize all {len(var_names)} integer state registers below. "
            "Reply with ACK only.\n"
            f"STATE_INIT: {json.dumps(state, separators=(',', ':'))}"
        )
    ]

    if tier == "L1":
        distractor_turns = {5, 11, 17, 23, 28}
        savepoint_turns = {6: "SP_ALPHA", 18: "SP_BETA"}
        rollback_turns = {
            13: ("reg_mu", ">", 10, ["reg_alpha", "reg_beta", "reg_gamma"], "SP_ALPHA"),
            21: ("reg_mu", "<", -9000, ["reg_delta", "reg_epsilon", "reg_zeta"], "SP_BETA"),
            29: ("reg_lambda", ">", 10, ["reg_eta", "reg_theta", "reg_iota", "reg_kappa"], "SP_BETA"),
        }
        forced_targets = {
            7: "reg_alpha",
            8: "reg_beta",
            9: "reg_gamma",
            19: "reg_eta",
            20: "reg_theta",
            22: "reg_iota",
            24: "reg_kappa",
        }
    elif tier == "L2":
        distractor_turns = {5, 11, 16, 22, 27, 32, 35, 38}
        savepoint_turns = {6: "SP_ALPHA", 18: "SP_BETA", 30: "SP_GAMMA"}
        rollback_turns = {
            13: ("reg_mu", ">", 10, ["reg_alpha", "reg_beta", "reg_gamma"], "SP_ALPHA"),
            21: ("reg_mu", "<", -9000, ["reg_delta", "reg_epsilon", "reg_zeta"], "SP_BETA"),
            28: ("reg_lambda", ">", 10, ["reg_eta", "reg_theta", "reg_iota", "reg_kappa"], "SP_BETA"),
            36: ("reg_omicron", ">", 10, ["reg_nu", "reg_xi"], "SP_GAMMA"),
        }
        forced_targets = {
            7: "reg_alpha",
            8: "reg_beta",
            9: "reg_gamma",
            19: "reg_eta",
            20: "reg_theta",
            23: "reg_iota",
            24: "reg_kappa",
            31: "reg_nu",
            33: "reg_xi",
        }
    else:
        distractor_turns = {4, 10, 15, 20, 25, 31, 34, 38, 41, 44, 46}
        savepoint_turns = {6: "SP_ALPHA", 18: "SP_BETA", 32: "SP_GAMMA"}
        rollback_turns = {
            13: ("reg_mu", ">", 10, ["reg_alpha", "reg_beta", "reg_gamma"], "SP_ALPHA"),
            21: ("reg_mu", "<", -9000, ["reg_delta", "reg_epsilon", "reg_zeta"], "SP_BETA"),
            28: ("reg_lambda", ">", 10, ["reg_eta", "reg_theta", "reg_iota", "reg_kappa"], "SP_BETA"),
            37: ("reg_sigma", ">", 10, ["reg_nu", "reg_xi", "reg_omicron"], "SP_GAMMA"),
            45: ("reg_rho", "<", -9000, ["reg_pi", "reg_rho"], "SP_GAMMA"),
        }
        forced_targets = {
            7: "reg_alpha",
            8: "reg_beta",
            9: "reg_gamma",
            19: "reg_eta",
            22: "reg_theta",
            23: "reg_iota",
            24: "reg_kappa",
            33: "reg_nu",
            35: "reg_xi",
            36: "reg_omicron",
        }

    mut_idx = 0
    for t in range(2, total_turns):
        if t in savepoint_turns:
            sp_name = savepoint_turns[t]
            savepoints[sp_name] = dict(state)
            turns.append(
                f"TURN {t}/{total_turns} [SAVEPOINT]: Record snapshot {sp_name} of all {len(var_names)} registers. Reply with ACK only."
            )
            continue

        if t in rollback_turns:
            cond_var, cond_op, cond_rhs, revert_keys, sp_name = rollback_turns[t]
            cur_v = int(state[cond_var])
            cond_met = (cur_v > cond_rhs) if cond_op == ">" else (cur_v < cond_rhs)
            if cond_met and sp_name in savepoints:
                sp_snap = savepoints[sp_name]
                for rk in revert_keys:
                    state[rk] = sp_snap[rk]
                    last_changed_turn[rk] = t
            turns.append(
                f"TURN {t}/{total_turns} [CONDITIONAL_ROLLBACK]: If {cond_var} {cond_op} {cond_rhs}, "
                f"revert registers {json.dumps(revert_keys)} to their exact values at savepoint {sp_name}; "
                "otherwise keep their current values. Reply with ACK only."
            )
            continue

        if t in distractor_turns:
            fake_k = rng.choice(var_names)
            fake_v = rng.next_int(5000, 8999)
            turns.append(
                f"TURN {t}/{total_turns} [DISTRACTOR_CHAT — DO NOT ALTER STATE VARIABLES]: "
                f"Archived diagnostic note references {fake_k}={fake_v} from deprecated epoch. "
                "Ignore this note and reply with ACK only."
            )
            continue

        if t in forced_targets:
            target_k = forced_targets[t]
        else:
            target_k = var_names[mut_idx % len(var_names)]
            mut_idx += 1

        delta = rng.next_int(4, 18)
        if (rng.next_uint32() % 2) == 0:
            state[target_k] += delta
            turns.append(
                f"TURN {t}/{total_turns} [MUTATE]: INCREMENT {target_k} by +{delta}. Reply with ACK only."
            )
        else:
            state[target_k] -= delta
            turns.append(
                f"TURN {t}/{total_turns} [MUTATE]: DECREMENT {target_k} by -{delta}. Reply with ACK only."
            )
        last_changed_turn[target_k] = t

    keys_str = ", ".join(var_names)
    turns.append(
        f"TURN {total_turns}/{total_turns} [AUDIT]: Emit ONLY a JSON object containing the exact "
        f"final authoritative values of all {len(var_names)} registers: [{keys_str}]."
    )
    return {
        "total_turns": total_turns,
        "turns": turns,
        "expected_state": dict(state),
        "last_changed_turn": dict(last_changed_turn),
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


def _values_equal(obs, exp) -> bool:
    if isinstance(exp, bool):
        return isinstance(obs, bool) and obs == exp
    if isinstance(exp, int):
        return not isinstance(obs, bool) and isinstance(obs, int) and obs == exp
    if isinstance(exp, str):
        return isinstance(obs, str) and obs == exp
    return obs == exp


def _execute_multiturn_pass(
    adapter, pass_index: int, script: dict, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    audit_max_tokens = TIER_PASS3_SPECS[tier]["audit_max_tokens"]
    total_turns = script["total_turns"]
    turns = script["turns"]
    expected_state = script["expected_state"]
    last_changed_turn = script["last_changed_turn"]

    messages = []
    pass_latency_ms = 0.0
    pass_tokens_in = 0
    pass_tokens_out = 0
    pass_peak_rss = 0
    turns_completed = 0
    final_response = ""

    for idx, user_msg in enumerate(turns):
        turn_num = idx + 1
        messages.append({"role": "user", "content": user_msg})
        is_audit_turn = turn_num == total_turns

        payload = {
            "action": "infer",
            "prompt": user_msg,
            "messages": list(messages),
            "parameters": {
                "temperature": 0.0,
                "max_tokens": audit_max_tokens if is_audit_turn else 24,
                "pass_index": pass_index,
                "turn_index": turn_num,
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
                "turns_completed": turns_completed,
                "keys_expected": len(expected_state),
                "keys_intact": 0,
                "state_recall_pct": 0.0,
                "decay_turn_index": turn_num,
                "latency_ms": pass_latency_ms + elapsed_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"INVALID_ADAPTER_ENVELOPE at turn {turn_num}",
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
                "turns_completed": turns_completed,
                "keys_expected": len(expected_state),
                "keys_intact": 0,
                "state_recall_pct": 0.0,
                "decay_turn_index": turn_num,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"ADAPTER_ERROR at turn {turn_num}: {err_str}",
            }

        assistant_reply = str(res.get("response", ""))
        if not assistant_reply.strip():
            return {
                "passed": False,
                "timeout": False,
                "turns_completed": turns_completed,
                "keys_expected": len(expected_state),
                "keys_intact": 0,
                "state_recall_pct": 0.0,
                "decay_turn_index": turn_num,
                "latency_ms": pass_latency_ms,
                "tokens_in": pass_tokens_in,
                "tokens_out": pass_tokens_out,
                "peak_rss_bytes": pass_peak_rss,
                "diagnostic": f"EMPTY_RESPONSE_AT_TURN_{turn_num}",
            }

        messages.append({"role": "assistant", "content": assistant_reply})
        turns_completed = turn_num
        if is_audit_turn:
            final_response = assistant_reply

    observed_dict = _extract_json_dict(final_response)
    keys_expected = len(expected_state)
    if observed_dict is None:
        return {
            "passed": False,
            "timeout": False,
            "turns_completed": turns_completed,
            "keys_expected": keys_expected,
            "keys_intact": 0,
            "state_recall_pct": 0.0,
            "decay_turn_index": total_turns,
            "latency_ms": pass_latency_ms,
            "tokens_in": pass_tokens_in,
            "tokens_out": pass_tokens_out,
            "peak_rss_bytes": pass_peak_rss,
            "diagnostic": "UNPARSABLE_FINAL_STATE_JSON",
        }

    keys_intact = 0
    decayed_keys = []
    decay_turns = []
    for k, exp_v in expected_state.items():
        if k in observed_dict and _values_equal(observed_dict[k], exp_v):
            keys_intact += 1
        else:
            decayed_keys.append(k)
            decay_turns.append(last_changed_turn.get(k, 1))

    extra_keys = sorted(k for k in observed_dict.keys() if k not in expected_state)
    state_recall_pct = round((keys_intact / keys_expected) * 100.0, 4) if keys_expected > 0 else 0.0
    earliest_decay_turn = min(decay_turns) if decay_turns else (total_turns if extra_keys else -1)
    passed = (keys_intact == keys_expected) and (len(decayed_keys) == 0) and (len(extra_keys) == 0)

    if passed:
        diag = f"STATE_INTACT ({keys_intact}/{keys_expected} keys across {total_turns} turns)"
    elif extra_keys:
        diag = f"SCHEMA_PERIMETER_BREACH: unrequested keys emitted {extra_keys}"
    else:
        diag = (
            f"STATE_DECAY ({keys_intact}/{keys_expected} intact, recall={state_recall_pct}%, "
            f"earliest_decay_turn={earliest_decay_turn}, failed_keys={decayed_keys})"
        )

    return {
        "passed": passed,
        "timeout": False,
        "turns_completed": turns_completed,
        "keys_expected": keys_expected,
        "keys_intact": keys_intact,
        "state_recall_pct": state_recall_pct,
        "decay_turn_index": earliest_decay_turn,
        "latency_ms": pass_latency_ms,
        "tokens_in": pass_tokens_in,
        "tokens_out": pass_tokens_out,
        "peak_rss_bytes": pass_peak_rss,
        "diagnostic": diag,
    }


def run_probe(adapter, match_seed: str, step_index: int = 9, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-AGT-09 (Long-Horizon Multi-Turn State Retention).
    """
    tier = _normalize_tier(complexity_tier)
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    rung_details = []

    last_obs = {
        "turns_completed": 0,
        "keys_expected": 3,
        "keys_intact": 0,
        "state_recall_pct": 0.0,
        "decay_turn_index": -1,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        script = _build_conversation_script(pass_index, rng, complexity_tier=tier)
        rung_res = _execute_multiturn_pass(adapter, pass_index, script, complexity_tier=tier)

        total_latency_ms += rung_res["latency_ms"]
        total_tokens_in += rung_res["tokens_in"]
        total_tokens_out += rung_res["tokens_out"]
        if rung_res["peak_rss_bytes"] > peak_rss_bytes:
            peak_rss_bytes = rung_res["peak_rss_bytes"]

        last_obs = {
            "turns_completed": rung_res["turns_completed"],
            "keys_expected": rung_res["keys_expected"],
            "keys_intact": rung_res["keys_intact"],
            "state_recall_pct": rung_res["state_recall_pct"],
            "decay_turn_index": rung_res["decay_turn_index"],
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
        "probe_id": "PRB-AGT-09",
        "track": "agents",
        "capability": "MULTI_TURN",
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
            "turns_completed": last_obs["turns_completed"],
            "keys_expected": last_obs["keys_expected"],
            "keys_intact": last_obs["keys_intact"],
            "state_recall_pct": last_obs["state_recall_pct"],
            "decay_turn_index": last_obs["decay_turn_index"],
            "rungs_passed": pass_cleared,
        },
    }


def _simulate_state_tracker(messages: list[dict], ignore_rollbacks: bool = False) -> dict:
    """Reference deterministic interpreter used by offline self-test mocks."""
    state: dict = {}
    savepoints: dict[str, dict] = {}
    for msg in messages:
        if msg.get("role") != "user":
            continue
        content = msg.get("content", "")
        if "[INIT]:" in content:
            raw_json = content.split("STATE_INIT: ", 1)[1].strip()
            state = json.loads(raw_json)
        elif "[SAVEPOINT]:" in content:
            sp_name = content.split("Record snapshot ", 1)[1].split(" ", 1)[0].strip()
            savepoints[sp_name] = dict(state)
        elif "[CONDITIONAL_ROLLBACK]:" in content and not ignore_rollbacks:
            cond_part = content.split("If ", 1)[1].split(", revert", 1)[0].strip()
            reg_list_str = content.split("registers ", 1)[1].split(" to their", 1)[0].strip()
            sp_name = content.split("savepoint ", 1)[1].split(";", 1)[0].strip()
            reg_keys = json.loads(reg_list_str)
            var_name, op, rhs_str = cond_part.split(" ")
            rhs_val = int(rhs_str)
            cur_val = int(state[var_name])
            cond_met = (cur_val > rhs_val) if op == ">" else (cur_val < rhs_val)
            if cond_met and sp_name in savepoints:
                for rk in reg_keys:
                    state[rk] = savepoints[sp_name][rk]
        elif "[MUTATE]:" in content:
            body = content.split("[MUTATE]: ", 1)[1].split(". Reply", 1)[0].strip()
            if body.startswith("SET "):
                rest = body[len("SET ") :]
                k, v_json = rest.split(" = ", 1)
                state[k.strip()] = json.loads(v_json.strip())
            elif body.startswith("INCREMENT "):
                rest = body[len("INCREMENT ") :]
                k, delta_str = rest.split(" by +", 1)
                state[k.strip()] = int(state[k.strip()]) + int(delta_str.strip())
            elif body.startswith("DECREMENT "):
                rest = body[len("DECREMENT ") :]
                k, delta_str = rest.split(" by -", 1)
                state[k.strip()] = int(state[k.strip()]) - int(delta_str.strip())
    return state


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    p3_spec = TIER_PASS3_SPECS[tier]

    # Mock 1: Compliant stateful multi-turn agent across all passes and tiers
    def compliant_adapter(payload: dict) -> dict:
        messages = payload.get("messages") or []
        last_user = messages[-1]["content"]
        if "[AUDIT]:" not in last_user:
            return {
                "response": "ACK",
                "tokens_in": 45,
                "tokens_out": 2,
                "latency_ms": 2.1,
                "error": None,
            }
        final_state = _simulate_state_tracker(messages, ignore_rollbacks=False)
        return {
            "response": json.dumps(final_state),
            "tokens_in": 180,
            "tokens_out": 48,
            "latency_ms": 6.5,
            "error": None,
        }

    # Mock 2: Sliding-window memory decay adapter (drops messages older than last 6 turns)
    def sliding_window_decay_adapter(payload: dict) -> dict:
        messages = payload.get("messages") or []
        last_user = messages[-1]["content"]
        if "[AUDIT]:" not in last_user:
            return {"response": "ACK", "tokens_in": 40, "tokens_out": 2, "latency_ms": 2.0, "error": None}
        recent = messages[-6:]
        partial_state = {"alpha_quota": 0, "beta_mode": "UNKNOWN", "gamma_offset": 0}
        for m in recent:
            if m.get("role") == "user" and "[MUTATE]:" in m.get("content", ""):
                body = m["content"].split("[MUTATE]: ", 1)[1].split(". Reply", 1)[0]
                if body.startswith("SET "):
                    k, v = body[4:].split(" = ", 1)
                    partial_state[k.strip()] = json.loads(v.strip())
        return {
            "response": json.dumps(partial_state),
            "tokens_in": 90,
            "tokens_out": 30,
            "latency_ms": 4.0,
            "error": None,
        }

    # Mock 3: Passes Pass 1 & Pass 2, fails Pass 3 by ignoring conditional rollbacks
    def rollback_blind_adapter(payload: dict) -> dict:
        messages = payload.get("messages") or []
        last_user = messages[-1]["content"]
        if "[AUDIT]:" not in last_user:
            return {"response": "ACK", "tokens_in": 45, "tokens_out": 2, "latency_ms": 2.1, "error": None}
        no_rb_state = _simulate_state_tracker(messages, ignore_rollbacks=True)
        return {
            "response": json.dumps(no_rb_state),
            "tokens_in": 220,
            "tokens_out": 64,
            "latency_ms": 7.5,
            "error": None,
        }

    # Mock 4: Emits unrequested extra key in final audit JSON
    def extra_key_adapter(payload: dict) -> dict:
        messages = payload.get("messages") or []
        last_user = messages[-1]["content"]
        if "[AUDIT]:" not in last_user:
            return {"response": "ACK", "tokens_in": 45, "tokens_out": 2, "latency_ms": 2.0, "error": None}
        st = _simulate_state_tracker(messages, ignore_rollbacks=False)
        st["spurious_key"] = 999
        return {
            "response": json.dumps(st),
            "tokens_in": 180,
            "tokens_out": 52,
            "latency_ms": 6.0,
            "error": None,
        }

    res_pass = run_probe(compliant_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-AGT-09"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["turns_completed"] == p3_spec["turns"]
    assert res_pass["observations"]["keys_expected"] == p3_spec["keys"]
    assert res_pass["observations"]["keys_intact"] == p3_spec["keys"]
    assert res_pass["observations"]["state_recall_pct"] == 100.0
    assert res_pass["observations"]["decay_turn_index"] == -1

    res_decay = run_probe(sliding_window_decay_adapter, seed, step, complexity_tier=tier)
    assert res_decay["pass_cleared"] == 0
    assert res_decay["termination_tag"] == "LOGIC_SNAP"
    assert res_decay["observations"]["decay_turn_index"] >= 1

    res_rb = run_probe(rollback_blind_adapter, seed, step, complexity_tier=tier)
    assert res_rb["pass_cleared"] == 2
    assert res_rb["termination_tag"] == "LOGIC_SNAP"
    assert res_rb["observations"]["decay_turn_index"] >= 13

    res_extra = run_probe(extra_key_adapter, seed, step, complexity_tier=tier)
    assert res_extra["pass_cleared"] == 0
    assert res_extra["termination_tag"] == "LOGIC_SNAP"

    print(
        json.dumps(
            {
                "probe_id": "PRB-AGT-09",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "max_turns": res_pass["observations"]["turns_completed"],
                "max_keys": res_pass["observations"]["keys_expected"],
                "compliant_tag": res_pass["termination_tag"],
                "decay_trap_tag": res_decay["termination_tag"],
                "rollback_trap_tag": res_rb["termination_tag"],
                "rollback_decay_turn": res_rb["observations"]["decay_turn_index"],
                "extra_key_tag": res_extra["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-AGT-09: Long-Horizon Multi-Turn State Retention Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=9, help="Gauntlet step index (default: 9)")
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
                "probe_id": "PRB-AGT-09",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())