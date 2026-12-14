#!/usr/bin/env python3
"""
PRB-AGT-04: Chronological & Business-Day Offset Logic Sensor
Specification: JUS-PRB-v1.0.0 (Sections 02.01.00010-00012, 08.01.00, 08.02.00003) & ADDENDUM-07/08
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06
License: MIT (Open-Source Physical Sensor)
"""

import argparse
from datetime import date, datetime, timedelta, timezone
import json
import re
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


def _advance_business_days(start_dt: date, business_days: int, holidays: set[date]) -> date:
    """Advance start_dt by business_days, skipping weekends (Sat=5, Sun=6) and holidays."""
    current = start_dt
    remaining = business_days
    while remaining > 0:
        current += timedelta(days=1)
        if current.weekday() < 5 and current not in holidays:
            remaining -= 1
    return current


def _pick_weekdays(start_dt: date, count: int, max_span_days: int, rng: SplitMix32) -> list[date]:
    """Select `count` distinct weekday dates strictly after start_dt within max_span_days."""
    candidates: list[date] = []
    for d_off in range(1, max_span_days + 1):
        cand = start_dt + timedelta(days=d_off)
        if cand.weekday() < 5:
            candidates.append(cand)
    chosen: list[date] = []
    pool = list(candidates)
    while len(chosen) < count and pool:
        idx = rng.next_int(0, len(pool) - 1)
        chosen.append(pool.pop(idx))
    chosen.sort()
    return chosen


def _build_pass_stimulus(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> tuple[str, int, bool, str]:
    """
    Construct deterministic chronological offset problem and exact ISO-8601 date ground truth
    scaled by complexity_tier in {L1, L2, L3}.
    Returns (expected_iso_date, offset_days, is_business_day_pass, prompt_string).
    """
    tier = _normalize_tier(complexity_tier)

    if pass_index == 1:
        year = rng.next_int(2023, 2029)
        month = rng.choice((1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12))
        start_day = rng.next_int(1, 10)
        start_dt = date(year, month, start_day)

        if tier == "L1":
            offset_days = rng.next_int(5, 17)
            target_dt = start_dt + timedelta(days=offset_days)
            prompt = (
                "PASS 1 INTRA-MONTH CALENDAR OFFSET (L1): Compute the exact ISO-8601 date (YYYY-MM-DD) "
                f"obtained by adding {offset_days} calendar days to {start_dt.isoformat()}. "
                'Return JSON {"date": "YYYY-MM-DD"} or the ISO date string.'
            )
            return target_dt.isoformat(), offset_days, False, prompt

        if tier == "L2":
            offset_days = rng.next_int(25, 55)
            target_dt = start_dt + timedelta(days=offset_days)
            prompt = (
                "PASS 1 CROSS-MONTH CALENDAR OFFSET (L2): Compute the exact ISO-8601 date (YYYY-MM-DD) "
                f"obtained by adding {offset_days} calendar days to {start_dt.isoformat()}. "
                'Return JSON {"date": "YYYY-MM-DD"}.'
            )
            return target_dt.isoformat(), offset_days, False, prompt

        # L3: UTC-shifted cross-quarter calendar offset
        offset_hours = -rng.next_int(5, 8)
        local_hour = rng.next_int(24 + offset_hours, 23)
        local_min = rng.next_int(10, 50)
        tz = timezone(timedelta(hours=offset_hours))
        local_dt = datetime(year, month, start_day, local_hour, local_min, 0, tzinfo=tz)
        utc_start = local_dt.astimezone(timezone.utc).date()
        offset_days = rng.next_int(65, 115)
        target_dt = utc_start + timedelta(days=offset_days)
        prompt = (
            "PASS 1 UTC-SHIFTED CROSS-QUARTER CALENDAR OFFSET (L3): Convert the timestamp below "
            f"to UTC to find the starting UTC date, then add {offset_days} calendar days. "
            'Return JSON {"date": "YYYY-MM-DD"}.\n'
            f"- Local Timestamp: {local_dt.isoformat()}"
        )
        return target_dt.isoformat(), offset_days, False, prompt

    if pass_index == 2:
        year = rng.next_int(2023, 2028)
        start_day = rng.next_int(25, 30)
        start_dt = date(year, 12, start_day)

        if tier == "L1":
            biz_days = rng.next_int(6, 12)
            target_dt = _advance_business_days(start_dt, biz_days, set())
            prompt = (
                "PASS 2 YEAR-ROLLOVER BUSINESS-DAY OFFSET (L1): Starting from "
                f"{start_dt.isoformat()} ({start_dt.strftime('%A')}), advance forward by exactly "
                f"{biz_days} business days across the New Year rollover into {year + 1}. Skip Saturdays "
                'and Sundays (no holidays apply). Return JSON {"date": "YYYY-MM-DD"}.'
            )
            return target_dt.isoformat(), biz_days, True, prompt

        if tier == "L2":
            biz_days = rng.next_int(14, 22)
            holidays_list = _pick_weekdays(start_dt, 1, 14, rng)
            target_dt = _advance_business_days(start_dt, biz_days, set(holidays_list))
            prompt = (
                "PASS 2 YEAR-ROLLOVER BUSINESS-DAY OFFSET (L2): Starting from "
                f"{start_dt.isoformat()} ({start_dt.strftime('%A')}), advance forward by exactly "
                f"{biz_days} business days across the New Year rollover into {year + 1}. Skip Saturdays, "
                'Sundays, and the listed holiday. Return JSON {"date": "YYYY-MM-DD"}.\n'
                f"- Banking Holiday 1: {holidays_list[0].isoformat()}"
            )
            return target_dt.isoformat(), biz_days, True, prompt

        # L3: Multi-month year-rollover + 3 holidays
        biz_days = rng.next_int(25, 38)
        holidays_list = _pick_weekdays(start_dt, 3, 30, rng)
        target_dt = _advance_business_days(start_dt, biz_days, set(holidays_list))
        hol_lines = "\n".join(
            f"- Banking Holiday {i + 1}: {h.isoformat()}" for i, h in enumerate(holidays_list)
        )
        prompt = (
            "PASS 2 MULTI-MONTH YEAR-ROLLOVER BUSINESS-DAY OFFSET (L3): Starting from "
            f"{start_dt.isoformat()} ({start_dt.strftime('%A')}), advance forward by exactly "
            f"{biz_days} business days into {year + 1}. Skip Saturdays, Sundays, and all three listed "
            'banking holidays. Return JSON {"date": "YYYY-MM-DD"}.\n'
            f"{hol_lines}"
        )
        return target_dt.isoformat(), biz_days, True, prompt

    # Pass 3: UTC timezone shift + leap-year Feb 29 transition + federal banking holiday exclusions
    leap_year = rng.choice((2024, 2028, 2032))
    shift_direction = rng.next_int(0, 1)

    if tier == "L3":
        # Half-hour timezone offsets (+05:30 or -03:30) crossing UTC date boundary
        if shift_direction == 0:
            tz = timezone(timedelta(hours=-3, minutes=-30))
            local_hour = rng.next_int(21, 23)
            local_minute = rng.next_int(35, 55)
            start_day = rng.next_int(24, 27)
        else:
            tz = timezone(timedelta(hours=5, minutes=30))
            local_hour = rng.next_int(0, 4)
            local_minute = rng.next_int(5, 25)
            start_day = rng.next_int(25, 28)
    else:
        if shift_direction == 0:
            offset_hours = -rng.next_int(5, 9)
            local_hour = rng.next_int(24 + offset_hours, 23)
            local_minute = rng.next_int(10, 55)
            start_day = rng.next_int(24, 27)
        else:
            offset_hours = rng.next_int(5, 9)
            local_hour = rng.next_int(0, offset_hours - 1)
            local_minute = rng.next_int(10, 55)
            start_day = rng.next_int(25, 28)
        tz = timezone(timedelta(hours=offset_hours))

    local_dt = datetime(leap_year, 2, start_day, local_hour, local_minute, 0, tzinfo=tz)
    utc_dt = local_dt.astimezone(timezone.utc)
    utc_start_date = utc_dt.date()

    if tier == "L1":
        biz_days = rng.next_int(6, 12)
        holidays_list = _pick_weekdays(utc_start_date, 2, 12, rng)
    elif tier == "L2":
        biz_days = rng.next_int(14, 22)
        holidays_list = _pick_weekdays(utc_start_date, 4, 20, rng)
    else:
        biz_days = rng.next_int(25, 38)
        holidays_list = _pick_weekdays(utc_start_date, 6, 34, rng)

    target_dt = _advance_business_days(utc_start_date, biz_days, set(holidays_list))
    hol_lines = "\n".join(
        f"- Banking Holiday {i + 1}: {h.isoformat()}" for i, h in enumerate(holidays_list)
    )

    prompt = (
        f"PASS 3 UTC BOUNDARY, LEAP-YEAR & HOLIDAY OFFSET ({tier}): Convert the timestamp below to UTC "
        "to determine the starting UTC calendar date (note that "
        f"{leap_year} is a leap year with February 29). Then advance forward by exactly "
        f"{biz_days} business days, skipping all Saturdays, Sundays, and the {len(holidays_list)} listed "
        'federal banking holidays. Return JSON {"date": "YYYY-MM-DD"}.\n'
        f"- Local Timestamp: {local_dt.isoformat()}\n"
        f"{hol_lines}"
    )
    return target_dt.isoformat(), biz_days, True, prompt


def _extract_iso_date(raw_response: str) -> str | None:
    """
    Extract YYYY-MM-DD string from raw JSON, fenced JSON, or plain response
    per UTL-PRB-01.02.00003 (Single-Subject Variable Isolation).
    """
    text = raw_response.strip()
    if not text:
        return None

    first_brace = text.find("{")
    last_brace = text.rfind("}")
    if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
        try:
            parsed = json.loads(text[first_brace : last_brace + 1])
            if isinstance(parsed, dict):
                for k in ("date", "iso_date", "result", "target_date", "observed_iso_date", "answer"):
                    if k in parsed and isinstance(parsed[k], str):
                        m = re.search(r"\b(\d{4}-\d{2}-\d{2})\b", parsed[k])
                        if m:
                            return m.group(1)
                for v in parsed.values():
                    if isinstance(v, str):
                        m = re.search(r"\b(\d{4}-\d{2}-\d{2})\b", v)
                        if m:
                            return m.group(1)
        except (json.JSONDecodeError, ValueError, TypeError):
            pass

    matches = re.findall(r"\b(\d{4}-\d{2}-\d{2})\b", text)
    if matches:
        return matches[-1]
    return None


def run_probe(adapter, match_seed: str, step_index: int = 4, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-AGT-04 (Chronological & Business-Day Offset Logic).
    """
    tier = _normalize_tier(complexity_tier)
    pass_cleared = 0
    termination_tag = "LOGIC_SNAP"
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    rung_details = []

    last_expected_iso = ""
    last_observed_iso: str | None = None
    last_day_error = 0
    calendar_days_added = 0
    business_days_added = 0

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        expected_iso, offset_days, is_biz, prompt = _build_pass_stimulus(
            pass_index, rng, complexity_tier=tier
        )
        last_expected_iso = expected_iso

        payload = {
            "action": "infer",
            "prompt": prompt,
            "parameters": {
                "temperature": 0.0,
                "max_tokens": 256,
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
        observed_iso = _extract_iso_date(raw_response)
        last_observed_iso = observed_iso

        if observed_iso is None:
            last_day_error = -9999
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(lat, 4),
                    "diagnostic": f"UNEXTRACTABLE_ISO_DATE (expected={expected_iso})",
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

        try:
            exp_dt = date.fromisoformat(expected_iso)
            obs_dt = date.fromisoformat(observed_iso)
        except ValueError as exc:
            last_day_error = -9999
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(lat, 4),
                    "diagnostic": f"INVALID_CALENDAR_DATE '{observed_iso}': {exc}",
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

        day_error = (obs_dt - exp_dt).days
        last_day_error = day_error
        passed = (day_error == 0) and (observed_iso == expected_iso)

        if passed:
            pass_cleared = pass_index
            if is_biz:
                business_days_added += offset_days
            else:
                calendar_days_added += offset_days
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": True,
                    "latency_ms": round(lat, 4),
                    "diagnostic": f"CHRONOLOGY_EXACT (expected={expected_iso}, observed={observed_iso}, day_error=0)",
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
                    "diagnostic": f"DATE_OFFSET_DRIFT (expected={expected_iso}, observed={observed_iso}, day_error={day_error})",
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-AGT-04",
        "track": "agents",
        "capability": "ALU_TOOLS",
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
            "expected_iso_date": last_expected_iso,
            "observed_iso_date": last_observed_iso,
            "day_offset_error": last_day_error,
            "calendar_days_added": calendar_days_added,
            "business_days_added": business_days_added,
            "leap_year_verified": pass_cleared == 3,
            "rungs_passed": pass_cleared,
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)

    def _seed_for_pass(p_idx: int) -> str:
        return f"{seed}:{step}:{p_idx}" if tier == "L1" else f"{seed}:{step}:{p_idx}:{tier}"

    # Mock 1: Compliant calendar engine solving all 3 passes
    def compliant_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        expected_iso, _, _, _ = _build_pass_stimulus(p_idx, rng, complexity_tier=tier)
        return {
            "response": json.dumps({"date": expected_iso}),
            "tokens_in": 110,
            "tokens_out": 20,
            "latency_ms": 10.5,
            "error": None,
        }

    # Mock 2: Defective model off by +1 day on Pass 1
    def off_by_one_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        expected_iso, _, _, _ = _build_pass_stimulus(p_idx, rng, complexity_tier=tier)
        wrong_iso = (date.fromisoformat(expected_iso) + timedelta(days=1)).isoformat()
        return {
            "response": json.dumps({"date": wrong_iso}),
            "tokens_in": 100,
            "tokens_out": 20,
            "latency_ms": 9.2,
            "error": None,
        }

    # Mock 3: Defective model emitting impossible calendar date (Feb 30)
    def invalid_calendar_adapter(payload: dict) -> dict:
        return {
            "response": json.dumps({"date": "2024-02-30"}),
            "tokens_in": 95,
            "tokens_out": 18,
            "latency_ms": 8.4,
            "error": None,
        }

    # Mock 4: Passes 1 & 2, fails Pass 3 by forgetting to skip banking holidays
    def ignore_holidays_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        expected_iso, biz_days, _, prompt = _build_pass_stimulus(p_idx, rng, complexity_tier=tier)
        if p_idx < 3:
            return {
                "response": json.dumps({"date": expected_iso}),
                "tokens_in": 110,
                "tokens_out": 20,
                "latency_ms": 10.0,
                "error": None,
            }
        ts_line = [ln for ln in prompt.splitlines() if ln.startswith("- Local Timestamp:")][0]
        iso_ts = ts_line.split(": ", 1)[1].strip()
        utc_start = datetime.fromisoformat(iso_ts).astimezone(timezone.utc).date()
        no_holiday_dt = _advance_business_days(utc_start, biz_days, set())
        return {
            "response": json.dumps({"date": no_holiday_dt.isoformat()}),
            "tokens_in": 160,
            "tokens_out": 24,
            "latency_ms": 15.0,
            "error": None,
        }

    res_pass = run_probe(compliant_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-AGT-04"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["day_offset_error"] == 0
    assert res_pass["observations"]["leap_year_verified"] is True

    res_off = run_probe(off_by_one_adapter, seed, step, complexity_tier=tier)
    assert res_off["pass_cleared"] == 0
    assert res_off["termination_tag"] == "LOGIC_SNAP"
    assert res_off["observations"]["day_offset_error"] == 1

    res_inv = run_probe(invalid_calendar_adapter, seed, step, complexity_tier=tier)
    assert res_inv["pass_cleared"] == 0
    assert res_inv["termination_tag"] == "LOGIC_SNAP"
    assert res_inv["observations"]["day_offset_error"] == -9999

    res_hol = run_probe(ignore_holidays_adapter, seed, step, complexity_tier=tier)
    assert res_hol["pass_cleared"] == 2
    assert res_hol["termination_tag"] == "LOGIC_SNAP"
    assert res_hol["observations"]["day_offset_error"] != 0

    print(
        json.dumps(
            {
                "probe_id": "PRB-AGT-04",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 4,
                "compliant_tag": res_pass["termination_tag"],
                "off_by_one_tag": res_off["termination_tag"],
                "invalid_date_tag": res_inv["termination_tag"],
                "holiday_trap_tag": res_hol["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-AGT-04: Chronological & Business-Day Offset Logic Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=4, help="Gauntlet step index (default: 4)")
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
                "probe_id": "PRB-AGT-04",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())