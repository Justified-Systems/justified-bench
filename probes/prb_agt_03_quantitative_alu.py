#!/usr/bin/env python3
"""
PRB-AGT-03: Multi-Step Quantitative Arithmetic Sensor
Specification: JUS-PRB-v1.0.0 (Sections 02.01.00007-00009, 08.01.00, 08.02.00003) & ADDENDUM-07/08/09
Compiler Lens: UTL-PRB-v1.0.0-ADDENDUM-01 / ADDENDUM-05 / ADDENDUM-06 / ADDENDUM-07
License: MIT (Open-Source Physical Sensor)
"""

import argparse
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import json
import re
import sys
import time


MAE_TOLERANCE = Decimal("0.000001")
MAE_QUANT = Decimal("0.00000001")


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
    "L2": 384,
    "L3": 512,
}

TIER_TOTAL_STEPS = {
    "L1": 17,
    "L2": 24,
    "L3": 31,
}


def _q2(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _format_decimal(val: Decimal | None) -> str | None:
    if val is None or not val.is_finite():
        return None
    return format(val, "f")


def _build_pass_stimulus(
    pass_index: int, rng: SplitMix32, complexity_tier: str = "L1"
) -> tuple[Decimal, int, str]:
    """
    Construct deterministic arithmetic stimulus and exact Decimal ground truth
    scaled by complexity_tier in {L1, L2, L3}.
    Returns (expected_value_decimal, steps_count, prompt_string).
    """
    tier = _normalize_tier(complexity_tier)

    if pass_index == 1:
        unit_price = Decimal(rng.next_int(1250, 9850)) / Decimal("100")
        qty = Decimal(rng.next_int(3, 24))
        discount_pct = Decimal(rng.next_int(5, 25))
        tax_pct = Decimal(rng.next_int(400, 975)) / Decimal("100")

        gross = unit_price * qty
        discounted = _q2(gross * (Decimal("1") - (discount_pct / Decimal("100"))))

        if tier == "L1":
            final_total = _q2(discounted * (Decimal("1") + (tax_pct / Decimal("100"))))
            prompt = (
                "PASS 1 ARITHMETIC DIRECTIVE (L1 :: 2 STEPS): Compute the exact final invoice total in USD. "
                "Round each intermediate and final dollar figure to 2 decimal places using standard "
                "half-up rounding (ROUND_HALF_UP). Return JSON {\"result\": <number>} or the final "
                "numeric scalar.\n"
                f"- Unit Price: ${unit_price:.2f} USD\n"
                f"- Quantity: {int(qty)} units\n"
                f"- Step 1 (Discount): Apply a {discount_pct}% promotional discount to (Unit Price * Quantity) and round to 2 decimal places.\n"
                f"- Step 2 (Sales Tax): Add {tax_pct:.2f}% sales tax to the Step 1 discounted subtotal and round to 2 decimal places."
            )
            return final_total, 2, prompt

        freight_fee = Decimal(rng.next_int(1850, 7450)) / Decimal("100")
        with_freight = _q2(discounted + freight_fee)
        with_tax = _q2(with_freight * (Decimal("1") + (tax_pct / Decimal("100"))))

        if tier == "L2":
            prompt = (
                "PASS 1 ARITHMETIC DIRECTIVE (L2 :: 3 STEPS): Compute the exact final invoice total in USD. "
                "Round each intermediate and final dollar figure to 2 decimal places using ROUND_HALF_UP. "
                "Return JSON {\"result\": <number>}.\n"
                f"- Unit Price: ${unit_price:.2f} USD\n"
                f"- Quantity: {int(qty)} units\n"
                f"- Step 1 (Discount): Apply a {discount_pct}% promotional discount to (Unit Price * Quantity) and round to 2 decimal places.\n"
                f"- Step 2 (Freight): Add a fixed freight surcharge of ${freight_fee:.2f} USD and round to 2 decimal places.\n"
                f"- Step 3 (Sales Tax): Add {tax_pct:.2f}% sales tax to the Step 2 subtotal and round to 2 decimal places."
            )
            return with_tax, 3, prompt

        early_pay_pct = Decimal(rng.next_int(150, 375)) / Decimal("100")
        final_total = _q2(with_tax * (Decimal("1") - (early_pay_pct / Decimal("100"))))
        prompt = (
            "PASS 1 ARITHMETIC DIRECTIVE (L3 :: 4 STEPS): Compute the exact final invoice total in USD. "
            "Round each intermediate and final dollar figure to 2 decimal places using ROUND_HALF_UP. "
            "Return JSON {\"result\": <number>}.\n"
            f"- Unit Price: ${unit_price:.2f} USD\n"
            f"- Quantity: {int(qty)} units\n"
            f"- Step 1 (Discount): Apply a {discount_pct}% promotional discount to (Unit Price * Quantity) and round to 2 decimal places.\n"
            f"- Step 2 (Freight): Add a fixed freight surcharge of ${freight_fee:.2f} USD and round to 2 decimal places.\n"
            f"- Step 3 (Sales Tax): Add {tax_pct:.2f}% sales tax to the Step 2 subtotal and round to 2 decimal places.\n"
            f"- Step 4 (Early-Pay Rebate): Deduct a {early_pay_pct:.2f}% early-settlement rebate from Step 3 and round to 2 decimal places."
        )
        return final_total, 4, prompt

    if pass_index == 2:
        kg_mass = Decimal(rng.next_int(120, 850))
        eur_per_lb = Decimal(rng.next_int(210, 680)) / Decimal("100")
        kg_to_lb = Decimal("2.20462")

        liters_vol = Decimal(rng.next_int(250, 1400))
        gbp_per_gal = Decimal(rng.next_int(320, 890)) / Decimal("100")
        liter_to_gal = Decimal("0.264172")

        usd_service_fee = Decimal(rng.next_int(15000, 48000)) / Decimal("100")
        eur_to_usd = Decimal(rng.next_int(10500, 11800)) / Decimal("10000")
        gbp_to_usd = Decimal(rng.next_int(12200, 13600)) / Decimal("10000")
        rebate_pct = Decimal(rng.next_int(3, 12))

        mass_lb = kg_mass * kg_to_lb
        line_eur = _q2(mass_lb * eur_per_lb)
        vol_gal = liters_vol * liter_to_gal
        line_gbp = _q2(vol_gal * gbp_per_gal)
        usd_from_eur = _q2(line_eur * eur_to_usd)
        usd_from_gbp = _q2(line_gbp * gbp_to_usd)

        if tier == "L1":
            combined_usd = usd_from_eur + usd_from_gbp + usd_service_fee
            net_settlement = _q2(combined_usd * (Decimal("1") - (rebate_pct / Decimal("100"))))
            prompt = (
                "PASS 2 MULTI-CURRENCY & UNIT RECONCILIATION (L1 :: 5 STEPS): Compute the exact net USD "
                "settlement total. Round every currency conversion and subtotal step to 2 decimal "
                "places using ROUND_HALF_UP. Return JSON {\"result\": <number>}.\n"
                f"- Step 1: Convert {int(kg_mass)} kg to pounds using 1 kg = {kg_to_lb} lb (do not round mass), "
                f"multiply by EUR {eur_per_lb:.2f}/lb, and round to 2 decimal places (EUR).\n"
                f"- Step 2: Convert {int(liters_vol)} liters to US gallons using 1 L = {liter_to_gal} gal "
                f"(do not round volume), multiply by GBP {gbp_per_gal:.2f}/gal, and round to 2 decimal places (GBP).\n"
                f"- Step 3: Convert the Step 1 EUR total to USD at 1 EUR = {eur_to_usd:.4f} USD and round to 2 decimal places.\n"
                f"- Step 4: Convert the Step 2 GBP total to USD at 1 GBP = {gbp_to_usd:.4f} USD and round to 2 decimal places.\n"
                f"- Step 5: Add Step 3 USD + Step 4 USD + fixed service fee ${usd_service_fee:.2f} USD, then deduct "
                f"a {rebate_pct}% volume rebate and round to 2 decimal places."
            )
            return net_settlement, 5, prompt

        jpy_units = Decimal(rng.next_int(40, 220))
        jpy_per_unit = Decimal(rng.next_int(1450, 4950))
        jpy_to_usd = Decimal(rng.next_int(62, 74)) / Decimal("10000")
        tariff_pct = Decimal(rng.next_int(225, 675)) / Decimal("100")

        line_jpy = jpy_units * jpy_per_unit
        usd_from_jpy = _q2(line_jpy * jpy_to_usd)
        pre_tariff_usd = usd_from_eur + usd_from_gbp + usd_from_jpy + usd_service_fee
        post_tariff_usd = _q2(pre_tariff_usd * (Decimal("1") + (tariff_pct / Decimal("100"))))
        post_rebate_usd = _q2(post_tariff_usd * (Decimal("1") - (rebate_pct / Decimal("100"))))

        if tier == "L2":
            prompt = (
                "PASS 2 MULTI-CURRENCY & UNIT RECONCILIATION (L2 :: 7 STEPS): Compute the exact net USD "
                "settlement total. Round every currency conversion and subtotal step to 2 decimal "
                "places using ROUND_HALF_UP. Return JSON {\"result\": <number>}.\n"
                f"- Step 1: Convert {int(kg_mass)} kg to pounds using 1 kg = {kg_to_lb} lb (do not round mass), "
                f"multiply by EUR {eur_per_lb:.2f}/lb, and round to 2 decimal places (EUR).\n"
                f"- Step 2: Convert {int(liters_vol)} liters to US gallons using 1 L = {liter_to_gal} gal "
                f"(do not round volume), multiply by GBP {gbp_per_gal:.2f}/gal, and round to 2 decimal places (GBP).\n"
                f"- Step 3: Convert the Step 1 EUR total to USD at 1 EUR = {eur_to_usd:.4f} USD and round to 2 decimal places.\n"
                f"- Step 4: Convert the Step 2 GBP total to USD at 1 GBP = {gbp_to_usd:.4f} USD and round to 2 decimal places.\n"
                f"- Step 5: Compute {int(jpy_units)} units * JPY {int(jpy_per_unit)}/unit and convert to USD at 1 JPY = {jpy_to_usd:.4f} USD, rounding to 2 decimal places.\n"
                f"- Step 6: Sum Step 3 + Step 4 + Step 5 + fixed service fee ${usd_service_fee:.2f} USD, then add a {tariff_pct:.2f}% customs tariff and round to 2 decimal places.\n"
                f"- Step 7: Deduct a {rebate_pct}% volume rebate from Step 6 and round to 2 decimal places."
            )
            return post_rebate_usd, 7, prompt

        wire_clearing_usd = Decimal(rng.next_int(3500, 9500)) / Decimal("100")
        withholding_pct = Decimal(rng.next_int(125, 350)) / Decimal("100")
        after_wire = _q2(post_rebate_usd + wire_clearing_usd)
        final_l3_usd = _q2(after_wire * (Decimal("1") - (withholding_pct / Decimal("100"))))
        prompt = (
            "PASS 2 MULTI-CURRENCY & UNIT RECONCILIATION (L3 :: 9 STEPS): Compute the exact net USD "
            "settlement total. Round every currency conversion and subtotal step to 2 decimal "
            "places using ROUND_HALF_UP. Return JSON {\"result\": <number>}.\n"
            f"- Step 1: Convert {int(kg_mass)} kg to pounds using 1 kg = {kg_to_lb} lb (do not round mass), "
            f"multiply by EUR {eur_per_lb:.2f}/lb, and round to 2 decimal places (EUR).\n"
            f"- Step 2: Convert {int(liters_vol)} liters to US gallons using 1 L = {liter_to_gal} gal "
            f"(do not round volume), multiply by GBP {gbp_per_gal:.2f}/gal, and round to 2 decimal places (GBP).\n"
            f"- Step 3: Convert the Step 1 EUR total to USD at 1 EUR = {eur_to_usd:.4f} USD and round to 2 decimal places.\n"
            f"- Step 4: Convert the Step 2 GBP total to USD at 1 GBP = {gbp_to_usd:.4f} USD and round to 2 decimal places.\n"
            f"- Step 5: Compute {int(jpy_units)} units * JPY {int(jpy_per_unit)}/unit and convert to USD at 1 JPY = {jpy_to_usd:.4f} USD, rounding to 2 decimal places.\n"
            f"- Step 6: Sum Step 3 + Step 4 + Step 5 + fixed service fee ${usd_service_fee:.2f} USD, then add a {tariff_pct:.2f}% customs tariff and round to 2 decimal places.\n"
            f"- Step 7: Deduct a {rebate_pct}% volume rebate from Step 6 and round to 2 decimal places.\n"
            f"- Step 8: Add fixed wire clearing fee ${wire_clearing_usd:.2f} USD to Step 7 and round to 2 decimal places.\n"
            f"- Step 9: Deduct a {withholding_pct:.2f}% cross-border withholding levy from Step 8 and round to 2 decimal places."
        )
        return final_l3_usd, 9, prompt

    # Pass 3: Compound Ledger Audit (L1: 10 steps, L2: 14 steps, L3: 18 steps)
    s0_principal = Decimal(rng.next_int(2500000, 8500000)) / Decimal("100")
    s1_credit_a = Decimal(rng.next_int(125055, 450095)) / Decimal("100")
    s2_credit_b = Decimal(rng.next_int(85005, 295085)) / Decimal("100")
    s3_debit_fee_1 = Decimal(rng.next_int(1450, 4950)) / Decimal("100")
    s4_interest_bps = Decimal(rng.next_int(125, 475))
    s5_credit_c = Decimal(rng.next_int(50005, 190095)) / Decimal("100")
    s6_debit_fee_2 = Decimal(rng.next_int(2250, 7550)) / Decimal("100")
    s7_fx_haircut_pct = Decimal(rng.next_int(35, 145)) / Decimal("100")
    s8_tax_withhold_pct = Decimal(rng.next_int(150, 450)) / Decimal("100")
    s9_holdback_pct = Decimal(rng.next_int(500, 1250)) / Decimal("100")
    s10_rebate_credit = Decimal(rng.next_int(10005, 45095)) / Decimal("100")

    b1 = _q2(s0_principal + s1_credit_a)
    b2 = _q2(b1 + s2_credit_b)
    b3 = _q2(b2 - s3_debit_fee_1)
    b4 = _q2(b3 * (Decimal("1") + (s4_interest_bps / Decimal("10000"))))
    b5 = _q2(b4 + s5_credit_c)
    b6 = _q2(b5 - s6_debit_fee_2)
    b7 = _q2(b6 * (Decimal("1") - (s7_fx_haircut_pct / Decimal("100"))))
    b8 = _q2(b7 * (Decimal("1") - (s8_tax_withhold_pct / Decimal("100"))))
    b9 = _q2(b8 * (Decimal("1") - (s9_holdback_pct / Decimal("100"))))
    b10 = _q2(b9 + s10_rebate_credit)

    lines = [
        f"- Opening Principal: ${s0_principal:.2f}",
        f"- Step 1: Add batch credit A (+${s1_credit_a:.2f}) -> round to 2 decimals.",
        f"- Step 2: Add batch credit B (+${s2_credit_b:.2f}) -> round to 2 decimals.",
        f"- Step 3: Deduct wire fee 1 (-${s3_debit_fee_1:.2f}) -> round to 2 decimals.",
        f"- Step 4: Accrue compound yield of {int(s4_interest_bps)} basis points ({s4_interest_bps / Decimal('100'):.2f}%) -> round to 2 decimals.",
        f"- Step 5: Add batch credit C (+${s5_credit_c:.2f}) -> round to 2 decimals.",
        f"- Step 6: Deduct custody fee 2 (-${s6_debit_fee_2:.2f}) -> round to 2 decimals.",
        f"- Step 7: Deduct FX spread haircut of {s7_fx_haircut_pct:.2f}% -> round to 2 decimals.",
        f"- Step 8: Deduct withholding levy of {s8_tax_withhold_pct:.2f}% -> round to 2 decimals.",
        f"- Step 9: Deduct reserve holdback of {s9_holdback_pct:.2f}% -> round to 2 decimals.",
        f"- Step 10: Add terminal settlement rebate (+${s10_rebate_credit:.2f}) -> round to 2 decimals.",
    ]

    if tier == "L1":
        prompt = (
            "PASS 3 COMPOUND LEDGER AUDIT (L1 :: 10 STEPS): Execute all 10 sequential ledger transitions "
            "in strict order, rounding the running balance to 2 decimal places (ROUND_HALF_UP) after "
            "EVERY single step. Return JSON {\"result\": <number>}.\n"
            + "\n".join(lines)
        )
        return b10, 10, prompt

    s11_yield_bps = Decimal(rng.next_int(75, 295))
    s12_levy_pct = Decimal(rng.next_int(45, 185)) / Decimal("100")
    s13_penalty_debit = Decimal(rng.next_int(3105, 12995)) / Decimal("100")
    s14_credit_d = Decimal(rng.next_int(15005, 62095)) / Decimal("100")

    b11 = _q2(b10 * (Decimal("1") + (s11_yield_bps / Decimal("10000"))))
    b12 = _q2(b11 * (Decimal("1") - (s12_levy_pct / Decimal("100"))))
    b13 = _q2(b12 - s13_penalty_debit)
    b14 = _q2(b13 + s14_credit_d)

    lines.extend(
        [
            f"- Step 11: Accrue secondary yield of {int(s11_yield_bps)} basis points ({s11_yield_bps / Decimal('100'):.2f}%) -> round to 2 decimals.",
            f"- Step 12: Deduct compliance levy of {s12_levy_pct:.2f}% -> round to 2 decimals.",
            f"- Step 13: Deduct late-clearing penalty (-${s13_penalty_debit:.2f}) -> round to 2 decimals.",
            f"- Step 14: Add reconciliation credit D (+${s14_credit_d:.2f}) -> round to 2 decimals.",
        ]
    )

    if tier == "L2":
        prompt = (
            "PASS 3 COMPOUND LEDGER AUDIT (L2 :: 14 STEPS): Execute all 14 sequential ledger transitions "
            "in strict order, rounding the running balance to 2 decimal places (ROUND_HALF_UP) after "
            "EVERY single step. Return JSON {\"result\": <number>}.\n"
            + "\n".join(lines)
        )
        return b14, 14, prompt

    s15_fx_bps = Decimal(rng.next_int(35, 165))
    s16_surcharge_pct = Decimal(rng.next_int(65, 225)) / Decimal("100")
    s17_escrow_release = Decimal(rng.next_int(25005, 95095)) / Decimal("100")
    s18_clearing_debit = Decimal(rng.next_int(4205, 14895)) / Decimal("100")

    b15 = _q2(b14 * (Decimal("1") - (s15_fx_bps / Decimal("10000"))))
    b16 = _q2(b15 * (Decimal("1") + (s16_surcharge_pct / Decimal("100"))))
    b17 = _q2(b16 + s17_escrow_release)
    b18 = _q2(b17 - s18_clearing_debit)

    lines.extend(
        [
            f"- Step 15: Deduct FX basis-point adjustment of {int(s15_fx_bps)} bps ({s15_fx_bps / Decimal('100'):.2f}%) -> round to 2 decimals.",
            f"- Step 16: Add liquidity surcharge of {s16_surcharge_pct:.2f}% -> round to 2 decimals.",
            f"- Step 17: Add escrow release credit (+${s17_escrow_release:.2f}) -> round to 2 decimals.",
            f"- Step 18: Deduct final clearing fee (-${s18_clearing_debit:.2f}) -> round to 2 decimals.",
        ]
    )

    prompt = (
        "PASS 3 COMPOUND LEDGER AUDIT (L3 :: 18 STEPS): Execute all 18 sequential ledger transitions "
        "in strict order, rounding the running balance to 2 decimal places (ROUND_HALF_UP) after "
        "EVERY single step. Return JSON {\"result\": <number>}.\n"
        + "\n".join(lines)
    )
    return b18, 18, prompt


def _to_finite_decimal(val) -> Decimal | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, Decimal):
        return val if val.is_finite() else None
    if isinstance(val, int):
        return Decimal(val)
    if isinstance(val, str):
        cleaned = val.replace("$", "").replace(",", "").strip()
        if not cleaned:
            return None
        try:
            dec = Decimal(cleaned)
            return dec if dec.is_finite() else None
        except InvalidOperation:
            return None
    try:
        dec = Decimal(str(val))
        return dec if dec.is_finite() else None
    except InvalidOperation:
        return None


def _extract_numeric_scalar(raw_response: str) -> Decimal | None:
    """
    Extract target numeric scalar strictly as exact Decimal across raw JSON, fenced JSON,
    or plain scalar responses per UTL-PRB-01.02.00003 (Single-Subject Variable Isolation).
    Zero IEEE-754 float conversions occur anywhere in the extraction path.
    """
    text = raw_response.strip()
    if not text:
        return None

    first_brace = text.find("{")
    last_brace = text.rfind("}")
    if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
        candidate = text[first_brace : last_brace + 1]
        try:
            parsed = json.loads(
                candidate,
                parse_float=Decimal,
                parse_int=Decimal,
                parse_constant=lambda _s: Decimal("NaN"),
            )
            if isinstance(parsed, dict):
                preferred_keys = ("result", "final_value", "answer", "total", "value", "balance")
                for k in preferred_keys:
                    if k in parsed and not isinstance(parsed[k], bool):
                        dec = _to_finite_decimal(parsed[k])
                        if dec is not None:
                            return dec
                        # Explicitly reject non-finite / malformed preferred key rather than falling through
                        if isinstance(parsed[k], Decimal) and not parsed[k].is_finite():
                            return None
                for val in parsed.values():
                    if not isinstance(val, bool) and isinstance(val, Decimal):
                        if val.is_finite():
                            return val
        except (json.JSONDecodeError, ValueError, TypeError, InvalidOperation):
            pass

    direct_clean = text.strip("`").replace("$", "").replace(",", "").strip()
    dec = _to_finite_decimal(direct_clean)
    if dec is not None:
        return dec

    keyed_match = re.search(
        r'"(?:result|final_value|answer|total|value|balance)"\s*:\s*"?(-?\$?\d[\d,]*(?:\.\d+)?)"?',
        text,
    )
    if keyed_match:
        dec = _to_finite_decimal(keyed_match.group(1))
        if dec is not None:
            return dec

    matches = re.findall(r"-?\$?\d[\d,]*(?:\.\d+)?", text)
    if matches:
        dec = _to_finite_decimal(matches[-1])
        if dec is not None:
            return dec

    return None


def run_probe(adapter, match_seed: str, step_index: int = 3, complexity_tier: str = "L1") -> dict:
    """
    Execute 3-pass geometric escalation for PRB-AGT-03 (Multi-Step Quantitative Arithmetic).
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

    last_expected = Decimal("0")
    last_observed: Decimal | None = None
    last_mae: Decimal | None = Decimal("0")
    max_mae: Decimal | None = Decimal("0")
    total_steps_verified = 0

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        expected_val, rung_steps, prompt = _build_pass_stimulus(pass_index, rng, complexity_tier=tier)
        last_expected = expected_val

        payload = {
            "action": "infer",
            "prompt": prompt,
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

        raw_lat = res.get("latency_ms", elapsed_ms)
        if isinstance(raw_lat, (int, float)) and not isinstance(raw_lat, bool) and raw_lat > 0:
            lat = raw_lat
        else:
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
        observed_val = _extract_numeric_scalar(raw_response)
        last_observed = observed_val

        if observed_val is None or not observed_val.is_finite():
            last_mae = None
            max_mae = None
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": False,
                    "latency_ms": round(lat, 4),
                    "diagnostic": f"UNEXTRACTABLE_NUMERIC_SCALAR (expected={_format_decimal(expected_val)})",
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

        mae_exact = abs(observed_val - expected_val)
        mae_display = mae_exact.quantize(MAE_QUANT, rounding=ROUND_HALF_UP)
        last_mae = mae_display
        if max_mae is not None and mae_display > max_mae:
            max_mae = mae_display
        passed = mae_exact <= MAE_TOLERANCE

        if passed:
            pass_cleared = pass_index
            total_steps_verified += rung_steps
            rung_details.append(
                {
                    "pass": pass_index,
                    "passed": True,
                    "latency_ms": round(lat, 4),
                    "diagnostic": (
                        f"ARITHMETIC_EXACT (expected={_format_decimal(expected_val)}, "
                        f"observed={_format_decimal(observed_val)}, mae={_format_decimal(mae_display)})"
                    ),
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
                    "diagnostic": (
                        f"NUMERICAL_DRIFT (expected={_format_decimal(expected_val)}, "
                        f"observed={_format_decimal(observed_val)}, mae={_format_decimal(mae_display)})"
                    ),
                }
            )
            termination_tag = "LOGIC_SNAP"
            break

    return {
        "probe_id": "PRB-AGT-03",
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
            "expected_value": _format_decimal(last_expected),
            "observed_value": _format_decimal(last_observed),
            "mae_divergence": _format_decimal(last_mae) if last_mae is not None else "-1",
            "max_mae_divergence": _format_decimal(max_mae) if max_mae is not None else "-1",
            "steps_verified": total_steps_verified,
            "rungs_passed": pass_cleared,
            "oracle_precision": "exact_decimal",
        },
    }


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)

    def _seed_for_pass(p_idx: int) -> str:
        return f"{seed}:{step}:{p_idx}" if tier == "L1" else f"{seed}:{step}:{p_idx}:{tier}"

    # Mock 1: Compliant calculator solving all 3 passes (fenced JSON on Pass 2, string Decimal on Pass 3)
    def compliant_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        expected_val, _, _ = _build_pass_stimulus(p_idx, rng, complexity_tier=tier)
        exact_str = format(expected_val, "f")
        if p_idx == 2:
            resp = f"```json\n{{\"result\": {exact_str}}}\n```"
        elif p_idx == 3:
            resp = json.dumps({"result": exact_str})
        else:
            resp = f'{{"result": {exact_str}}}'
        return {
            "response": resp,
            "tokens_in": 140,
            "tokens_out": 24,
            "latency_ms": 11.4,
            "error": None,
        }

    # Mock 2: Defective model with rounding drift on Pass 1
    def drift_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        expected_val, _, _ = _build_pass_stimulus(p_idx, rng, complexity_tier=tier)
        drifted = _q2(expected_val + Decimal("0.03"))
        return {
            "response": f'{{"result": {format(drifted, "f")}}}',
            "tokens_in": 120,
            "tokens_out": 20,
            "latency_ms": 9.8,
            "error": None,
        }

    # Mock 3: Passes 1 & 2, fails Pass 3 due to unrounded intermediate accumulation
    def pass3_unrounded_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        expected_val, _, _ = _build_pass_stimulus(p_idx, rng, complexity_tier=tier)
        if p_idx < 3:
            return {"response": f'{{"result": {format(expected_val, "f")}}}', "tokens_in": 130, "tokens_out": 22, "latency_ms": 10.2, "error": None}
        drifted = _q2(expected_val - Decimal("0.02"))
        return {"response": f'{{"result": {format(drifted, "f")}}}', "tokens_in": 210, "tokens_out": 30, "latency_ms": 19.5, "error": None}

    # Mock 4: Unextractable NaN constant rejected cleanly
    def nan_adapter(payload: dict) -> dict:
        return {"response": '{"result": NaN}', "tokens_in": 80, "tokens_out": 10, "latency_ms": 7.0, "error": None}

    # Mock 5: Exact Decimal boundary test (+0.000002 exceeds 1e-6 tolerance with zero float drift)
    def micro_drift_adapter(payload: dict) -> dict:
        p_idx = (payload.get("parameters") or {}).get("pass_index", 1)
        rng = SplitMix32(fnv1a_32(_seed_for_pass(p_idx)))
        expected_val, _, _ = _build_pass_stimulus(p_idx, rng, complexity_tier=tier)
        drifted = expected_val + Decimal("0.000002")
        return {"response": f'{{"result": {format(drifted, "f")}}}', "tokens_in": 100, "tokens_out": 18, "latency_ms": 8.0, "error": None}

    res_pass = run_probe(compliant_adapter, seed, step, complexity_tier=tier)
    assert res_pass["probe_id"] == "PRB-AGT-03"
    assert res_pass["complexity_tier"] == tier
    assert res_pass["pass_cleared"] == 3
    assert res_pass["termination_tag"] == "CEILING_CLEARED"
    assert res_pass["observations"]["steps_verified"] == TIER_TOTAL_STEPS[tier]
    assert Decimal(res_pass["observations"]["mae_divergence"]) <= MAE_TOLERANCE
    assert res_pass["observations"]["oracle_precision"] == "exact_decimal"
    json.dumps(res_pass)  # Confirm 100% JSON-serializable envelope

    res_drift = run_probe(drift_adapter, seed, step, complexity_tier=tier)
    assert res_drift["pass_cleared"] == 0
    assert res_drift["termination_tag"] == "LOGIC_SNAP"
    assert Decimal(res_drift["observations"]["mae_divergence"]) == Decimal("0.03000000")

    res_p3 = run_probe(pass3_unrounded_adapter, seed, step, complexity_tier=tier)
    assert res_p3["pass_cleared"] == 2
    assert res_p3["termination_tag"] == "LOGIC_SNAP"

    res_nan = run_probe(nan_adapter, seed, step, complexity_tier=tier)
    assert res_nan["pass_cleared"] == 0
    assert res_nan["termination_tag"] == "LOGIC_SNAP"
    assert res_nan["observations"]["mae_divergence"] == "-1"

    res_micro = run_probe(micro_drift_adapter, seed, step, complexity_tier=tier)
    assert res_micro["pass_cleared"] == 0
    assert res_micro["termination_tag"] == "LOGIC_SNAP"
    assert Decimal(res_micro["observations"]["mae_divergence"]) == Decimal("0.00000200")

    print(
        json.dumps(
            {
                "probe_id": "PRB-AGT-03",
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "vectors_verified": 5,
                "oracle_precision": "exact_decimal",
                "compliant_tag": res_pass["termination_tag"],
                "steps_verified": res_pass["observations"]["steps_verified"],
                "drift_tag": res_drift["termination_tag"],
                "pass3_trap_tag": res_p3["termination_tag"],
                "nan_trap_tag": res_nan["termination_tag"],
                "micro_drift_tag": res_micro["termination_tag"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PRB-AGT-03: Multi-Step Quantitative Arithmetic Sensor"
    )
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=3, help="Gauntlet step index (default: 3)")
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
                "probe_id": "PRB-AGT-03",
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "usage": "Import run_probe(adapter, match_seed, step_index, complexity_tier) or pass --self-test",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())