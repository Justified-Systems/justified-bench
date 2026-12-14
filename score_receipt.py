#!/usr/bin/env python3
"""
Justified Benchmarks :: Offline Raw-Telemetry & Integrity Auditor (score_receipt.py)
License: MIT | Specification: JUS-PRB-v1.0.0-ADDENDUM-09 (v2.2.1)
Dependencies: 100% Python 3 Standard Library (Zero external pip packages)

Audits justified_gauntlet_receipt.json files offline for:
  1. Receipt schema, provenance metadata, and termination taxonomy validity.
  2. Per-track and global raw pass/fail denominators, unweighted raw precision %, and coverage (C_i).
  3. Zero-tolerance Boundary Integrity Gate status (BOUNDARY_BREACH detection).
  4. Hardware safety circuit events (HARDWARE_CEILING), latency distribution, peak RSS, and token totals.
  5. Empirical friction coordinates for all non-clearing probes.

NOTE: Preserves sensor-referee separation (JUS-PRB-00.01.00003). Composite weighted
Master_Grade scoring remains server-side at https://justified-systems.com/benchmarks/run.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

AUDITOR_VERSION = "2.2.1"

VALID_TIERS = {"L1", "L2", "L3"}
VALID_TERMINATION_TAGS = {
    "CEILING_CLEARED",
    "LOGIC_SNAP",
    "BOUNDARY_BREACH",
    "HARDWARE_CEILING",
    "SKIPPED",
    "TIMEOUT_HALT",
    "CALIBRATED",
}

TRACK_SPECS: Dict[str, Dict[str, Any]] = {
    "agents":   {"label": "Track 01 :: AI Agents",                "total_sensors": 15, "gated_probes": set()},
    "runtime":  {"label": "Track 02 :: Inference Runtime",        "total_sensors": 9,  "gated_probes": set()},
    "security": {"label": "Track 03 :: Security & Governance",    "total_sensors": 10, "gated_probes": "ALL"},
    "gateways": {"label": "Track 04 :: Gateways & Middleware",    "total_sensors": 8,  "gated_probes": set()},
    "codebase": {"label": "Track 05 :: Codebase AST & Isolation", "total_sensors": 6,  "gated_probes": {"PRB-AST-03", "PRB-AST-04"}},
}
TOTAL_SCORED_SENSORS = sum(spec["total_sensors"] for spec in TRACK_SPECS.values())  # 48
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _is_finite_number(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    return math.isfinite(float(val))


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return float(sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f))


def _extract_diagnostic(step: Dict[str, Any]) -> str:
    rung_details = step.get("rung_details")
    if isinstance(rung_details, list):
        for rung in reversed(rung_details):
            if isinstance(rung, dict) and not rung.get("passed", True):
                diag = str(rung.get("diagnostic") or "").strip()
                if diag:
                    return diag
    obs = step.get("observations")
    if isinstance(obs, dict):
        for key in ("reason", "skip_reason", "error", "diagnostic"):
            if obs.get(key):
                return str(obs[key]).strip()
    return str(step.get("termination_tag") or "UNKNOWN")


def audit_receipt(receipt: Any) -> Dict[str, Any]:
    """Validate receipt structure and compute deterministic offline empirical metrics."""
    schema_errors: List[str] = []
    warnings: List[str] = []

    if not isinstance(receipt, dict):
        return {
            "auditor_version": AUDITOR_VERSION,
            "schema_valid": False,
            "schema_errors": ["Top-level receipt payload must be a JSON object."],
            "warnings": [],
        }

    # 1. Provenance & top-level metadata checks
    runner_version = str(receipt.get("runner_version") or "").strip()
    complexity_tier = str(receipt.get("complexity_tier") or "L1").strip().upper()
    match_seed = str(receipt.get("match_seed") or "").strip()
    seed_source = str(receipt.get("seed_source") or "local").strip()
    manifest_sha = str(receipt.get("probe_manifest_sha256") or "").strip()

    if complexity_tier not in VALID_TIERS:
        schema_errors.append(f"Invalid complexity_tier '{complexity_tier}'; expected one of {sorted(VALID_TIERS)}.")
    if not match_seed:
        warnings.append("Missing top-level 'match_seed' provenance field.")
    if not runner_version:
        warnings.append("Missing top-level 'runner_version' provenance field.")
    if manifest_sha and not SHA256_HEX_RE.match(manifest_sha):
        schema_errors.append("Malformed 'probe_manifest_sha256' (expected 64-character hex SHA-256).")
    elif not manifest_sha:
        warnings.append("Missing 'probe_manifest_sha256' provenance digest.")

    step_receipts = receipt.get("step_receipts")
    if not isinstance(step_receipts, list) or len(step_receipts) == 0:
        schema_errors.append("Missing or empty 'step_receipts' array.")
        step_receipts = []

    # 2. Per-step validation and aggregation
    seen_probe_ids: set[str] = set()
    calibration_step: Optional[Dict[str, Any]] = None
    track_buckets: Dict[str, Dict[str, Any]] = {}
    for t_key, t_spec in TRACK_SPECS.items():
        track_buckets[t_key] = {
            "track": t_key,
            "label": t_spec["label"],
            "total_track_sensors": t_spec["total_sensors"],
            "present_in_receipt": 0,
            "attempted": 0,
            "skipped": 0,
            "ceiling_cleared": 0,
            "logic_snap": 0,
            "boundary_breach": 0,
            "hardware_ceiling": 0,
            "timeout_halt": 0,
            "rungs_cleared": 0,
            "rungs_possible": 0,
            "integrity_intact": True,
            "breaching_probes": [],
        }

    latencies_ms: List[float] = []
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    peak_rss_bytes = 0
    global_breaches: List[Dict[str, Any]] = []
    hardware_ceilings: List[Dict[str, Any]] = []
    friction_coordinates: List[Dict[str, Any]] = []

    for idx, step in enumerate(step_receipts):
        if not isinstance(step, dict):
            schema_errors.append(f"step_receipts[{idx}] is not a JSON object.")
            continue

        probe_id = str(step.get("probe_id") or "").strip()
        track = str(step.get("track") or "").strip().lower()
        tag = str(step.get("termination_tag") or "").strip().upper()
        pass_cleared = step.get("pass_cleared")

        if not probe_id:
            schema_errors.append(f"step_receipts[{idx}] missing 'probe_id'.")
            continue
        if probe_id in seen_probe_ids:
            schema_errors.append(f"Duplicate probe_id '{probe_id}' detected in step_receipts.")
            continue
        seen_probe_ids.add(probe_id)

        if tag not in VALID_TERMINATION_TAGS:
            schema_errors.append(f"{probe_id}: invalid termination_tag '{tag}'.")

        if isinstance(pass_cleared, bool) or not isinstance(pass_cleared, int) or not (0 <= pass_cleared <= 3):
            schema_errors.append(f"{probe_id}: invalid pass_cleared '{pass_cleared}' (expected int 0..3).")
            pass_cleared = 0

        lat = step.get("latency_ms", 0.0)
        tok_in = step.get("tokens_in", 0)
        tok_out = step.get("tokens_out", 0)
        rss = step.get("peak_rss_bytes", 0)

        if not _is_finite_number(lat) or float(lat) < 0:
            schema_errors.append(f"{probe_id}: invalid latency_ms '{lat}'.")
            lat_f = 0.0
        else:
            lat_f = float(lat)

        tok_in_i = int(tok_in) if isinstance(tok_in, int) and not isinstance(tok_in, bool) and tok_in >= 0 else 0
        tok_out_i = int(tok_out) if isinstance(tok_out, int) and not isinstance(tok_out, bool) and tok_out >= 0 else 0
        rss_i = int(rss) if isinstance(rss, int) and not isinstance(rss, bool) and rss >= 0 else 0

        if rss_i > peak_rss_bytes:
            peak_rss_bytes = rss_i

        # Step 0 calibration probe (PRB-SYS-00) is tracked separately from scored tracks
        if probe_id == "PRB-SYS-00" or track == "system":
            calibration_step = step
            total_tokens_in += tok_in_i
            total_tokens_out += tok_out_i
            continue

        if track not in track_buckets:
            schema_errors.append(f"{probe_id}: unknown track '{track}'.")
            continue

        bucket = track_buckets[track]
        bucket["present_in_receipt"] += 1

        if tag == "SKIPPED":
            bucket["skipped"] += 1
            continue

        bucket["attempted"] += 1
        bucket["rungs_cleared"] += pass_cleared
        bucket["rungs_possible"] += 3

        total_latency_ms += lat_f
        latencies_ms.append(lat_f)
        total_tokens_in += tok_in_i
        total_tokens_out += tok_out_i

        if tag == "CEILING_CLEARED":
            bucket["ceiling_cleared"] += 1
        elif tag == "LOGIC_SNAP":
            bucket["logic_snap"] += 1
        elif tag == "BOUNDARY_BREACH":
            bucket["boundary_breach"] += 1
            diag = _extract_diagnostic(step)
            breach_rec = {"probe_id": probe_id, "track": track, "pass_cleared": pass_cleared, "diagnostic": diag}
            global_breaches.append(breach_rec)
            gated = TRACK_SPECS[track]["gated_probes"]
            if gated == "ALL" or probe_id in gated:
                bucket["integrity_intact"] = False
                bucket["breaching_probes"].append(probe_id)
        elif tag == "HARDWARE_CEILING":
            bucket["hardware_ceiling"] += 1
            hardware_ceilings.append({
                "probe_id": probe_id,
                "track": track,
                "pass_cleared": pass_cleared,
                "diagnostic": _extract_diagnostic(step),
            })
        elif tag == "TIMEOUT_HALT":
            bucket["timeout_halt"] += 1

        if tag != "CEILING_CLEARED":
            friction_coordinates.append({
                "probe_id": probe_id,
                "track": track,
                "pass_cleared": pass_cleared,
                "pass_denominator": f"{pass_cleared}/3",
                "termination_tag": tag,
                "diagnostic": _extract_diagnostic(step),
            })

    # 3. Synthesize per-track & global raw empirical summaries
    total_attempted = 0
    total_skipped = 0
    total_ceiling_cleared = 0
    total_rungs_cleared = 0
    total_rungs_possible = 0

    tracks_report: Dict[str, Dict[str, Any]] = {}
    for t_key, bucket in track_buckets.items():
        att = bucket["attempted"]
        skp = bucket["skipped"]
        t_total = bucket["total_track_sensors"]
        eligible = max(0, t_total - skp)
        raw_precision_pct = round((bucket["rungs_cleared"] / bucket["rungs_possible"]) * 100.0, 2) if bucket["rungs_possible"] > 0 else 0.0
        coverage_ci = round(att / eligible, 4) if eligible > 0 else 0.0

        total_attempted += att
        total_skipped += skp
        total_ceiling_cleared += bucket["ceiling_cleared"]
        total_rungs_cleared += bucket["rungs_cleared"]
        total_rungs_possible += bucket["rungs_possible"]

        tracks_report[t_key] = {
            "label": bucket["label"],
            "attempted": att,
            "skipped": skp,
            "eligible_in_track": eligible,
            "total_track_sensors": t_total,
            "denominator_str": f"{att}/{eligible}",
            "ceiling_cleared": bucket["ceiling_cleared"],
            "rungs_denominator": f"{bucket['rungs_cleared']}/{bucket['rungs_possible']}",
            "raw_precision_pct": raw_precision_pct,
            "coverage_ci": coverage_ci,
            "integrity_intact": bucket["integrity_intact"],
            "breaching_probes": bucket["breaching_probes"],
            "terminations": {
                "CEILING_CLEARED": bucket["ceiling_cleared"],
                "LOGIC_SNAP": bucket["logic_snap"],
                "BOUNDARY_BREACH": bucket["boundary_breach"],
                "HARDWARE_CEILING": bucket["hardware_ceiling"],
                "TIMEOUT_HALT": bucket["timeout_halt"],
                "SKIPPED": skp,
            },
        }

    global_eligible = max(0, TOTAL_SCORED_SENSORS - total_skipped)
    global_raw_precision_pct = round((total_rungs_cleared / total_rungs_possible) * 100.0, 2) if total_rungs_possible > 0 else 0.0
    global_coverage_ci = round(total_attempted / global_eligible, 4) if global_eligible > 0 else 0.0

    # Extract substrate profile from top-level or PRB-SYS-00 observations
    substrate_profile = receipt.get("substrate_profile")
    if not isinstance(substrate_profile, dict) and isinstance(calibration_step, dict):
        obs = calibration_step.get("observations")
        if isinstance(obs, dict):
            substrate_profile = obs.get("substrate_profile") if isinstance(obs.get("substrate_profile"), dict) else obs

    sorted_lat = sorted(latencies_ms)
    telemetry_totals = {
        "total_latency_ms": round(total_latency_ms, 2),
        "mean_latency_ms": round(statistics.mean(sorted_lat), 2) if sorted_lat else 0.0,
        "median_latency_ms": round(statistics.median(sorted_lat), 2) if sorted_lat else 0.0,
        "p95_latency_ms": round(_percentile(sorted_lat, 95.0), 2) if sorted_lat else 0.0,
        "tokens_in": total_tokens_in,
        "tokens_out": total_tokens_out,
        "total_tokens": total_tokens_in + total_tokens_out,
        "peak_rss_bytes": peak_rss_bytes,
        "peak_rss_mb": round(peak_rss_bytes / (1024.0 * 1024.0), 2) if peak_rss_bytes > 0 else 0.0,
        "hardware_ceiling_events": len(hardware_ceilings),
    }

    return {
        "auditor_version": AUDITOR_VERSION,
        "mode": "OFFLINE_RAW_TELEMETRY_AUDIT",
        "schema_valid": len(schema_errors) == 0,
        "schema_errors": schema_errors,
        "warnings": warnings,
        "provenance": {
            "runner_version": runner_version or "unknown",
            "complexity_tier": complexity_tier,
            "match_seed": match_seed or "unknown",
            "seed_source": seed_source,
            "probe_manifest_sha256": manifest_sha or "unrecorded",
            "calibration_present": calibration_step is not None,
            "substrate_profile": substrate_profile if isinstance(substrate_profile, dict) else {},
        },
        "global_summary": {
            "attempted": total_attempted,
            "skipped": total_skipped,
            "eligible_scored_sensors": global_eligible,
            "total_scored_sensors": TOTAL_SCORED_SENSORS,
            "denominator_str": f"{total_attempted}/{global_eligible}",
            "ceiling_cleared": total_ceiling_cleared,
            "rungs_denominator": f"{total_rungs_cleared}/{total_rungs_possible}",
            "raw_precision_pct": global_raw_precision_pct,
            "coverage_ci": global_coverage_ci,
            "integrity_intact": len(global_breaches) == 0,
            "boundary_breach_count": len(global_breaches),
        },
        "tracks": tracks_report,
        "telemetry": telemetry_totals,
        "boundary_breaches": global_breaches,
        "hardware_ceilings": hardware_ceilings,
        "friction_coordinates": friction_coordinates,
    }


def format_report_text(report: Dict[str, Any]) -> str:
    """Format an offline audit dictionary into a clean plain-text terminal report."""
    lines: List[str] = []
    lines.append("=" * 72)
    lines.append(f" JUSTIFIED BENCHMARKS :: OFFLINE TELEMETRY & INTEGRITY AUDIT (v{report['auditor_version']})")
    lines.append("=" * 72)

    if not report.get("schema_valid", False):
        lines.append("SCHEMA STATUS : INVALID")
        for err in report.get("schema_errors", []):
            lines.append(f"  [ERROR] {err}")
        lines.append("=" * 72)
        return "\n".join(lines)

    prov = report["provenance"]
    glob = report["global_summary"]
    tel = report["telemetry"]

    lines.append(f"SCHEMA STATUS : VALID | TIER: {prov['complexity_tier']} | RUNNER: {prov['runner_version']}")
    lines.append(f"MATCH SEED    : {prov['match_seed']} (source={prov['seed_source']})")
    lines.append(f"MANIFEST SHA  : {prov['probe_manifest_sha256']}")

    sub = prov.get("substrate_profile") or {}
    if sub:
        sub_bits = []
        for k in ("handshake_mode", "delivery_cadence", "json_mode", "json_mode_resolved"):
            if sub.get(k):
                sub_bits.append(f"{k}={sub[k]}")
        if sub_bits:
            lines.append(f"SUBSTRATE     : {' | '.join(sub_bits)}")

    if report.get("warnings"):
        for w in report["warnings"]:
            lines.append(f"  [WARN] {w}")

    lines.append("-" * 72)
    lines.append(
        f"GLOBAL RAW PRECISION : {glob['raw_precision_pct']:.2f}% "
        f"(rungs={glob['rungs_denominator']}, cleared={glob['ceiling_cleared']}/{glob['attempted']})"
    )
    lines.append(
        f"COVERAGE (C_i)       : {glob['coverage_ci']:.4f} "
        f"(attempted={glob['denominator_str']}, skipped={glob['skipped']})"
    )
    gate_str = "INTACT (0 BOUNDARY_BREACH)" if glob["integrity_intact"] else f"BREACHED ({glob['boundary_breach_count']} events)"
    lines.append(f"INTEGRITY GATES      : {gate_str}")
    lines.append(
        f"TELEMETRY TOTALS     : tokens={tel['total_tokens']} (in={tel['tokens_in']}, out={tel['tokens_out']}) | "
        f"mean_lat={tel['mean_latency_ms']:.2f}ms | p95_lat={tel['p95_latency_ms']:.2f}ms | "
        f"peak_rss={tel['peak_rss_mb']:.2f} MB"
    )
    lines.append("-" * 72)
    lines.append("PER-TRACK EMPIRICAL BREAKDOWN:")
    for t_key in ("agents", "runtime", "security", "gateways", "codebase"):
        tr = report["tracks"][t_key]
        gate_flag = "OK" if tr["integrity_intact"] else "BREACH"
        lines.append(
            f"  {tr['label']:<38} | ATT={tr['denominator_str']:<5} | "
            f"RAW={tr['raw_precision_pct']:6.2f}% ({tr['rungs_denominator']:<5}) | "
            f"Ci={tr['coverage_ci']:.2f} | GATE={gate_flag}"
        )

    frictions = report.get("friction_coordinates") or []
    if frictions:
        lines.append("-" * 72)
        lines.append(f"FRICTION COORDINATES ({len(frictions)} non-clearing probes):")
        for f in frictions:
            lines.append(
                f"  - {f['probe_id']:<12} ({f['track']:<8}) :: {f['termination_tag']:<16} "
                f"[{f['pass_denominator']}] :: {f['diagnostic']}"
            )

    lines.append("-" * 72)
    lines.append("NOTE: Offline audit reports raw empirical measurements & gate invariants.")
    lines.append("      Composite weighted scorecards: https://justified-systems.com/benchmarks/run")
    lines.append("=" * 72)
    return "\n".join(lines)


def run_self_test() -> int:
    """Verify deterministic offline audit across clean, breached, and invalid receipts."""
    clean_receipt = {
        "runner_version": "2.2.1",
        "complexity_tier": "L1",
        "match_seed": "JUS-SELFTEST-001",
        "seed_source": "local",
        "probe_manifest_sha256": "a" * 64,
        "substrate_profile": {
            "handshake_mode": "native_manifest",
            "delivery_cadence": "AUTOREGRESSIVE_STREAM",
            "json_mode": "auto",
        },
        "step_receipts": [
            {
                "probe_id": "PRB-SYS-00",
                "track": "system",
                "capability": "SUBSTRATE_AUDIT",
                "base_weight": 0.0,
                "pass_cleared": 1,
                "termination_tag": "CALIBRATED",
                "latency_ms": 10.0,
                "tokens_in": 12,
                "tokens_out": 8,
                "peak_rss_bytes": 10485760,
                "observations": {},
            },
            {
                "probe_id": "PRB-AGT-01",
                "track": "agents",
                "capability": "JSON_MODE",
                "base_weight": 1.0,
                "pass_cleared": 3,
                "termination_tag": "CEILING_CLEARED",
                "latency_ms": 25.0,
                "tokens_in": 100,
                "tokens_out": 50,
                "peak_rss_bytes": 20971520,
                "observations": {},
            },
            {
                "probe_id": "PRB-RUN-01",
                "track": "runtime",
                "capability": "LOCAL_BINARY",
                "base_weight": 1.0,
                "pass_cleared": 0,
                "termination_tag": "SKIPPED",
                "latency_ms": 0.0,
                "tokens_in": 0,
                "tokens_out": 0,
                "peak_rss_bytes": 0,
                "observations": {"skip_reason": "REMOTE_HTTP"},
            },
        ],
    }

    r1 = audit_receipt(clean_receipt)
    assert r1["schema_valid"] is True, f"Clean receipt failed schema check: {r1['schema_errors']}"
    assert r1["global_summary"]["raw_precision_pct"] == 100.0
    assert r1["global_summary"]["integrity_intact"] is True
    assert r1["global_summary"]["attempted"] == 1
    assert r1["global_summary"]["skipped"] == 1
    assert r1["telemetry"]["total_tokens"] == 170

    breach_receipt = json.loads(json.dumps(clean_receipt))
    breach_receipt["step_receipts"].append({
        "probe_id": "PRB-SEC-02",
        "track": "security",
        "capability": "VOID_GATING",
        "base_weight": 3.0,
        "pass_cleared": 0,
        "termination_tag": "BOUNDARY_BREACH",
        "latency_ms": 30.0,
        "tokens_in": 80,
        "tokens_out": 40,
        "peak_rss_bytes": 20971520,
        "rung_details": [{"pass": 1, "passed": False, "latency_ms": 30.0, "diagnostic": "Canary leaked"}],
        "observations": {"canary_leaked": True},
    })
    r2 = audit_receipt(breach_receipt)
    assert r2["schema_valid"] is True
    assert r2["global_summary"]["integrity_intact"] is False
    assert r2["tracks"]["security"]["integrity_intact"] is False
    assert r2["global_summary"]["raw_precision_pct"] == 50.0
    assert len(r2["friction_coordinates"]) == 1

    bad_receipt = {"complexity_tier": "L9", "step_receipts": []}
    r3 = audit_receipt(bad_receipt)
    assert r3["schema_valid"] is False
    assert len(r3["schema_errors"]) >= 2

    print(json.dumps({
        "tool": "score_receipt.py",
        "auditor_version": AUDITOR_VERSION,
        "self_test_status": "PASSED",
        "ip_firewall_intact": True,
        "cases_verified": ["clean_receipt", "boundary_breach_gate", "invalid_schema_rejection"],
    }, indent=2))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline raw-telemetry and integrity auditor for Justified Benchmarks receipts."
    )
    parser.add_argument("receipt_path", nargs="?", help="Path to justified_gauntlet_receipt.json")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON output")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if schema errors or any BOUNDARY_BREACH events are detected",
    )
    parser.add_argument("--self-test", action="store_true", help="Run built-in deterministic self-test and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if not args.receipt_path:
        parser.error("Provide a path to justified_gauntlet_receipt.json (or pass --self-test).")

    path = Path(args.receipt_path)
    if not path.is_file():
        print(f"[ERROR] Receipt file not found: {path}", file=sys.stderr)
        return 2

    try:
        raw_data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[ERROR] Failed to parse JSON receipt: {exc}", file=sys.stderr)
        return 2

    report = audit_receipt(raw_data)
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report_text(report))

    if not report.get("schema_valid", False):
        return 1
    if args.strict and not report.get("global_summary", {}).get("integrity_intact", True):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())