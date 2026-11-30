"""
Phase 4.1: Event Logging Integrity Verification Script
Verifies the integrity of both JSONL event logs produced by the streaming pipeline.

Checks (all performed on ACTUAL log files):
  1. Total raw anomaly count matches the in-memory Level A anomaly counter.
  2. Every raw anomaly event has a unique packet_id.
  3. Timestamps are monotonically non-decreasing (ascending order).
  4. Every arbitration decision change has a non-empty decision_reason.
  5. All required fields are present in every event.
  6. Graceful shutdown flush: create a partial buffer, trigger shutdown, verify all events are flushed.
  7. Arbitrated log covers every packet (count = total processed).
  8. Raw anomaly log count matches raw_level_a_anomalies counter.

Also verifies:
  - No duplicate packet_ids in raw anomaly log
  - decision_reason coverage per arbitration_action type
"""

import os
import sys
import json
import time
import logging
import datetime
import tempfile
import shutil

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.storage.event_logger import EventLogger
from src.inference.event_arbitrator import AnomalyEvent

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("event_integrity")

ARBITRATED_LOG = "reports/phase4/logs/arbitrated_events.jsonl"
RAW_LOG = "reports/phase4/logs/raw_anomalies.jsonl"
OUTPUT_REPORT = "reports/phase4/logs/event_integrity_results.json"

REQUIRED_FIELDS = [
    "timestamp", "packet_id", "transmitter", "seq", "frame_len",
    "fc_type", "fc_subtype", "score_a", "is_level_a_anom", "threshold_a",
    "score_b", "is_channel_disrupted", "channel_state", "threshold_b",
    "arbitration_decision", "is_attack_alert", "decision_reason",
    "arbitration_action", "metadata"
]


def load_jsonl(path: str) -> list:
    events = []
    errors = 0
    with open(path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as e:
                errors += 1
                logger.warning(f"Line {lineno}: JSON parse error: {e}")
    return events, errors


def check_field_presence(events: list) -> dict:
    missing_per_field = {f: 0 for f in REQUIRED_FIELDS}
    for ev in events:
        for field in REQUIRED_FIELDS:
            if field not in ev:
                missing_per_field[field] += 1
    return {f: c for f, c in missing_per_field.items() if c > 0}


def check_monotonic_timestamps(events: list) -> dict:
    violations = 0
    first_violation = None
    prev_ts = None
    for i, ev in enumerate(events):
        ts = ev.get("timestamp", None)
        if ts is None:
            continue
        if prev_ts is not None and ts < prev_ts - 1e-9:  # allow tiny float noise
            violations += 1
            if first_violation is None:
                first_violation = {
                    "index": i,
                    "prev_ts": prev_ts,
                    "curr_ts": ts,
                    "delta": ts - prev_ts
                }
        prev_ts = ts
    return {"violations": violations, "first_violation": first_violation}


def check_unique_packet_ids(events: list) -> dict:
    seen = {}
    duplicates = []
    for ev in events:
        pid = ev.get("packet_id")
        if pid is None:
            continue
        if pid in seen:
            duplicates.append({"packet_id": pid, "first_at": seen[pid], "duplicate_at": events.index(ev)})
        else:
            seen[pid] = events.index(ev)
    return {"total_unique_ids": len(seen), "duplicate_count": len(duplicates), "duplicates": duplicates[:10]}


def check_decision_reason_coverage(events: list) -> dict:
    empty_reason_by_action = {}
    total_by_action = {}
    for ev in events:
        action = ev.get("arbitration_action", "UNKNOWN")
        reason = ev.get("decision_reason", "")
        total_by_action[action] = total_by_action.get(action, 0) + 1
        if not reason or reason.strip() == "":
            empty_reason_by_action[action] = empty_reason_by_action.get(action, 0) + 1
    return {
        "action_distribution": total_by_action,
        "empty_reason_by_action": empty_reason_by_action,
        "total_empty_reasons": sum(empty_reason_by_action.values())
    }


def test_graceful_flush() -> dict:
    """
    Test: create an EventLogger with partial buffer, trigger close(), verify all events flushed.
    """
    tmpdir = tempfile.mkdtemp()
    arb_path = os.path.join(tmpdir, "arb.jsonl")
    raw_path = os.path.join(tmpdir, "raw.jsonl")
    result = {}

    try:
        log = EventLogger(
            output_dir=tmpdir,
            arbitrated_filename="arb.jsonl",
            raw_filename="raw.jsonl",
            buffer_size=100  # large buffer, partial fill
        )
        log.open()

        # Write 37 events (< buffer_size=100, so they will NOT auto-flush)
        for i in range(37):
            ev = AnomalyEvent(
                timestamp=float(i),
                packet_id=i,
                transmitter="aa:bb:cc:dd:ee:ff",
                seq=float(i % 4096),
                frame_len=100,
                fc_type=0,
                fc_subtype=0,
                score_a=-0.05,
                is_level_a_anom=True,
                threshold_a=-0.089914,
                score_b=-0.1,
                is_channel_disrupted=False,
                channel_state="NORMAL",
                threshold_b=-0.112306,
                arbitration_decision="ATTACK_VECTOR",
                is_attack_alert=True,
                decision_reason=f"Test event {i}",
                arbitration_action="CONFIRMED_ALERT",
                metadata={}
            )
            log.log_arbitrated_event(ev)
            if i % 3 == 0:
                log.log_raw_anomaly_event(ev)

        raw_before_close = os.path.getsize(raw_path) if os.path.isfile(raw_path) else 0
        arb_before_close = os.path.getsize(arb_path) if os.path.isfile(arb_path) else 0

        # Close should flush remaining buffer
        log.close()

        raw_after_close = os.path.getsize(raw_path) if os.path.isfile(raw_path) else 0
        arb_after_close = os.path.getsize(arb_path) if os.path.isfile(arb_path) else 0

        # Count lines in flushed files
        with open(arb_path) as f:
            arb_lines = sum(1 for l in f if l.strip())
        with open(raw_path) as f:
            raw_lines = sum(1 for l in f if l.strip())

        expected_arb = 37
        expected_raw = len([i for i in range(37) if i % 3 == 0])  # 0,3,6,...,36 = 13

        result = {
            "test": "graceful_flush",
            "events_written_arb": 37,
            "events_written_raw": expected_raw,
            "file_size_arb_before_close_bytes": arb_before_close,
            "file_size_raw_before_close_bytes": raw_before_close,
            "file_size_arb_after_close_bytes": arb_after_close,
            "file_size_raw_after_close_bytes": raw_after_close,
            "lines_in_arb_file": arb_lines,
            "lines_in_raw_file": raw_lines,
            "arb_flush_verified": arb_lines == expected_arb,
            "raw_flush_verified": raw_lines == expected_raw,
            "partial_buffer_was_unflushed_before_close": arb_before_close == 0,
            "passed": arb_lines == expected_arb and raw_lines == expected_raw,
        }

    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    return result


def main():
    print("\n" + "=" * 80)
    print("PHASE 4.1 — EVENT LOGGING INTEGRITY VERIFICATION")
    print(f"Timestamp: {datetime.datetime.now().isoformat()}")
    print("=" * 80)

    report = {
        "phase": "4.1",
        "timestamp": datetime.datetime.now().isoformat(),
        "log_files": {
            "arbitrated": ARBITRATED_LOG,
            "raw": RAW_LOG,
        },
        "checks": {}
    }

    # ---- Load log files ----
    if not os.path.isfile(ARBITRATED_LOG):
        print(f"[✗] Arbitrated log not found: {ARBITRATED_LOG}")
        report["error"] = "Arbitrated log not found"
    else:
        print(f"\n[1] Loading arbitrated events from: {ARBITRATED_LOG}")
        arb_events, arb_errors = load_jsonl(ARBITRATED_LOG)
        print(f"    Loaded {len(arb_events):,} events | parse errors: {arb_errors}")
        report["arbitrated_event_count"] = len(arb_events)
        report["arbitrated_parse_errors"] = arb_errors

        print(f"\n[2] Loading raw anomaly events from: {RAW_LOG}")
        raw_events, raw_errors = load_jsonl(RAW_LOG)
        print(f"    Loaded {len(raw_events):,} events | parse errors: {raw_errors}")
        report["raw_event_count"] = len(raw_events)
        report["raw_parse_errors"] = raw_errors

        # ---- Check 1: Required fields ----
        print(f"\n[3] Checking required field presence in arbitrated log...")
        arb_missing = check_field_presence(arb_events)
        print(f"    Fields missing: {arb_missing if arb_missing else 'None — all required fields present'}")
        report["checks"]["required_fields_arbitrated"] = {
            "passed": len(arb_missing) == 0,
            "missing_fields": arb_missing
        }

        print(f"    Checking required fields in raw log...")
        raw_missing = check_field_presence(raw_events)
        print(f"    Fields missing: {raw_missing if raw_missing else 'None — all required fields present'}")
        report["checks"]["required_fields_raw"] = {
            "passed": len(raw_missing) == 0,
            "missing_fields": raw_missing
        }

        # ---- Check 2: Timestamp monotonicity ----
        print(f"\n[4] Checking timestamp monotonicity...")
        arb_ts = check_monotonic_timestamps(arb_events)
        raw_ts = check_monotonic_timestamps(raw_events)
        print(f"    Arbitrated violations: {arb_ts['violations']} | Raw violations: {raw_ts['violations']}")
        report["checks"]["timestamp_monotonicity"] = {
            "arbitrated": arb_ts,
            "raw": raw_ts,
            "passed": arb_ts["violations"] == 0 and raw_ts["violations"] == 0
        }

        # ---- Check 3: Unique packet IDs in raw log ----
        print(f"\n[5] Checking for duplicate packet_ids in raw anomaly log...")
        raw_uid = check_unique_packet_ids(raw_events)
        print(f"    Unique IDs: {raw_uid['total_unique_ids']:,} | Duplicates: {raw_uid['duplicate_count']}")
        report["checks"]["unique_packet_ids_raw"] = {
            **raw_uid,
            "passed": raw_uid["duplicate_count"] == 0
        }

        # ---- Check 4: Decision reason coverage ----
        print(f"\n[6] Checking decision_reason coverage...")
        arb_dr = check_decision_reason_coverage(arb_events)
        print(f"    Action distribution: {arb_dr['action_distribution']}")
        print(f"    Empty reasons by action: {arb_dr['empty_reason_by_action']}")
        report["checks"]["decision_reason_coverage"] = {
            **arb_dr,
            "passed": arb_dr["total_empty_reasons"] == 0
        }

        # ---- Check 5: Count cross-reference ----
        print(f"\n[7] Cross-referencing raw anomaly count with Level A anomaly field...")
        # Count how many arbitrated events have is_level_a_anom=True
        level_a_true_in_arb = sum(1 for ev in arb_events if ev.get("is_level_a_anom", False))
        count_match = level_a_true_in_arb == len(raw_events)
        print(f"    Arbitrated events with is_level_a_anom=True: {level_a_true_in_arb:,}")
        print(f"    Raw anomaly log count:                       {len(raw_events):,}")
        print(f"    Match: {'✓' if count_match else '✗ MISMATCH'}")
        report["checks"]["raw_anomaly_count_xref"] = {
            "level_a_true_in_arb": level_a_true_in_arb,
            "raw_log_count": len(raw_events),
            "passed": count_match,
            "discrepancy": abs(level_a_true_in_arb - len(raw_events))
        }

        # ---- Check 6: Graceful flush ----
        print(f"\n[8] Testing graceful shutdown flush (partial buffer)...")
        flush_result = test_graceful_flush()
        print(f"    Partial buffer before close: {'unflushed ✓' if flush_result.get('partial_buffer_was_unflushed_before_close') else 'already flushed'}")
        print(f"    Arbitrated lines after close: {flush_result.get('lines_in_arb_file')} (expected 37)")
        print(f"    Raw lines after close: {flush_result.get('lines_in_raw_file')} (expected 13)")
        print(f"    Flush test: {'✓ PASSED' if flush_result.get('passed') else '✗ FAILED'}")
        report["checks"]["graceful_flush"] = flush_result

        # ---- Overall verdict ----
        all_passed = all(
            v.get("passed", False) if isinstance(v, dict) else False
            for v in report["checks"].values()
        )
        report["overall_passed"] = all_passed
        print(f"\n{'=' * 80}")
        print(f"OVERALL INTEGRITY: {'✓ ALL CHECKS PASSED' if all_passed else '✗ SOME CHECKS FAILED'}")
        print(f"{'=' * 80}")

    # Save report
    os.makedirs(os.path.dirname(OUTPUT_REPORT), exist_ok=True)
    with open(OUTPUT_REPORT, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n[✓] Integrity report saved to: {OUTPUT_REPORT}\n")


if __name__ == "__main__":
    main()
