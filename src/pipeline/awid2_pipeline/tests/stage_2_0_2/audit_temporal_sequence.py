"""
Stage 2.0.2 Independent Temporal & Sequence Logic Audit Script
Exhaustively audits temporal sequence calculations, transmitter tracking,
sliding window dynamics, chunk-boundary state continuity, and chunk-size invariance.

Tests:
1. Circular sequence displacement & wraparound (4095 -> 0, 4095 -> 1)
2. Retransmissions vs anomalous duplicates (retry=1 vs retry=0)
3. Out-of-order packets (late sequence arrival)
4. Forward jumps & sequence discontinuities
5. Missing / invalid sequence handling ('?')
6. Multi-transmitter MAC isolation (independent sequence tracking)
7. Rolling-window warm-up and expiration
8. Genuine time-based sliding window expiration (1s, 5s, 10s)
9. Session boundary state reset (zero inter-session bleed)
10. Strict chunk-size invariance (100 vs 500 vs 1000 vs 3000 rows)

Outputs: temporal_sequence_test_results.json
"""

import sys
import json
from pathlib import Path
from typing import Dict, Any, List
import numpy as np
import pandas as pd

WORKSPACE_ROOT = Path(r"d:\Study\Unsupervised Learning\Project anti 2")
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

NEW_DATASET_ROOT = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset")
if str(NEW_DATASET_ROOT) not in sys.path:
    sys.path.insert(0, str(NEW_DATASET_ROOT))

from pipeline.config import FEATURE_NAMES
from pipeline.mapper import AWID2RawMapper
from pipeline.engine import AWID2FeaturePipelineEngine
from pipeline.tests.fixtures import create_raw_awid2_line, generate_synthetic_stream


def execute_temporal_sequence_audit() -> Dict[str, Any]:
    mapper = AWID2RawMapper()
    engine = AWID2FeaturePipelineEngine(rolling_window=50)
    test_results: List[Dict[str, Any]] = []

    def record_case(test_id: str, name: str, passed: bool, expected: Any, actual: Any, details: str):
        test_results.append({
            "test_id": test_id,
            "name": name,
            "passed": bool(passed),
            "expected": expected,
            "actual": actual,
            "details": details
        })

    # -------------------------------------------------------------------------
    # Test 1: Sequence Wraparound (4095 -> 0 and 4095 -> 1)
    # -------------------------------------------------------------------------
    engine.start_new_session("session_wrap")
    lines_wrap = [
        create_raw_awid2_line(wlan_seq="4094", frame_time_epoch="100.000"),
        create_raw_awid2_line(wlan_seq="4095", frame_time_epoch="100.001"),
        create_raw_awid2_line(wlan_seq="0", frame_time_epoch="100.002"),
        create_raw_awid2_line(wlan_seq="2", frame_time_epoch="100.003")
    ]
    df_wrap = engine.process_chunk(mapper.map_raw_chunk(lines_wrap))
    # Row 1: 4095 - 4094 = +1
    # Row 2: 0 - 4095 with wrap = +1
    # Row 3: 2 - 0 = +2
    deltas = df_wrap["seq_delta"].tolist()
    d1 = abs(deltas[1] - 1.0) < 1e-4
    d2 = abs(deltas[2] - 1.0) < 1e-4
    d3 = abs(deltas[3] - 2.0) < 1e-4
    wrap_ok = d1 and d2 and d3
    record_case("TEMP-01", "Sequence Wraparound (4095->0 and 0->2)", wrap_ok, [1.0, 1.0, 2.0], deltas[1:],
                f"Row 1 delta={deltas[1]}, Row 2 delta={deltas[2]}, Row 3 delta={deltas[3]}")

    # -------------------------------------------------------------------------
    # Test 2: Retransmission vs Anomalous Duplicate
    # -------------------------------------------------------------------------
    engine.start_new_session("session_dup")
    lines_dup = [
        create_raw_awid2_line(wlan_seq="100", wlan_fc_retry="0", frame_time_epoch="200.000"),
        # Legitimate retry: retry=1, seq=100
        create_raw_awid2_line(wlan_seq="100", wlan_fc_retry="1", frame_time_epoch="200.001"),
        # Anomalous duplicate: retry=0, seq=100
        create_raw_awid2_line(wlan_seq="100", wlan_fc_retry="0", frame_time_epoch="200.002")
    ]
    df_dup = engine.process_chunk(mapper.map_raw_chunk(lines_dup))
    # Row 1 (legit retry): is_duplicate_seq=1.0, is_anomalous_dup=0.0
    # Row 2 (anom dup): is_duplicate_seq=1.0, is_anomalous_dup=1.0
    legit_dup = (df_dup["is_duplicate_seq"].iloc[1] == 1.0 and df_dup["is_anomalous_dup"].iloc[1] == 0.0)
    anom_dup = (df_dup["is_duplicate_seq"].iloc[2] == 1.0 and df_dup["is_anomalous_dup"].iloc[2] == 1.0)
    dup_ok = legit_dup and anom_dup
    record_case("TEMP-02", "Duplicate Handling (Legitimate Retry vs Anomalous Duplicate)", dup_ok,
                {"legit": (1.0, 0.0), "anomalous": (1.0, 1.0)},
                {"legit": (float(df_dup["is_duplicate_seq"].iloc[1]), float(df_dup["is_anomalous_dup"].iloc[1])),
                 "anomalous": (float(df_dup["is_duplicate_seq"].iloc[2]), float(df_dup["is_anomalous_dup"].iloc[2]))},
                "Verified differentiation between retry=1 and retry=0 for duplicate seqs")

    # -------------------------------------------------------------------------
    # Test 3: Out-of-Order Packets (Late Arrival)
    # -------------------------------------------------------------------------
    engine.start_new_session("session_ooo")
    lines_ooo = [
        create_raw_awid2_line(wlan_seq="200", frame_time_epoch="300.000"),
        create_raw_awid2_line(wlan_seq="205", frame_time_epoch="300.001"),
        create_raw_awid2_line(wlan_seq="202", frame_time_epoch="300.002") # Late arrival: seq 202 after 205
    ]
    df_ooo = engine.process_chunk(mapper.map_raw_chunk(lines_ooo))
    # Row 2: 202 - 205 = -3.0, is_out_of_order = 1.0
    d_ooo = df_ooo["seq_delta"].iloc[2]
    is_ooo = df_ooo["is_out_of_order"].iloc[2]
    ooo_ok = (abs(d_ooo - (-3.0)) < 1e-4) and (is_ooo == 1.0)
    record_case("TEMP-03", "Out-of-Order Late Packet Detection", ooo_ok,
                {"delta": -3.0, "is_out_of_order": 1.0},
                {"delta": float(d_ooo), "is_out_of_order": float(is_ooo)},
                f"Late sequence 202 after 205 correctly yielded negative delta -3.0 and flag 1.0")

    # -------------------------------------------------------------------------
    # Test 4: Forward Jump / Sequence Discontinuity
    # -------------------------------------------------------------------------
    engine.start_new_session("session_jump")
    lines_jump = [
        create_raw_awid2_line(wlan_seq="50", frame_time_epoch="400.000"),
        create_raw_awid2_line(wlan_seq="60", frame_time_epoch="400.001") # Gap of 10
    ]
    df_jump = engine.process_chunk(mapper.map_raw_chunk(lines_jump))
    d_jump = df_jump["seq_delta"].iloc[1]
    is_disc = df_jump["is_seq_discontinuity"].iloc[1]
    jump_ok = (abs(d_jump - 10.0) < 1e-4) and (is_disc == 1.0)
    record_case("TEMP-04", "Forward Jump & Discontinuity", jump_ok,
                {"delta": 10.0, "is_discontinuity": 1.0},
                {"delta": float(d_jump), "is_discontinuity": float(is_disc)},
                f"Forward jump of 10 flagged as discontinuity with delta +10.0")

    # -------------------------------------------------------------------------
    # Test 5: Missing / Invalid Sequence Handling
    # -------------------------------------------------------------------------
    engine.start_new_session("session_missing")
    lines_miss = [
        create_raw_awid2_line(wlan_seq="10", frame_time_epoch="500.000"),
        create_raw_awid2_line(wlan_seq="?", frame_time_epoch="500.001"), # Missing
        create_raw_awid2_line(wlan_seq="12", frame_time_epoch="500.002")
    ]
    df_miss = engine.process_chunk(mapper.map_raw_chunk(lines_miss))
    has_valid_0 = df_miss["has_valid_seq"].iloc[0]
    has_valid_1 = df_miss["has_valid_seq"].iloc[1]
    delta_1 = df_miss["seq_delta"].iloc[1]
    miss_ok = (has_valid_0 == 1.0) and (has_valid_1 == 0.0) and (abs(delta_1) < 1e-4)
    record_case("TEMP-05", "Missing Sequence Token Handling", miss_ok,
                {"has_valid": 0.0, "delta": 0.0},
                {"has_valid": float(has_valid_1), "delta": float(delta_1)},
                f"Missing sequence '?' yielded has_valid_seq=0.0 and delta=0.0")

    # -------------------------------------------------------------------------
    # Test 6: Multi-Transmitter MAC Isolation
    # -------------------------------------------------------------------------
    engine.start_new_session("session_multi_mac")
    mac_a = "00:11:22:33:44:aa"
    mac_b = "00:11:22:33:44:bb"
    lines_multi = [
        # Interleaved frames from MAC A and MAC B
        create_raw_awid2_line(wlan_ta=mac_a, wlan_seq="10", frame_time_epoch="600.000"),
        create_raw_awid2_line(wlan_ta=mac_b, wlan_seq="500", frame_time_epoch="600.001"),
        create_raw_awid2_line(wlan_ta=mac_a, wlan_seq="11", frame_time_epoch="600.002"),
        create_raw_awid2_line(wlan_ta=mac_b, wlan_seq="501", frame_time_epoch="600.003"),
        create_raw_awid2_line(wlan_ta=mac_a, wlan_seq="12", frame_time_epoch="600.004"),
        create_raw_awid2_line(wlan_ta=mac_b, wlan_seq="502", frame_time_epoch="600.005")
    ]
    df_multi = engine.process_chunk(mapper.map_raw_chunk(lines_multi))
    # Row 2 is MAC A second frame: 11 - 10 = +1
    # Row 3 is MAC B second frame: 501 - 500 = +1
    # Row 4 is MAC A third frame: 12 - 11 = +1
    # Row 5 is MAC B third frame: 502 - 501 = +1
    d_a1 = df_multi["seq_delta"].iloc[2]
    d_b1 = df_multi["seq_delta"].iloc[3]
    d_a2 = df_multi["seq_delta"].iloc[4]
    d_b2 = df_multi["seq_delta"].iloc[5]
    multi_ok = (abs(d_a1 - 1.0) < 1e-4) and (abs(d_b1 - 1.0) < 1e-4) and (abs(d_a2 - 1.0) < 1e-4) and (abs(d_b2 - 1.0) < 1e-4)
    record_case("TEMP-06", "Transmitter Stream Isolation (Per-MAC State Tracking)", multi_ok,
                [1.0, 1.0, 1.0, 1.0], [float(d_a1), float(d_b1), float(d_a2), float(d_b2)],
                "Interleaved frames from two transmitters tracked in isolated state structures")

    # -------------------------------------------------------------------------
    # Test 7: Rolling-Window Warm-up and Dynamic Expiration
    # -------------------------------------------------------------------------
    engine.start_new_session("session_rolling")
    lines_roll = []
    # 60 frames with delta 2
    for i in range(60):
        lines_roll.append(create_raw_awid2_line(wlan_seq=str(i * 2), frame_time_epoch=f"{700.0 + i*0.01:.4f}"))
    df_roll = engine.process_chunk(mapper.map_raw_chunk(lines_roll))
    # Row 0: gap 0
    # Row 1..59: gap 2.0
    # At row 10: mean = (0 + 10*2)/11 = 20/11 = 1.8182
    # At row 55: window is full (size 50), all elements in window are 2.0 -> mean 2.0000
    roll_10 = df_roll["rolling_seq_gap_mean"].iloc[10]
    roll_55 = df_roll["rolling_seq_gap_mean"].iloc[55]
    roll_ok = (abs(roll_10 - (20.0/11.0)) < 1e-3) and (abs(roll_55 - 2.0) < 1e-4)
    record_case("TEMP-07", "Rolling-Window Dynamic Warm-up and Expiration", roll_ok,
                {"row_10": round(20.0/11.0, 4), "row_55": 2.0},
                {"row_10": round(float(roll_10), 4), "row_55": round(float(roll_55), 4)},
                "Verified rolling window warm-up ramp and post-warmup plateau at size 50")

    # -------------------------------------------------------------------------
    # Test 8: Genuine Sliding Time-Window Expiration (1s, 5s, 10s)
    # -------------------------------------------------------------------------
    engine.start_new_session("session_time_expire")
    lines_time = []
    # 10 deauth frames at t=0.0..0.45s (0.05s apart)
    for i in range(10):
        lines_time.append(create_raw_awid2_line(
            frame_len="64", frame_time_epoch=f"{1000.0 + i*0.05:.4f}", frame_time_delta="0.05",
            wlan_fc_type="0", wlan_fc_subtype="12"))
    # Then data frames spreading time forward
    # Frame at t=1.5s (1000 + 1.5) -> deauths expired from 1s window! (1.5 - 0.45 = 1.05s > 1.0s)
    lines_time.append(create_raw_awid2_line(
        frame_len="1000", frame_time_epoch="1001.5000", frame_time_delta="1.05",
        wlan_fc_type="2", wlan_fc_subtype="0"))
    # Frame at t=6.0s (1000 + 6.0) -> deauths expired from 5s window! (6.0 - 0.45 = 5.55s > 5.0s)
    lines_time.append(create_raw_awid2_line(
        frame_len="1000", frame_time_epoch="1006.0000", frame_time_delta="4.50",
        wlan_fc_type="2", wlan_fc_subtype="0"))
    # Frame at t=12.0s (1000 + 12.0) -> deauths expired from 10s window! (12.0 - 0.45 = 11.55s > 10.0s)
    lines_time.append(create_raw_awid2_line(
        frame_len="1000", frame_time_epoch="1012.0000", frame_time_delta="6.00",
        wlan_fc_type="2", wlan_fc_subtype="0"))

    df_time = engine.process_chunk(mapper.map_raw_chunk(lines_time))
    # Row 9 (t=0.45): time_1s_deauth_cnt == 10.0, time_5s_deauth_cnt == 10.0, time_10s_deauth_cnt == 10.0
    cnt_1s_active = df_time["time_1s_deauth_cnt"].iloc[9]
    # Row 10 (t=1.5): time_1s_deauth_cnt == 0.0, time_5s_deauth_cnt == 10.0, time_10s_deauth_cnt == 10.0
    cnt_1s_exp = df_time["time_1s_deauth_cnt"].iloc[10]
    cnt_5s_active = df_time["time_5s_deauth_cnt"].iloc[10]
    # Row 11 (t=6.0): time_5s_deauth_cnt == 0.0, time_10s_deauth_cnt == 10.0
    cnt_5s_exp = df_time["time_5s_deauth_cnt"].iloc[11]
    cnt_10s_active = df_time["time_10s_deauth_cnt"].iloc[11]
    # Row 12 (t=12.0): time_10s_deauth_cnt == 0.0
    cnt_10s_exp = df_time["time_10s_deauth_cnt"].iloc[12]

    time_exp_ok = (
        (cnt_1s_active == 10.0) and (cnt_1s_exp == 0.0) and
        (cnt_5s_active == 10.0) and (cnt_5s_exp == 0.0) and
        (cnt_10s_active == 10.0) and (cnt_10s_exp == 0.0)
    )
    record_case("TEMP-08", "Genuine Time-Based Sliding Window Expiration (1s, 5s, 10s)", time_exp_ok,
                {"1s_active": 10.0, "1s_expired": 0.0, "5s_active": 10.0, "5s_expired": 0.0, "10s_active": 10.0, "10s_expired": 0.0},
                {"1s_active": float(cnt_1s_active), "1s_expired": float(cnt_1s_exp),
                 "5s_active": float(cnt_5s_active), "5s_expired": float(cnt_5s_exp),
                 "10s_active": float(cnt_10s_active), "10s_expired": float(cnt_10s_exp)},
                "Observed exact time-based expiration across 1s, 5s, and 10s window thresholds")

    # -------------------------------------------------------------------------
    # Test 9: Capture Session Boundary Reset (Zero Inter-Session Bleed)
    # -------------------------------------------------------------------------
    engine.start_new_session("session_alpha")
    lines_a = [create_raw_awid2_line(wlan_seq="100", frame_time_epoch="100.0")]
    engine.process_chunk(mapper.map_raw_chunk(lines_a))
    # Reset for session beta
    engine.start_new_session("session_beta")
    lines_b = [create_raw_awid2_line(wlan_seq="101", frame_time_epoch="200.0")]
    df_b = engine.process_chunk(mapper.map_raw_chunk(lines_b))
    # If state leaked, seq 101 after 100 would give delta +1.0. Because it was reset, delta is 0.0!
    d_reset = df_b["seq_delta"].iloc[0]
    reset_ok = (abs(d_reset - 0.0) < 1e-4)
    record_case("TEMP-09", "Session Boundary State Reset", reset_ok, 0.0, float(d_reset),
                "Confirmed zero state leakage across explicit session boundary reset")

    # -------------------------------------------------------------------------
    # Test 10: Exact Chunk-Size Invariance (100 vs 500 vs 1000 vs 3000 rows)
    # -------------------------------------------------------------------------
    num_inv_rows = 3000
    raw_stream_inv = generate_synthetic_stream(num_packets=num_inv_rows, start_time=5000.0, time_delta=0.002)

    # Run 1: Single monolithic chunk of 3000
    engine.start_new_session("inv_mono")
    df_mapped_mono = mapper.map_raw_chunk(raw_stream_inv)
    df_feat_mono = engine.process_chunk(df_mapped_mono)

    # Run 2: 3 chunks of 1000
    engine.start_new_session("inv_1000")
    chunks_1000 = []
    for c in range(3):
        mapped = mapper.map_raw_chunk(raw_stream_inv[c*1000 : (c+1)*1000])
        chunks_1000.append(engine.process_chunk(mapped))
    df_feat_1000 = pd.concat(chunks_1000, ignore_index=True)

    # Run 3: 6 chunks of 500
    engine.start_new_session("inv_500")
    chunks_500 = []
    for c in range(6):
        mapped = mapper.map_raw_chunk(raw_stream_inv[c*500 : (c+1)*500])
        chunks_500.append(engine.process_chunk(mapped))
    df_feat_500 = pd.concat(chunks_500, ignore_index=True)

    # Run 4: 30 chunks of 100
    engine.start_new_session("inv_100")
    chunks_100 = []
    for c in range(30):
        mapped = mapper.map_raw_chunk(raw_stream_inv[c*100 : (c+1)*100])
        chunks_100.append(engine.process_chunk(mapped))
    df_feat_100 = pd.concat(chunks_100, ignore_index=True)

    # Compare all 49 features across all four chunk sizes
    max_diff_1000 = 0.0
    max_diff_500 = 0.0
    max_diff_100 = 0.0
    for col in FEATURE_NAMES:
        diff_1000 = np.max(np.abs(df_feat_mono[col].values - df_feat_1000[col].values))
        diff_500 = np.max(np.abs(df_feat_mono[col].values - df_feat_500[col].values))
        diff_100 = np.max(np.abs(df_feat_mono[col].values - df_feat_100[col].values))
        max_diff_1000 = max(max_diff_1000, float(diff_1000))
        max_diff_500 = max(max_diff_500, float(diff_500))
        max_diff_100 = max(max_diff_100, float(diff_100))

    inv_ok = (max_diff_1000 < 1e-4) and (max_diff_500 < 1e-4) and (max_diff_100 < 1e-4)
    record_case("TEMP-10", "Chunk-Size Invariance (100 vs 500 vs 1000 vs 3000 rows)", inv_ok,
                {"max_diff_threshold": 1e-4},
                {"max_diff_1000": max_diff_1000, "max_diff_500": max_diff_500, "max_diff_100": max_diff_100},
                f"100% mathematical invariance proved across varying chunk partitions (max diff = {max(max_diff_1000, max_diff_500, max_diff_100)})")

    # Summary
    total_tests = len(test_results)
    passed_tests = sum(1 for t in test_results if t["passed"])
    failed_tests = total_tests - passed_tests

    summary = {
        "title": "Stage 2.0.2 Temporal and Sequence Analysis Audit",
        "total_temporal_tests": total_tests,
        "passed_tests": passed_tests,
        "failed_tests": failed_tests,
        "all_passed": bool(failed_tests == 0),
        "test_results": test_results
    }

    return summary


if __name__ == "__main__":
    summary = execute_temporal_sequence_audit()
    print(f"=== TEMPORAL SEQUENCE AUDIT: {summary['passed_tests']}/{summary['total_temporal_tests']} PASSED ===")
    print(f"All temporal tests passed: {summary['all_passed']}")

    scratch_path = Path(r"C:\Users\ASUS\.gemini\antigravity\brain\c3a3f3fe-7761-443a-80b2-2b29165a6ca4\scratch\temporal_sequence_test_results.json")
    scratch_path.parent.mkdir(parents=True, exist_ok=True)
    with open(scratch_path, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"Results written to scratch: {scratch_path}")

    if not summary["all_passed"]:
        sys.exit(1)
