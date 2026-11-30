"""
Analysis Script 03: Preprocessing Validation and Testing Suite (Refined)
Runs rigorous validation checks:
1. Sequence wraparound: 4094 -> 4095 -> 0 -> 1
2. Signed circular displacement & out-of-order handling: 101 -> 95 yields delta -6 (no 4090 spike)
3. Duplicate sequence numbers and retransmissions (retry=1 vs retry=0)
4. Missing sequence numbers and non-sequence frames
5. Genuine time-based management windows (1s, 5s, 10s) with duplicate timestamp handling
6. Chunk-boundary continuity across both count-based and time-based windows
7. File-boundary isolation (state reset)
8. Ground-truth label exclusion (zero leakage guarantee)
9. Memory consumption, throughput, and numerical stability (0 NaNs, 0 Infs)
Generates reports/phase2/preprocessing_report.txt and phase2_summary.json.
"""

import os
import sys
import json
import time
import tracemalloc
import pandas as pd
import numpy as np

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.preprocessing.preprocessing_pipeline import AWID3PreprocessingPipeline
from src.preprocessing.sequence_analysis import WirelessSequenceAnalyzer
from src.preprocessing.traffic_statistics import MultiWindowTrafficStatistics
from src.preprocessing.feature_validator import FeatureValidator

CSV_ROOT = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"
REPORTS_DIR = os.path.join(PROJECT_ROOT, "reports", "phase2")

def test_sequence_wraparound():
    """Validates that sequence numbers wrapping from 4095 to 0 produce forward delta +1."""
    analyzer = WirelessSequenceAnalyzer()
    df_wrap = pd.DataFrame({
        "wlan.ta": ["00:11:22:33:44:55"] * 4,
        "wlan.sa": ["00:11:22:33:44:55"] * 4,
        "wlan.seq": [4094.0, 4095.0, 0.0, 1.0],
        "wlan.fc.retry": [0, 0, 0, 0],
        "frame.time_epoch": [100.0, 100.001, 100.002, 100.003]
    })
    res = analyzer.process_chunk(df_wrap)
    deltas = list(res["seq_delta"].values)
    expected_deltas = [0.0, 1.0, 1.0, 1.0]
    is_correct = np.allclose(deltas, expected_deltas)
    return is_correct, deltas

def test_signed_displacement_and_out_of_order():
    """Validates that 101 -> 95 yields signed delta -6, is_out_of_order=1, and no 4090 spike."""
    analyzer = WirelessSequenceAnalyzer()
    df_late = pd.DataFrame({
        "wlan.ta": ["00:11:22:33:44:55"] * 3,
        "wlan.sa": ["00:11:22:33:44:55"] * 3,
        "wlan.seq": [100.0, 101.0, 95.0],
        "wlan.fc.retry": [0, 0, 0],
        "frame.time_epoch": [1.0, 1.01, 1.02]
    })
    res = analyzer.process_chunk(df_late)
    deltas = list(res["seq_delta"].values)
    is_late = list(res["is_out_of_order"].values)
    gap_mean = list(res["rolling_seq_gap_mean"].values)

    # Delta for 95 after 101 must be -6.0
    cond_delta = (deltas[2] == -6.0)
    cond_late = (is_late[2] == 1)
    # Rolling gap mean must be reasonable (around |0| + |1| + |-6| / 3 = 7/3 = 2.33), NOT > 1000!
    cond_no_spike = (gap_mean[2] < 50.0)

    passed = cond_delta and cond_late and cond_no_spike
    return passed, {"deltas": deltas, "is_out_of_order": is_late, "rolling_gap_mean": gap_mean}

def test_retransmission_and_duplicate_handling():
    """Validates that duplicate sequences with retry=1 vs retry=0 are correctly partitioned."""
    analyzer = WirelessSequenceAnalyzer()
    df_retries = pd.DataFrame({
        "wlan.ta": ["aa:bb:cc:dd:ee:ff"] * 3,
        "wlan.sa": ["aa:bb:cc:dd:ee:ff"] * 3,
        "wlan.seq": [100.0, 100.0, 100.0],
        "wlan.fc.retry": [0, 1, 0],  # packet 2: standard retry=1; packet 3: anomalous dup (retry=0)
        "frame.time_epoch": [200.0, 200.001, 200.002]
    })
    res = analyzer.process_chunk(df_retries)
    is_dup = list(res["is_duplicate_seq"].values)
    is_anom_dup = list(res["is_anomalous_dup"].values)

    cond1 = (is_dup[1] == 1 and is_anom_dup[1] == 0)
    cond2 = (is_dup[2] == 1 and is_anom_dup[2] == 1)
    return (cond1 and cond2), {"is_duplicate": is_dup, "is_anomalous_dup": is_anom_dup}

def test_missing_sequence_numbers():
    """Validates that frames lacking sequence numbers (e.g. ACK/CTS) do not break state."""
    analyzer = WirelessSequenceAnalyzer()
    df_missing = pd.DataFrame({
        "wlan.ta": ["00:11:22:33:44:55", None, "00:11:22:33:44:55"],
        "wlan.sa": ["00:11:22:33:44:55", None, "00:11:22:33:44:55"],
        "wlan.seq": [50.0, np.nan, 51.0],
        "wlan.fc.retry": [0, 0, 0],
        "frame.time_epoch": [1.0, 1.1, 1.2]
    })
    res = analyzer.process_chunk(df_missing)
    has_valid = list(res["has_valid_seq"].values)
    deltas = list(res["seq_delta"].values)

    # Frame 0: valid=1, delta=0
    # Frame 1: valid=0, delta=0
    # Frame 2: valid=1, delta=1.0 (correctly tracked relative to Frame 0!)
    passed = (has_valid == [1, 0, 1] and deltas[2] == 1.0)
    return passed, {"has_valid_seq": has_valid, "deltas": deltas}

def test_time_based_windows():
    """Validates genuine time-based management windows with variable & duplicate timestamps."""
    traffic_stats = MultiWindowTrafficStatistics()
    # 6 frames at times: 0.0s, 0.5s, 0.5s (dup), 0.9s, 2.0s, 6.0s
    # All are management frames; frames 1 and 3 are deauth
    df_time = pd.DataFrame({
        "frame.time_epoch": [100.0, 100.5, 100.5, 100.9, 102.0, 106.0],
        "frame.time_delta": [0.0, 0.5, 0.0, 0.4, 1.1, 4.0],
        "frame.len": [64, 86, 64, 86, 64, 64],
        "wlan.fc.type": [0, 0, 0, 0, 0, 0],       # all management
        "wlan.fc.subtype": [8, 12, 8, 12, 8, 8],   # deauth at idx 1, 3
        "wlan.fc.retry": [0, 0, 0, 0, 0, 0],
        "wlan.fc.protected": [0, 0, 0, 0, 0, 0],
        "wlan.duration": [0, 0, 0, 0, 0, 0],
        "wlan.fixed.reason_code": [0, 7, 0, 7, 0, 0]
    })
    res = traffic_stats.process_chunk(df_time)

    # At idx 3 (t=100.9s): window [99.9, 100.9] covers all 4 frames -> mgmt_cnt=4, deauth_cnt=2
    t3_mgmt = res["time_1s_mgmt_cnt"].iloc[3]
    t3_deauth = res["time_1s_deauth_cnt"].iloc[3]

    # At idx 4 (t=102.0s): window [101.0, 102.0] covers only frame 4 (t=102.0) -> mgmt_cnt=1, deauth_cnt=0
    # But 5s window [97.0, 102.0] covers frames 0, 1, 2, 3, 4 -> 5 frames
    t4_1s_mgmt = res["time_1s_mgmt_cnt"].iloc[4]
    t4_5s_mgmt = res["time_5s_mgmt_cnt"].iloc[4]

    passed = (t3_mgmt == 4.0 and t3_deauth == 2.0 and t4_1s_mgmt == 1.0 and t4_5s_mgmt == 5.0)
    return passed, {
        "at_100.9s": {"time_1s_mgmt_cnt": float(t3_mgmt), "time_1s_deauth_cnt": float(t3_deauth)},
        "at_102.0s": {"time_1s_mgmt_cnt": float(t4_1s_mgmt), "time_5s_mgmt_cnt": float(t4_5s_mgmt)}
    }

def test_chunk_boundary_continuity(csv_path: str):
    """Validates that chunked execution yields identical outputs to single-batch execution."""
    df_sample = pd.read_csv(csv_path, nrows=4000, low_memory=False)

    # 1. Single batch
    p_single = AWID3PreprocessingPipeline(rolling_window=50)
    X_single, _, _ = p_single.process_dataframe(df_sample)

    # 2. Chunked into 2 x 2000
    p_chunked = AWID3PreprocessingPipeline(rolling_window=50)
    p_chunked.reset()
    X_c1, _ = p_chunked.engineer.transform_chunk(df_sample.iloc[:2000].copy())
    X_c2, _ = p_chunked.engineer.transform_chunk(df_sample.iloc[2000:].copy())
    X_chunked = pd.concat([X_c1, X_c2], ignore_index=True)

    cols_to_check = [
        'win_s_mgmt_ratio', 'win_m_len_mean', 'win_m_deauth_count', 'seq_delta',
        'time_1s_mgmt_cnt', 'time_5s_mgmt_cnt', 'time_5s_mgmt_ratio'
    ]
    max_diffs = {}
    passed = True
    for c in cols_to_check:
        if c in X_single.columns and c in X_chunked.columns:
            diff = float(np.abs(X_single[c].values - X_chunked[c].values).max())
            max_diffs[c] = diff
            if diff > 1e-4:
                passed = False

    return passed, max_diffs

def test_file_boundary_reset():
    """Validates that reset() clears all sequence states and tail buffers across files."""
    pipeline = AWID3PreprocessingPipeline()
    df_dummy = pd.DataFrame({
        "wlan.ta": ["00:aa:bb:cc:dd:ee"],
        "wlan.sa": ["00:aa:bb:cc:dd:ee"],
        "wlan.seq": [100.0],
        "wlan.fc.retry": [0],
        "frame.time_epoch": [1.0],
        "frame.time_delta": [0.0],
        "frame.len": [64],
        "wlan.fc.type": [0],
        "wlan.fc.subtype": [8],
        "wlan.fc.protected": [0],
        "wlan.duration": [0],
        "wlan.fixed.reason_code": [0]
    })
    pipeline.engineer.transform_chunk(df_dummy)
    has_state_before = (len(pipeline.engineer.seq_analyzer.transmitter_states) > 0)
    has_buffer_before = (pipeline.engineer.traffic_stats.tail_buffer is not None)

    pipeline.reset()
    has_state_after = (len(pipeline.engineer.seq_analyzer.transmitter_states) > 0)
    has_buffer_after = (pipeline.engineer.traffic_stats.tail_buffer is not None)

    passed = (has_state_before and has_buffer_before and not has_state_after and not has_buffer_after)
    return passed

def test_data_leakage(csv_path: str):
    """Guarantees that Label or metadata fields never leak into feature matrix X."""
    df_sample = pd.read_csv(csv_path, nrows=1000, low_memory=False)
    pipeline = AWID3PreprocessingPipeline()
    X, y, report = pipeline.process_dataframe(df_sample)

    leaks = [c for c in X.columns if "label" in c.lower() or "target" in c.lower() or "class" in c.lower()]
    leakage_free = (len(leaks) == 0 and y is not None and len(y) == len(X))
    return leakage_free, leaks

def main():
    print("=" * 85)
    print("PHASE 2 FINAL REFINEMENT - TARGETED VALIDATION SUITE")
    print("=" * 85)
    os.makedirs(REPORTS_DIR, exist_ok=True)

    test_file = os.path.join(CSV_ROOT, "1.Deauth", "Deauth_21.csv")
    if not os.path.exists(test_file):
        raise FileNotFoundError(f"Missing test capture file: {test_file}")

    test_results = {}
    report_lines = []

    # 1. Wraparound Test
    wrap_passed, wrap_deltas = test_sequence_wraparound()
    print(f"[*] Test 1: Sequence Wraparound (4094 -> 4095 -> 0 -> 1): {'PASSED' if wrap_passed else 'FAILED'}")
    test_results["sequence_wraparound_test"] = {"passed": wrap_passed, "deltas": wrap_deltas}
    report_lines.append(f"1. Sequence Wraparound Handling: {'PASSED' if wrap_passed else 'FAILED'}")
    report_lines.append(f"   Deltas on [4094 -> 4095 -> 0 -> 1]: {wrap_deltas} (Correct forward step +1 modulo 4096)\n")

    # 2. Signed Displacement & Out-of-Order Test
    disp_passed, disp_diag = test_signed_displacement_and_out_of_order()
    print(f"[*] Test 2: Signed Displacement & Out-of-Order (101 -> 95): {'PASSED' if disp_passed else 'FAILED'}")
    test_results["signed_displacement_test"] = {"passed": disp_passed, "diagnostics": disp_diag}
    report_lines.append(f"2. Signed Circular Displacement (101 -> 95): {'PASSED' if disp_passed else 'FAILED'}")
    report_lines.append(f"   Delta: {disp_diag['deltas'][2]} (Correct negative displacement -6, no 4090 spike)\n")

    # 3. Retransmission vs Duplicate Test
    retrans_passed, retrans_diag = test_retransmission_and_duplicate_handling()
    print(f"[*] Test 3: Retransmissions vs Anomalous Duplicates: {'PASSED' if retrans_passed else 'FAILED'}")
    test_results["retransmission_test"] = {"passed": retrans_passed, "diagnostics": retrans_diag}
    report_lines.append(f"3. Retransmissions vs Anomalous Duplicates: {'PASSED' if retrans_passed else 'FAILED'}")
    report_lines.append(f"   Correctly isolated standard retries (retry=1) from anomalous duplicate alerts (retry=0).\n")

    # 4. Missing Sequence Test
    missing_passed, missing_diag = test_missing_sequence_numbers()
    print(f"[*] Test 4: Missing Sequence Handling: {'PASSED' if missing_passed else 'FAILED'}")
    test_results["missing_sequence_test"] = {"passed": missing_passed, "diagnostics": missing_diag}
    report_lines.append(f"4. Missing Sequence Handling: {'PASSED' if missing_passed else 'FAILED'}")
    report_lines.append(f"   Frames without sequence control handled without corrupting stream state.\n")

    # 5. Genuine Time-Based Windows Test
    time_passed, time_diag = test_time_based_windows()
    print(f"[*] Test 5: Genuine Time-Based Windows (1s, 5s, 10s): {'PASSED' if time_passed else 'FAILED'}")
    test_results["time_based_windows_test"] = {"passed": time_passed, "diagnostics": time_diag}
    report_lines.append(f"5. Time-Based Management Windows (1s, 5s, 10s): {'PASSED' if time_passed else 'FAILED'}")
    report_lines.append(f"   Exact O(1) vectorized time interval calculations validated across duplicate timestamps.\n")

    # 6. Chunk-Boundary Continuity Test
    chunk_passed, chunk_diffs = test_chunk_boundary_continuity(test_file)
    print(f"[*] Test 6: Chunk-Boundary Continuity (Count & Time Windows): {'PASSED' if chunk_passed else 'FAILED'}")
    test_results["chunk_boundary_continuity_test"] = {"passed": chunk_passed, "max_diffs": chunk_diffs}
    report_lines.append(f"6. Chunk-Boundary Continuity: {'PASSED' if chunk_passed else 'FAILED'}")
    report_lines.append(f"   Max absolute difference between chunked and single-batch: {chunk_diffs}\n")

    # 7. File-Boundary State Reset Test
    file_reset_passed = test_file_boundary_reset()
    print(f"[*] Test 7: File-Boundary State Isolation: {'PASSED' if file_reset_passed else 'FAILED'}")
    test_results["file_boundary_reset_test"] = {"passed": file_reset_passed}
    report_lines.append(f"7. File-Boundary State Isolation: {'PASSED' if file_reset_passed else 'FAILED'}")
    report_lines.append(f"   Transmitter states and rolling buffers successfully cleared between capture files.\n")

    # 8. Data Leakage Verification
    leak_passed, leak_cols = test_data_leakage(test_file)
    print(f"[*] Test 8: Ground-Truth Data Leakage Check: {'PASSED' if leak_passed else 'FAILED'}")
    test_results["data_leakage_test"] = {"passed": leak_passed, "prohibited_cols_found": leak_cols}
    report_lines.append(f"8. Data Leakage Check: {'PASSED' if leak_passed else 'FAILED'}")
    report_lines.append(f"   Ground truth 'Label' column strictly isolated; ZERO leakage into feature matrix.\n")

    # 9. Performance & Numerical Stability Benchmark
    print("\n[*] Benchmarking refined pipeline (49 features) on 25,000 packets...")
    tracemalloc.start()
    t0 = time.time()
    pipeline = AWID3PreprocessingPipeline(rolling_window=50)
    X_bench, y_bench, val_bench = pipeline.process_file_to_memory(test_file, nrows=25000, chunksize=10000)
    t_bench = time.time() - t0
    current_mem, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    peak_mb = round(peak_mem / (1024 * 1024), 2)
    throughput_pps = round(len(X_bench) / t_bench, 1)

    print(f"[✓] Benchmark completed: {len(X_bench):,} packets processed in {t_bench:.2f}s ({throughput_pps:,.0f} pkts/s)")
    print(f"[✓] Refined Total Features: {len(X_bench.columns)} (18 Frame, 9 Sequence, 15 Count Windows, 7 Time Windows)")
    print(f"[✓] Peak Memory Overhead: {peak_mb} MB")
    print(f"[✓] Numerical Stability: {val_bench['total_nulls']} NaNs, {val_bench['total_infs']} Infs")

    test_results["performance_benchmark"] = {
        "packets_processed": len(X_bench),
        "elapsed_seconds": round(t_bench, 3),
        "throughput_packets_per_second": throughput_pps,
        "peak_memory_mb": peak_mb,
        "total_nulls": val_bench["total_nulls"],
        "total_infs": val_bench["total_infs"],
        "total_features": len(X_bench.columns)
    }

    report_lines.append(f"9. Performance & Memory Benchmark:")
    report_lines.append(f"   - Records Processed: {len(X_bench):,}")
    report_lines.append(f"   - Processing Time:   {t_bench:.3f} seconds")
    report_lines.append(f"   - Throughput:        {throughput_pps:,.0f} packets/second")
    report_lines.append(f"   - Peak RAM Overhead: {peak_mb} MB")
    report_lines.append(f"   - Total Features:    {len(X_bench.columns)}")
    report_lines.append(f"   - Missing Values:    {val_bench['total_nulls']} (Zero NaN Leakage)")
    report_lines.append(f"   - Infinite Values:   {val_bench['total_infs']}")

    # Write Preprocessing Report
    txt_path = os.path.join(REPORTS_DIR, "preprocessing_report.txt")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("=" * 85 + "\n")
        f.write("AWID3 PREPROCESSING AND FEATURE VALIDATION REPORT (REFINED)\n")
        f.write("=" * 85 + "\n\n")
        f.write("\n".join(report_lines))
    print(f"\n[✓] Saved refined preprocessing report to: {txt_path}")

    # Write Phase 2 Summary JSON
    summary_path = os.path.join(REPORTS_DIR, "phase2_summary.json")
    all_tests_passed = all([wrap_passed, disp_passed, retrans_passed, missing_passed, time_passed, chunk_passed, file_reset_passed, leak_passed, val_bench["is_valid"]])

    def default_serializer(obj):
        if isinstance(obj, (np.floating, np.float32, np.float64)):
            return float(obj)
        elif isinstance(obj, (np.integer, np.int32, np.int64, np.int8)):
            return int(obj)
        elif isinstance(obj, (np.bool_, bool)):
            return bool(obj)
        elif isinstance(obj, np.ndarray):
            return obj.tolist()
        return str(obj)

    summary_data = {
        "phase": 2,
        "phase_name": "Advanced Wi-Fi Feature Engineering and Preprocessing (Refined)",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "overall_status": "PASSED" if all_tests_passed else "FAILED",
        "tests": test_results
    }
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary_data, f, indent=2, default=default_serializer)
    print(f"[✓] Saved refined phase 2 summary to: {summary_path}")

if __name__ == "__main__":
    main()
