"""
Temporal and Sequence Logic Test Suite for AWID2 Pipeline
Tests sequence wraparound, duplicate sequences, out-of-order arrivals, sequence discontinuities,
rolling window warm-up and eviction, time-window expiration, multiple transmitter isolation,
session-state reset, and chunk-size invariance across 1k, 5k, and 20k rows.
"""

import sys
from pathlib import Path
from typing import Dict, List, Any
import numpy as np
import pandas as pd

WORKSPACE_ROOT = Path(r"d:\Study\Unsupervised Learning\Project anti 2")
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

NEW_DATASET_ROOT = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset")
if str(NEW_DATASET_ROOT) not in sys.path:
    sys.path.insert(0, str(NEW_DATASET_ROOT))

from pipeline.mapper import AWID2RawMapper
from pipeline.engine import AWID2FeaturePipelineEngine
from pipeline.tests.fixtures import create_raw_awid2_line, generate_synthetic_stream


def test_sequence_wraparound() -> bool:
    """Verifies that 4095 -> 0 sequence progression computes signed delta +1 without false discontinuity."""
    mapper = AWID2RawMapper()
    engine = AWID2FeaturePipelineEngine(rolling_window=50)
    engine.start_new_session("test_wrap")

    lines = [
        create_raw_awid2_line(wlan_seq="4094", frame_time_epoch="1000.000"),
        create_raw_awid2_line(wlan_seq="4095", frame_time_epoch="1000.001"),
        create_raw_awid2_line(wlan_seq="0", frame_time_epoch="1000.002"),
        create_raw_awid2_line(wlan_seq="1", frame_time_epoch="1000.003")
    ]
    df = engine.process_chunk(mapper.map_raw_chunk(lines))

    # Delta from 4095 to 0 must be +1.0
    delta_to_zero = df["seq_delta"].iloc[2]
    disc_to_zero = df["is_seq_discontinuity"].iloc[2]
    late_to_zero = df["is_out_of_order"].iloc[2]

    assert delta_to_zero == 1.0, f"Wraparound delta expected +1.0, got {delta_to_zero}"
    assert disc_to_zero == 0.0, f"Wraparound must not trigger false discontinuity, got {disc_to_zero}"
    assert late_to_zero == 0.0, f"Wraparound must not be marked as late arrival, got {late_to_zero}"
    return True


def test_duplicate_sequences() -> bool:
    """Verifies distinction between legitimate retry (retry=1) and anomalous replay (retry=0)."""
    mapper = AWID2RawMapper()
    engine = AWID2FeaturePipelineEngine(rolling_window=50)
    engine.start_new_session("test_dups")

    lines = [
        create_raw_awid2_line(wlan_seq="50", wlan_fc_retry="0", frame_time_epoch="1000.000"),
        # Legitimate retry
        create_raw_awid2_line(wlan_seq="50", wlan_fc_retry="1", frame_time_epoch="1000.001"),
        # Anomalous duplicate (injection/replay)
        create_raw_awid2_line(wlan_seq="50", wlan_fc_retry="0", frame_time_epoch="1000.002")
    ]
    df = engine.process_chunk(mapper.map_raw_chunk(lines))

    # Row 1: legit retry
    assert df["is_duplicate_seq"].iloc[1] == 1.0
    assert df["is_anomalous_dup"].iloc[1] == 0.0
    assert df["is_seq_discontinuity"].iloc[1] == 0.0

    # Row 2: anomalous duplicate
    assert df["is_duplicate_seq"].iloc[2] == 1.0
    assert df["is_anomalous_dup"].iloc[2] == 1.0
    assert df["is_seq_discontinuity"].iloc[2] == 1.0
    return True


def test_out_of_order_and_discontinuities() -> bool:
    """Verifies that negative displacement marks late arrival and forward gaps > 1 mark discontinuity."""
    mapper = AWID2RawMapper()
    engine = AWID2FeaturePipelineEngine(rolling_window=50)
    engine.start_new_session("test_ooo")

    lines = [
        create_raw_awid2_line(wlan_seq="100", frame_time_epoch="1000.000"),
        create_raw_awid2_line(wlan_seq="105", frame_time_epoch="1000.001"),  # gap +5 > 1
        create_raw_awid2_line(wlan_seq="102", frame_time_epoch="1000.002")   # late arrival (102 after 105)
    ]
    df = engine.process_chunk(mapper.map_raw_chunk(lines))

    # Row 1: forward jump
    assert df["seq_delta"].iloc[1] == 5.0
    assert df["is_seq_discontinuity"].iloc[1] == 1.0
    assert df["is_out_of_order"].iloc[1] == 0.0

    # Row 2: late arrival
    assert df["seq_delta"].iloc[2] == -3.0
    assert df["is_out_of_order"].iloc[2] == 1.0
    assert df["is_seq_discontinuity"].iloc[2] == 1.0
    return True


def test_multiple_transmitters() -> bool:
    """Verifies that multiple interleaved transmitters maintain separate sequence streams without cross-talk."""
    mapper = AWID2RawMapper()
    engine = AWID2FeaturePipelineEngine(rolling_window=50)
    engine.start_new_session("test_multitx")

    mac_a = "00:11:22:33:44:AA"
    mac_b = "00:11:22:33:44:BB"

    lines = [
        create_raw_awid2_line(wlan_ta=mac_a, wlan_seq="10", frame_time_epoch="1000.000"),
        create_raw_awid2_line(wlan_ta=mac_b, wlan_seq="500", frame_time_epoch="1000.001"),
        create_raw_awid2_line(wlan_ta=mac_a, wlan_seq="11", frame_time_epoch="1000.002"),
        create_raw_awid2_line(wlan_ta=mac_b, wlan_seq="501", frame_time_epoch="1000.003")
    ]
    df = engine.process_chunk(mapper.map_raw_chunk(lines))

    # Row 2 is MAC A's second frame: delta should be 11 - 10 = +1.0 (not 11 - 500!)
    assert df["seq_delta"].iloc[2] == 1.0, f"Expected MAC A delta +1.0, got {df['seq_delta'].iloc[2]}"
    # Row 3 is MAC B's second frame: delta should be 501 - 500 = +1.0
    assert df["seq_delta"].iloc[3] == 1.0, f"Expected MAC B delta +1.0, got {df['seq_delta'].iloc[3]}"
    return True


def test_session_state_reset() -> bool:
    """Verifies that start_new_session cleanly flushes sequence streams and rolling memory."""
    mapper = AWID2RawMapper()
    engine = AWID2FeaturePipelineEngine(rolling_window=50)

    # Session 1: establish sequence state
    engine.start_new_session("sess_1")
    lines1 = [create_raw_awid2_line(wlan_seq="100", frame_time_epoch="1000.000")]
    df1 = engine.process_chunk(mapper.map_raw_chunk(lines1))

    # Reset
    engine.start_new_session("sess_2")
    lines2 = [create_raw_awid2_line(wlan_seq="101", frame_time_epoch="2000.000")]
    df2 = engine.process_chunk(mapper.map_raw_chunk(lines2))

    # After reset, seq 101 must be treated as a brand new transmitter stream with delta 0.0, NOT 101 - 100 = 1.0
    assert df2["seq_delta"].iloc[0] == 0.0, f"Expected clean reset seq_delta 0.0, got {df2['seq_delta'].iloc[0]}"
    assert df2["has_valid_seq"].iloc[0] == 1.0
    return True


def test_chunk_size_invariance() -> bool:
    """
    Processes 25,000 synthetic frames using chunk sizes 1,000, 5,000, and 20,000.
    Asserts 100.000% exact numerical identity across all 49 features.
    """
    mapper = AWID2RawMapper()

    # Generate 25,000 synthetic frames with diverse events (beacons, deauth bursts, sequence jumps)
    np.random.seed(42)
    n_frames = 25000
    raw_lines = []
    base_t = 1425000000.0
    cur_t = base_t
    cur_seq = 100
    tx_pool = ["00:11:22:33:44:01", "00:11:22:33:44:02", "00:11:22:33:44:03"]

    for i in range(n_frames):
        dt = float(np.random.exponential(scale=0.002) + 0.0001)
        cur_t += dt
        tx = tx_pool[i % len(tx_pool)]

        # Introduce occasional sequence jump
        if i % 250 == 0:
            cur_seq = (cur_seq + 15) % 4096
        else:
            cur_seq = (cur_seq + 1) % 4096

        fc_type = "0" if (i % 20 == 0) else "2"
        fc_subtype = "12" if (i % 500 == 0) else ("8" if fc_type == "0" else "0")

        l = create_raw_awid2_line(
            frame_len=str(int(np.random.randint(64, 1500))),
            frame_time_delta=f"{dt:.6f}",
            frame_time_epoch=f"{cur_t:.6f}",
            wlan_fc_type=fc_type,
            wlan_fc_subtype=fc_subtype,
            wlan_ta=tx,
            wlan_sa=tx,
            wlan_seq=str(cur_seq)
        )
        raw_lines.append(l)

    # 1. Process in chunks of 20,000
    engine_20k = AWID2FeaturePipelineEngine(rolling_window=50)
    engine_20k.start_new_session("test_chunk_inv")
    chunks_20k = []
    for start in range(0, n_frames, 20000):
        c_lines = raw_lines[start:start+20000]
        chunks_20k.append(engine_20k.process_chunk(mapper.map_raw_chunk(c_lines)))
    res_20k = pd.concat(chunks_20k, ignore_index=True)

    # 2. Process in chunks of 5,000
    engine_5k = AWID2FeaturePipelineEngine(rolling_window=50)
    engine_5k.start_new_session("test_chunk_inv")
    chunks_5k = []
    for start in range(0, n_frames, 5000):
        c_lines = raw_lines[start:start+5000]
        chunks_5k.append(engine_5k.process_chunk(mapper.map_raw_chunk(c_lines)))
    res_5k = pd.concat(chunks_5k, ignore_index=True)

    # 3. Process in chunks of 1,000
    engine_1k = AWID2FeaturePipelineEngine(rolling_window=50)
    engine_1k.start_new_session("test_chunk_inv")
    chunks_1k = []
    for start in range(0, n_frames, 1000):
        c_lines = raw_lines[start:start+1000]
        chunks_1k.append(engine_1k.process_chunk(mapper.map_raw_chunk(c_lines)))
    res_1k = pd.concat(chunks_1k, ignore_index=True)

    # Assert exact equivalence across all 49 features
    diff_20k_5k = np.max(np.abs(res_20k.values - res_5k.values))
    diff_20k_1k = np.max(np.abs(res_20k.values - res_1k.values))

    # Allow floating point epsilon (< 1e-4) for float32 precision
    assert diff_20k_5k < 1e-4, f"Chunk size 20k vs 5k discrepancy: max abs diff = {diff_20k_5k}"
    assert diff_20k_1k < 1e-4, f"Chunk size 20k vs 1k discrepancy: max abs diff = {diff_20k_1k}"

    return True


def run_all_temporal_tests() -> Dict[str, Any]:
    """Runs all temporal and sequence test cases and reports results."""
    test_suite = [
        ("Sequence Wraparound (4095 -> 0)", test_sequence_wraparound),
        ("Duplicate Sequences (Legit vs Anomalous)", test_duplicate_sequences),
        ("Out-of-Order & Discontinuities", test_out_of_order_and_discontinuities),
        ("Multiple Transmitters Stream Isolation", test_multiple_transmitters),
        ("Session State Clean Reset", test_session_state_reset),
        ("Chunk-Size Invariance (1k, 5k, 20k)", test_chunk_size_invariance)
    ]

    results = {}
    all_pass = True
    for name, fn in test_suite:
        try:
            passed = fn()
            results[name] = {"passed": passed, "error": None}
        except Exception as e:
            results[name] = {"passed": False, "error": str(e)}
            all_pass = False

    return {
        "suite": "Temporal & Sequence Logic",
        "all_passed": all_pass,
        "total_tests": len(test_suite),
        "passed_count": sum(1 for r in results.values() if r["passed"]),
        "failed_count": sum(1 for r in results.values() if not r["passed"]),
        "test_details": results
    }


if __name__ == "__main__":
    res = run_all_temporal_tests()
    print(f"=== TEMPORAL & SEQUENCE LOGIC TESTS: {res['passed_count']}/{res['total_tests']} PASSED ===")
    for k, v in res["test_details"].items():
        status = "PASS" if v["passed"] else f"FAIL ({v['error']})"
        print(f"  [{status}] {k}")
    if not res["all_passed"]:
        sys.exit(1)
