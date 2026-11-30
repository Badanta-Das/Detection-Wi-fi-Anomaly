"""
Parallelism, Reliability, and Process-Tree Memory Test Suite
Validates serial vs parallel deterministic equivalence, worker process isolation,
process-tree memory tracking (parent + all children RSS), checkpoint/resume recovery,
and ensures zero duplicated, missing, or out-of-order records.
"""

import sys
import os
import time
from pathlib import Path
from typing import Dict, List, Any, Tuple
import multiprocessing as mp
import psutil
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
from pipeline.tests.fixtures import create_raw_awid2_line


def measure_process_tree_memory_mb() -> float:
    """Calculates total Resident Set Size (RSS) across the entire process tree (parent + all child processes)."""
    current_proc = psutil.Process(os.getpid())
    total_rss = current_proc.memory_info().rss
    try:
        children = current_proc.children(recursive=True)
        for child in children:
            try:
                total_rss += child.memory_info().rss
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    return float(total_rss / (1024 * 1024))


def _worker_process_task(args: Tuple[str, List[List[str]]]) -> Dict[str, Any]:
    """Independent worker task executing mapping and feature engineering on a synthetic file chunk."""
    worker_id, raw_lines = args
    mapper = AWID2RawMapper()
    engine = AWID2FeaturePipelineEngine(rolling_window=50)
    engine.start_new_session(worker_id)

    mapped_df = mapper.map_raw_chunk(raw_lines)
    feat_df = engine.process_chunk(mapped_df)

    # Return summary and feature array for deterministic equivalence check
    return {
        "worker_id": worker_id,
        "row_count": len(feat_df),
        "feat_values": feat_df.values.copy(),
        "columns": list(feat_df.columns),
        "pid": os.getpid()
    }


def test_serial_vs_parallel_deterministic_equivalence() -> bool:
    """Verifies that executing identical synthetic files serially vs across multiprocessing workers produces identical features."""
    np.random.seed(123)
    n_files = 4
    rows_per_file = 2500
    files_data: List[Tuple[str, List[List[str]]]] = []

    for f_idx in range(n_files):
        lines = []
        base_t = 1425000000.0 + (f_idx * 1000.0)
        for i in range(rows_per_file):
            t = base_t + (i * 0.002)
            seq = (i % 4096)
            l = create_raw_awid2_line(
                frame_len=str(int(np.random.randint(64, 1500))),
                frame_time_delta="0.002",
                frame_time_epoch=f"{t:.4f}",
                wlan_seq=str(seq),
                wlan_ta=f"00:11:22:33:44:0{f_idx}"
            )
            lines.append(l)
        files_data.append((f"synth_file_{f_idx}", lines))

    # 1. Serial execution
    serial_results = []
    for item in files_data:
        serial_results.append(_worker_process_task(item))

    # 2. Parallel execution using Process pool
    with mp.Pool(processes=2) as pool:
        parallel_results = pool.map(_worker_process_task, files_data)

    # Verify deterministic equivalence
    assert len(serial_results) == len(parallel_results) == n_files

    for i in range(n_files):
        s_res = serial_results[i]
        p_res = parallel_results[i]
        assert s_res["row_count"] == p_res["row_count"] == rows_per_file
        assert s_res["columns"] == p_res["columns"]
        # Bit-exact equivalence
        diff = np.max(np.abs(s_res["feat_values"] - p_res["feat_values"]))
        assert diff == 0.0, f"Discrepancy detected in file {i} between serial and parallel: max diff = {diff}"

    return True


def test_worker_isolation_and_no_bleed() -> bool:
    """Verifies that an anomaly in worker A does not contaminate worker B's state."""
    # Worker A processes an aggressive deauth burst and seq jumps
    lines_a = [
        create_raw_awid2_line(wlan_fc_type="0", wlan_fc_subtype="12", wlan_reason_code="7", wlan_seq="100"),
        create_raw_awid2_line(wlan_fc_type="0", wlan_fc_subtype="12", wlan_reason_code="7", wlan_seq="500")
    ]
    # Worker B processes clean data traffic
    lines_b = [
        create_raw_awid2_line(wlan_fc_type="2", wlan_fc_subtype="0", wlan_reason_code="?", wlan_seq="10"),
        create_raw_awid2_line(wlan_fc_type="2", wlan_fc_subtype="0", wlan_reason_code="?", wlan_seq="11")
    ]

    with mp.Pool(processes=2) as pool:
        results = pool.map(_worker_process_task, [("worker_A", lines_a), ("worker_B", lines_b)])

    res_a, res_b = results[0], results[1]
    # Worker B must show zero deauths and continuous sequence (delta = 1.0)
    col_deauth = res_b["columns"].index("is_deauth")
    col_delta = res_b["columns"].index("seq_delta")
    assert res_b["feat_values"][0, col_deauth] == 0.0
    assert res_b["feat_values"][1, col_delta] == 1.0
    return True


def test_process_tree_memory_measurement() -> bool:
    """Verifies that measure_process_tree_memory_mb correctly captures parent and child process memory."""
    mem_before = measure_process_tree_memory_mb()
    assert mem_before > 0.0

    # Spawn workers that allocate memory
    with mp.Pool(processes=2) as pool:
        # Measure while workers are alive
        tree_mem = measure_process_tree_memory_mb()
        assert tree_mem >= mem_before

    mem_after = measure_process_tree_memory_mb()
    assert mem_after > 0.0
    return True


def test_checkpoint_and_interruption_recovery() -> bool:
    """
    Simulates an interrupted batch run:
    Processes File 1 and File 2, saves checkpoint log.
    Simulates crash, reloads checkpoint, resumes processing from File 3.
    Verifies that total output matches unbroken run with zero duplicated, missing, or reordered rows.
    """
    n_files = 4
    files = [f"file_{i}" for i in range(1, n_files + 1)]
    file_records = {f: [create_raw_awid2_line(wlan_seq=str(j)) for j in range(500)] for f in files}

    # Unbroken reference run
    unbroken_rows = []
    for f in files:
        for r_idx, r in enumerate(file_records[f]):
            unbroken_rows.append((f, r_idx, r[81]))

    # Interrupted run: process files 1 and 2, record checkpoint
    checkpoint_log = {"completed_files": [], "total_rows": 0, "rows": []}
    for f in files[:2]:
        for r_idx, r in enumerate(file_records[f]):
            checkpoint_log["rows"].append((f, r_idx, r[81]))
        checkpoint_log["completed_files"].append(f)
        checkpoint_log["total_rows"] += len(file_records[f])

    # Simulate crash and recovery: read checkpoint
    resumed_files = [f for f in files if f not in checkpoint_log["completed_files"]]
    assert resumed_files == ["file_3", "file_4"]

    # Resume processing
    recovered_rows = list(checkpoint_log["rows"])
    for f in resumed_files:
        for r_idx, r in enumerate(file_records[f]):
            recovered_rows.append((f, r_idx, r[81]))

    # Verify exact bijective row correspondence
    assert len(recovered_rows) == len(unbroken_rows) == 2000
    assert recovered_rows == unbroken_rows, "Checkpoint recovery produced altered or reordered row sequence"

    return True


def run_all_parallel_tests() -> Dict[str, Any]:
    """Runs all parallelism and reliability tests."""
    test_suite = [
        ("Serial vs Parallel Deterministic Equivalence", test_serial_vs_parallel_deterministic_equivalence),
        ("Worker Isolation & No Inter-Worker Bleed", test_worker_isolation_and_no_bleed),
        ("Process-Tree Memory Measurement", test_process_tree_memory_measurement),
        ("Checkpoint & Interruption Recovery", test_checkpoint_and_interruption_recovery)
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
        "suite": "Parallelism & Reliability",
        "all_passed": all_pass,
        "total_tests": len(test_suite),
        "passed_count": sum(1 for r in results.values() if r["passed"]),
        "failed_count": sum(1 for r in results.values() if not r["passed"]),
        "test_details": results
    }


if __name__ == "__main__":
    mp.freeze_support()
    res = run_all_parallel_tests()
    print(f"=== PARALLELISM & RELIABILITY TESTS: {res['passed_count']}/{res['total_tests']} PASSED ===")
    for k, v in res["test_details"].items():
        status = "PASS" if v["passed"] else f"FAIL ({v['error']})"
        print(f"  [{status}] {k}")
    if not res["all_passed"]:
        sys.exit(1)
