"""
Stage 2.0.2 Independent Gate Corruption Audit Script
Audits and tests all 13 validation gates under explicit corruption scenarios.
Verifies that the validator strictly fails closed on every type of anomaly:
- Row count mismatch (GATE-01)
- Source file reconciliation mismatch (GATE-02)
- Feature schema reordering / extra / missing column (GATE-03)
- Non-float32 dtypes (GATE-04)
- Floating-point NaNs and Nulls (GATE-05)
- Positive and Negative Infinities (GATE-06)
- Physical bound violations (GATE-07)
- Target label leakage into feature matrix (GATE-08)
- Non-continuous / non-zero / duplicate row IDs (GATE-09)
- Cross-file row ID / timestamp misalignment (GATE-10)
- Provenance loss or negative row indices (GATE-11)
- Timestamp regressions (GATE-12)
- Sentinel leaks / boundary misplacements / intact partition corruption (GATE-13)

Outputs: gate_corruption_test_results.json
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

from pipeline.config import FEATURE_NAMES, TRUNCATION_SENTINEL, PROVENANCE_COLUMNS
from pipeline.mapper import AWID2RawMapper
from pipeline.engine import AWID2FeaturePipelineEngine
from pipeline.validator import OutputValidator
from pipeline.tests.fixtures import generate_synthetic_stream


def build_clean_synthetic_dataset(num_rows: int = 100, partition: str = "reduced_train"):
    """Builds a perfectly valid, conforming synthetic dataset."""
    mapper = AWID2RawMapper()
    engine = AWID2FeaturePipelineEngine(rolling_window=50)
    engine.start_new_session("audit_session")

    raw_stream = generate_synthetic_stream(num_packets=num_rows, start_time=1000.0, time_delta=0.01)
    mapped_batch = mapper.map_raw_chunk(raw_stream)
    df_feat_vals = engine.process_chunk(mapped_batch)

    # Attach identity columns
    row_ids = np.arange(num_rows, dtype=np.int64)
    timestamps = np.array([1000.0 + i * 0.01 for i in range(num_rows)], dtype=np.float64)
    session_ids = np.array(["audit_session"] * num_rows, dtype=object)

    df_feat = pd.DataFrame()
    df_feat["row_id"] = row_ids
    df_feat["session_id"] = session_ids
    df_feat["timestamp"] = timestamps
    for col in FEATURE_NAMES:
        df_feat[col] = df_feat_vals[col].astype(np.float32)

    df_cls = pd.DataFrame({
        "row_id": row_ids,
        "session_id": session_ids,
        "timestamp": timestamps,
        "source_file": ["1"] * num_rows,
        "source_row_index": np.arange(num_rows, dtype=np.int64),
        "capture_type": ["CLS"] * num_rows,
        "label_cls": ["normal"] * num_rows
    })

    df_atk = pd.DataFrame({
        "row_id": row_ids,
        "session_id": session_ids,
        "timestamp": timestamps,
        "source_file": ["1"] * num_rows,
        "source_row_index": np.arange(num_rows, dtype=np.int64),
        "capture_type": ["ATK"] * num_rows,
        "label_atk": ["normal"] * num_rows
    })

    return df_feat, df_cls, df_atk


def execute_gate_corruption_audit() -> Dict[str, Any]:
    audit_results: List[Dict[str, Any]] = []

    def record_test(test_id: str, gate_name: str, desc: str, corruption_applied: str,
                    expected_fail_gate: str, eval_res: Dict[str, Any]):
        gate_res = eval_res["gate_details"].get(expected_fail_gate, {})
        passed_as_expected = (gate_res.get("passed") is False) if expected_fail_gate != "NONE" else (eval_res["overall_verdict"] == "PASSED")
        verdict = "PASS" if passed_as_expected else "FAIL"
        
        audit_results.append({
            "test_id": test_id,
            "target_gate": gate_name,
            "description": desc,
            "corruption_applied": corruption_applied,
            "expected_failing_gate": expected_fail_gate,
            "actual_gate_passed": gate_res.get("passed"),
            "overall_pipeline_verdict": eval_res["overall_verdict"],
            "audit_verdict": verdict,
            "details": gate_res
        })

    # -------------------------------------------------------------------------
    # Baseline: Clean Data Test
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    val_clean = OutputValidator("reduced_train")
    res_clean = val_clean.evaluate_gates_on_tables(df_feat, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-00", "BASELINE", "Clean synthetic batch verification", "None (perfect data)", "NONE", res_clean)

    # -------------------------------------------------------------------------
    # Test 1: GATE-01 Row Count Mismatch
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.iloc[:95].copy() # 95 vs 100 rows
    val = OutputValidator("reduced_train")
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-01", "GATE-01", "Feature table row count truncation (95 vs 100)", "Truncate df_feat to 95 rows", "GATE-01_row_count_preservation", res)

    # -------------------------------------------------------------------------
    # Test 2: GATE-02 Per-File Source / Output Reconciliation Mismatch
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    # Tell validator that file '1' should have 120 rows when it only has 100
    res = val.evaluate_gates_on_tables(df_feat, df_cls, df_atk, expected_total_rows=100, source_file_row_counts={"1": 120})
    record_test("TEST-02", "GATE-02", "Per-file row reconciliation mismatch", "source_file_row_counts expects 120, found 100", "GATE-02_per_file_reconciliation", res)

    # -------------------------------------------------------------------------
    # Test 3a: GATE-03 Schema Missing Column
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.drop(columns=["is_deauth"])
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-03A", "GATE-03", "Feature schema missing required column", "Dropped column 'is_deauth'", "GATE-03_feature_schema", res)

    # -------------------------------------------------------------------------
    # Test 3b: GATE-03 Schema Reordered Columns
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    cols = list(df_feat.columns)
    cols[-1], cols[-2] = cols[-2], cols[-1] # swap last two columns
    df_feat_corrupt = df_feat[cols].copy()
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-03B", "GATE-03", "Feature schema column ordering inverted", "Swapped last two column positions", "GATE-03_feature_schema", res)

    # -------------------------------------------------------------------------
    # Test 4: GATE-04 Non-Float32 Dtype
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.copy()
    df_feat_corrupt["frame_len"] = df_feat_corrupt["frame_len"].astype(np.float64) # Float64 instead of Float32
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-04", "GATE-04", "Feature column dtype Float64 non-compliance", "Casted frame_len to float64", "GATE-04_float32_dtypes", res)

    # -------------------------------------------------------------------------
    # Test 5: GATE-05 NaN Injection
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.copy()
    df_feat_corrupt.loc[10, "signal_dbm"] = np.nan
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-05", "GATE-05", "Floating-point NaN value injection", "Injected np.nan at row 10 in signal_dbm", "GATE-05_null_and_nan_separation", res)

    # -------------------------------------------------------------------------
    # Test 6a: GATE-06 Positive Infinity Injection
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.copy()
    df_feat_corrupt.loc[15, "win_m_pkt_rate"] = np.inf
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-06A", "GATE-06", "Positive infinity (+inf) injection", "Injected np.inf at row 15 in win_m_pkt_rate", "GATE-06_infinity_detection", res)

    # -------------------------------------------------------------------------
    # Test 6b: GATE-06 Negative Infinity Injection
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.copy()
    df_feat_corrupt.loc[20, "signal_dbm"] = -np.inf
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-06B", "GATE-06", "Negative infinity (-inf) injection", "Injected -np.inf at row 20 in signal_dbm", "GATE-06_infinity_detection", res)

    # -------------------------------------------------------------------------
    # Test 7a: GATE-07 Physical Upper Bound Violation
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.copy()
    df_feat_corrupt.loc[5, "frame_len"] = 70000.0 # max allowed 65535.0
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-07A", "GATE-07", "Physical upper bound violation", "Set frame_len to 70000.0 > 65535.0", "GATE-07_physical_feature_bounds", res)

    # -------------------------------------------------------------------------
    # Test 7b: GATE-07 Physical Lower Bound Violation
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.copy()
    df_feat_corrupt.loc[5, "signal_dbm"] = -150.0 # min allowed -120.0
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-07B", "GATE-07", "Physical lower bound violation", "Set signal_dbm to -150.0 dBm < -120.0 dBm", "GATE-07_physical_feature_bounds", res)

    # -------------------------------------------------------------------------
    # Test 8: GATE-08 Feature / Label Leakage
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.copy()
    df_feat_corrupt["label_atk"] = np.float32(0.0) # Leak attack label column name
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-08", "GATE-08", "Feature / Label target leakage", "Injected label_atk column into feature table", "GATE-08_feature_label_separation", res)

    # -------------------------------------------------------------------------
    # Test 9a: GATE-09 Discontinuous Row IDs
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.copy()
    ids = np.arange(100, dtype=np.int64)
    ids[50:] += 5 # create gap at row 50
    df_feat_corrupt["row_id"] = ids
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-09A", "GATE-09", "Discontinuous row IDs (gap in sequence)", "Added gap of 5 at index 50", "GATE-09_unique_continuous_row_ids", res)

    # -------------------------------------------------------------------------
    # Test 9b: GATE-09 Duplicate Row IDs
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.copy()
    ids = np.arange(100, dtype=np.int64)
    ids[10] = ids[9] # duplicate row_id 9
    df_feat_corrupt["row_id"] = ids
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-09B", "GATE-09", "Duplicate row ID injection", "Duplicated row_id 9 at index 10", "GATE-09_unique_continuous_row_ids", res)

    # -------------------------------------------------------------------------
    # Test 9c: GATE-09 Non-Zero Starting Row ID
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.copy()
    df_feat_corrupt["row_id"] = np.arange(1, 101, dtype=np.int64) # starts at 1
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-09C", "GATE-09", "Non-zero starting row ID", "Set row_ids to 1..100 (non-zero start)", "GATE-09_unique_continuous_row_ids", res)

    # -------------------------------------------------------------------------
    # Test 10: GATE-10 Cross-File Row Correspondence Mismatch
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_atk_corrupt = df_atk.copy()
    df_atk_corrupt.loc[5, "timestamp"] += 0.5 # desynchronize timestamp
    res = val.evaluate_gates_on_tables(df_feat, df_cls, df_atk_corrupt, expected_total_rows=100)
    record_test("TEST-10", "GATE-10", "Cross-file timestamp synchronization misalignment", "Desynchronized timestamp in labels_atk row 5", "GATE-10_cross_file_row_correspondence", res)

    # -------------------------------------------------------------------------
    # Test 11a: GATE-11 Missing Provenance Field
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_cls_corrupt = df_cls.drop(columns=["source_row_index"])
    res = val.evaluate_gates_on_tables(df_feat, df_cls_corrupt, df_atk, expected_total_rows=100)
    record_test("TEST-11A", "GATE-11", "Missing provenance metadata field", "Dropped source_row_index from labels_cls", "GATE-11_source_provenance", res)

    # -------------------------------------------------------------------------
    # Test 11b: GATE-11 Negative Source Row Index
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_cls_corrupt = df_cls.copy()
    df_cls_corrupt.loc[0, "source_row_index"] = -1
    res = val.evaluate_gates_on_tables(df_feat, df_cls_corrupt, df_atk, expected_total_rows=100)
    record_test("TEST-11B", "GATE-11", "Negative source row index corruption", "Set source_row_index = -1 at row 0", "GATE-11_source_provenance", res)

    # -------------------------------------------------------------------------
    # Test 12: GATE-12 Timestamp Regression
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_feat_corrupt = df_feat.copy()
    df_feat_corrupt.loc[50, "timestamp"] = df_feat_corrupt.loc[49, "timestamp"] - 1.0 # time went backward
    res = val.evaluate_gates_on_tables(df_feat_corrupt, df_cls, df_atk, expected_total_rows=100)
    record_test("TEST-12", "GATE-12", "Temporal timestamp regression (time jump backward)", "Set timestamp at row 50 to 1.0s prior to row 49", "GATE-12_timestamp_session_validation", res)

    # -------------------------------------------------------------------------
    # Test 13a: GATE-13 Sentinel Leak into CLS Labels
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "full_test")
    df_cls_corrupt = df_cls.copy()
    df_cls_corrupt.loc[10, "label_cls"] = TRUNCATION_SENTINEL
    val_ft = OutputValidator("full_test")
    res = val_ft.evaluate_gates_on_tables(df_feat, df_cls_corrupt, df_atk, expected_total_rows=100)
    record_test("TEST-13A", "GATE-13", "Sentinel leakage into authentic CLS labels", f"Injected {TRUNCATION_SENTINEL} into labels_cls row 10", "GATE-13_sentinel_truncation_rule", res)

    # -------------------------------------------------------------------------
    # Test 13b: GATE-13 Sentinel Leak in Non-Session-9 File
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "full_test")
    df_atk_corrupt = df_atk.copy()
    df_atk_corrupt["source_file"] = "8" # File 8 is NOT Session 9
    df_atk_corrupt.loc[5, "label_atk"] = TRUNCATION_SENTINEL
    res = val_ft.evaluate_gates_on_tables(df_feat, df_cls, df_atk_corrupt, expected_total_rows=100)
    record_test("TEST-13B", "GATE-13", "Sentinel in non-Session 9 test file", f"Injected {TRUNCATION_SENTINEL} into File 8 (non-S9)", "GATE-13_sentinel_truncation_rule", res)

    # -------------------------------------------------------------------------
    # Test 13c: GATE-13 Sentinel Pre-Truncation Boundary Violation in S9
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "full_test")
    df_atk_corrupt = df_atk.copy()
    df_atk_corrupt["source_file"] = "9"
    # Row index 1000 is < 3211471 (intact portion)
    df_atk_corrupt["source_row_index"] = np.arange(100, dtype=np.int64) + 1000
    df_atk_corrupt.loc[5, "label_atk"] = TRUNCATION_SENTINEL # Should NOT have sentinel!
    res = val_ft.evaluate_gates_on_tables(df_feat, df_cls, df_atk_corrupt, expected_total_rows=100)
    record_test("TEST-13C", "GATE-13", "Sentinel placed before truncation boundary in S9", f"Injected {TRUNCATION_SENTINEL} at row index < 3211471 in S9", "GATE-13_sentinel_truncation_rule", res)

    # -------------------------------------------------------------------------
    # Test 13d: GATE-13 Missing Sentinel Post-Truncation Boundary in S9
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "full_test")
    df_atk_corrupt = df_atk.copy()
    df_atk_corrupt["source_file"] = "9"
    # Row indices >= 3211471 (truncated portion)
    df_atk_corrupt["source_row_index"] = np.arange(100, dtype=np.int64) + 3211471
    df_atk_corrupt["label_atk"] = TRUNCATION_SENTINEL
    df_atk_corrupt.loc[10, "label_atk"] = "normal" # Omitted sentinel in truncated region!
    res = val_ft.evaluate_gates_on_tables(df_feat, df_cls, df_atk_corrupt, expected_total_rows=100)
    record_test("TEST-13D", "GATE-13", "Missing sentinel in physically truncated S9 tail", "Substituted 'normal' for sentinel in truncated region (>= 3211471)", "GATE-13_sentinel_truncation_rule", res)

    # -------------------------------------------------------------------------
    # Test 13e: GATE-13 Sentinel Present in Intact Partition
    # -------------------------------------------------------------------------
    df_feat, df_cls, df_atk = build_clean_synthetic_dataset(100, "reduced_train")
    df_atk_corrupt = df_atk.copy()
    df_atk_corrupt.loc[5, "label_atk"] = TRUNCATION_SENTINEL
    val_rt = OutputValidator("reduced_train")
    res = val_rt.evaluate_gates_on_tables(df_feat, df_cls, df_atk_corrupt, expected_total_rows=100)
    record_test("TEST-13E", "GATE-13", "Sentinel present in intact partition (reduced_train)", f"Injected {TRUNCATION_SENTINEL} into reduced_train ATK labels", "GATE-13_sentinel_truncation_rule", res)

    # Compile Summary
    total_tests = len(audit_results)
    passed_tests = sum(1 for t in audit_results if t["audit_verdict"] == "PASS")
    failed_tests = total_tests - passed_tests

    summary = {
        "title": "Stage 2.0.2 Quality Gate Corruption & Adversarial Audit",
        "total_corruption_tests": total_tests,
        "passed_tests": passed_tests,
        "failed_tests": failed_tests,
        "all_gates_fail_closed": bool(failed_tests == 0),
        "test_results": audit_results
    }

    return summary


if __name__ == "__main__":
    summary = execute_gate_corruption_audit()
    print(f"=== GATE CORRUPTION AUDIT: {summary['passed_tests']}/{summary['total_corruption_tests']} PASSED ===")
    print(f"All gates fail-closed: {summary['all_gates_fail_closed']}")

    scratch_path = Path(r"C:\Users\ASUS\.gemini\antigravity\brain\c3a3f3fe-7761-443a-80b2-2b29165a6ca4\scratch\gate_corruption_test_results.json")
    scratch_path.parent.mkdir(parents=True, exist_ok=True)
    with open(scratch_path, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"Results written to scratch: {scratch_path}")

    if not summary["all_gates_fail_closed"]:
        sys.exit(1)
