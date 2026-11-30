"""
Unit Test Suite for the 13 Quality Validation Gates
Tests all 13 fail-closed validation gates against valid synthetic bundles and intentionally
corrupted bundles to verify strict fail-closed security and detection efficacy.
"""

import sys
from pathlib import Path
from typing import Dict, List, Any, Tuple
import numpy as np
import pandas as pd

WORKSPACE_ROOT = Path(r"d:\Study\Unsupervised Learning\Project anti 2")
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

NEW_DATASET_ROOT = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset")
if str(NEW_DATASET_ROOT) not in sys.path:
    sys.path.insert(0, str(NEW_DATASET_ROOT))

from pipeline.config import FEATURE_NAMES, TRUNCATION_SENTINEL
from pipeline.validator import OutputValidator, PHYSICAL_FEATURE_BOUNDS


def create_valid_synthetic_bundle(n_rows: int = 100, partition: str = "reduced_test") -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Generates a perfectly valid synthetic dataset bundle adhering to all contracts."""
    row_ids = np.arange(n_rows, dtype=np.int64)
    timestamps = 1425000000.0 + (np.arange(n_rows, dtype=np.float64) * 0.001)
    session_ids = [f"{partition}_1"] * n_rows
    source_files = ["1"] * n_rows
    source_row_indices = np.arange(n_rows, dtype=np.int64)

    # 1. Features DataFrame
    feat_dict: Dict[str, Any] = {
        "row_id": row_ids,
        "session_id": session_ids,
        "timestamp": timestamps
    }
    for col in FEATURE_NAMES:
        b_min, b_max = PHYSICAL_FEATURE_BOUNDS[col]
        # Midpoint of allowed range
        mid_val = np.float32((b_min + min(b_max, b_min + 10.0)) / 2.0)
        feat_dict[col] = np.full(n_rows, mid_val, dtype=np.float32)

    df_feat = pd.DataFrame(feat_dict)

    # 2. Labels CLS DataFrame
    df_cls = pd.DataFrame({
        "row_id": row_ids,
        "session_id": session_ids,
        "timestamp": timestamps,
        "source_file": source_files,
        "source_row_index": source_row_indices,
        "label_cls": ["normal"] * n_rows
    })

    # 3. Labels ATK DataFrame
    df_atk = pd.DataFrame({
        "row_id": row_ids,
        "session_id": session_ids,
        "timestamp": timestamps,
        "source_file": source_files,
        "source_row_index": source_row_indices,
        "label_atk": ["normal"] * n_rows
    })

    return df_feat, df_cls, df_atk


def test_gate_01_row_count():
    """GATE-01: Valid bundle passes; row count mismatch fails."""
    val = OutputValidator("reduced_test")
    f, c, a = create_valid_synthetic_bundle(100)

    # Valid
    res_valid = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100)
    assert res_valid["gate_details"]["GATE-01_row_count_preservation"]["passed"] is True

    # Corrupted (c has 99 rows)
    res_corrupt = val.evaluate_gates_on_tables(f, c.iloc[:99], a, expected_total_rows=100)
    assert res_corrupt["gate_details"]["GATE-01_row_count_preservation"]["passed"] is False
    return True


def test_gate_02_reconciliation():
    """GATE-02: Per-file reconciliation."""
    val = OutputValidator("reduced_test")
    f, c, a = create_valid_synthetic_bundle(100)

    # Valid
    res_valid = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100, source_file_row_counts={"1": 100})
    assert res_valid["gate_details"]["GATE-02_per_file_reconciliation"]["passed"] is True

    # Mismatch in file count expectation
    res_corrupt = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100, source_file_row_counts={"1": 105})
    assert res_corrupt["gate_details"]["GATE-02_per_file_reconciliation"]["passed"] is False
    return True


def test_gate_03_schema():
    """GATE-03: Feature schema conformance."""
    val = OutputValidator("reduced_test")
    f, c, a = create_valid_synthetic_bundle(100)

    # Valid
    res_valid = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100)
    assert res_valid["gate_details"]["GATE-03_feature_schema"]["passed"] is True

    # Drop a feature column
    f_corrupt = f.drop(columns=["is_deauth"])
    res_corrupt = val.evaluate_gates_on_tables(f_corrupt, c, a, expected_total_rows=100)
    assert res_corrupt["gate_details"]["GATE-03_feature_schema"]["passed"] is False
    return True


def test_gate_04_dtypes():
    """GATE-04: Float32 dtype lock."""
    val = OutputValidator("reduced_test")
    f, c, a = create_valid_synthetic_bundle(100)

    # Valid
    res_valid = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100)
    assert res_valid["gate_details"]["GATE-04_float32_dtypes"]["passed"] is True

    # Injected float64
    f_corrupt = f.copy()
    f_corrupt["frame_len"] = f_corrupt["frame_len"].astype(np.float64)
    res_corrupt = val.evaluate_gates_on_tables(f_corrupt, c, a, expected_total_rows=100)
    assert res_corrupt["gate_details"]["GATE-04_float32_dtypes"]["passed"] is False
    return True


def test_gate_05_null_and_nan():
    """GATE-05: Separate Null and NaN checks."""
    val = OutputValidator("reduced_test")
    f, c, a = create_valid_synthetic_bundle(100)

    # Valid
    res_valid = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100)
    assert res_valid["gate_details"]["GATE-05_null_and_nan_separation"]["passed"] is True

    # Injected NaN
    f_nan = f.copy()
    f_nan.loc[5, "frame_len"] = np.nan
    res_nan = val.evaluate_gates_on_tables(f_nan, c, a, expected_total_rows=100)
    assert res_nan["gate_details"]["GATE-05_null_and_nan_separation"]["passed"] is False
    assert res_nan["gate_details"]["GATE-05_null_and_nan_separation"]["floating_point_nans"] == 1
    return True


def test_gate_06_infinities():
    """GATE-06: Infinity detection."""
    val = OutputValidator("reduced_test")
    f, c, a = create_valid_synthetic_bundle(100)

    # Valid
    res_valid = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100)
    assert res_valid["gate_details"]["GATE-06_infinity_detection"]["passed"] is True

    # Injected +inf and -inf
    f_inf = f.copy()
    f_inf.loc[10, "win_m_pkt_rate"] = np.inf
    f_inf.loc[11, "signal_dbm"] = -np.inf
    res_inf = val.evaluate_gates_on_tables(f_inf, c, a, expected_total_rows=100)
    assert res_inf["gate_details"]["GATE-06_infinity_detection"]["passed"] is False
    assert res_inf["gate_details"]["GATE-06_infinity_detection"]["positive_infinity_count"] == 1
    assert res_inf["gate_details"]["GATE-06_infinity_detection"]["negative_infinity_count"] == 1
    return True


def test_gate_07_bounds():
    """GATE-07: Physical bounds enforcement."""
    val = OutputValidator("reduced_test")
    f, c, a = create_valid_synthetic_bundle(100)

    # Valid
    res_valid = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100)
    assert res_valid["gate_details"]["GATE-07_physical_feature_bounds"]["passed"] is True

    # Out of bounds value (signal_dbm > 0 dBm)
    f_oob = f.copy()
    f_oob.loc[5, "signal_dbm"] = 50.0  # Physically impossible for Wi-Fi antenna dBm
    res_oob = val.evaluate_gates_on_tables(f_oob, c, a, expected_total_rows=100)
    assert res_oob["gate_details"]["GATE-07_physical_feature_bounds"]["passed"] is False
    return True


def test_gate_08_decoupling():
    """GATE-08: Label decoupling."""
    val = OutputValidator("reduced_test")
    f, c, a = create_valid_synthetic_bundle(100)

    # Valid
    res_valid = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100)
    assert res_valid["gate_details"]["GATE-08_feature_label_separation"]["passed"] is True

    # Injected label column
    f_leak = f.copy()
    f_leak["label_cls"] = "normal"
    res_leak = val.evaluate_gates_on_tables(f_leak, c, a, expected_total_rows=100)
    assert res_leak["gate_details"]["GATE-08_feature_label_separation"]["passed"] is False
    return True


def test_gate_09_row_ids():
    """GATE-09: Unique and continuous row IDs."""
    val = OutputValidator("reduced_test")
    f, c, a = create_valid_synthetic_bundle(100)

    # Valid
    res_valid = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100)
    assert res_valid["gate_details"]["GATE-09_unique_continuous_row_ids"]["passed"] is True

    # Injected gap in row IDs
    f_gap = f.copy()
    f_gap.loc[50:, "row_id"] += 5
    res_gap = val.evaluate_gates_on_tables(f_gap, c, a, expected_total_rows=100)
    assert res_gap["gate_details"]["GATE-09_unique_continuous_row_ids"]["passed"] is False
    return True


def test_gate_10_correspondence():
    """GATE-10: Bijective correspondence across feat, cls, atk."""
    val = OutputValidator("reduced_test")
    f, c, a = create_valid_synthetic_bundle(100)

    # Valid
    res_valid = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100)
    assert res_valid["gate_details"]["GATE-10_cross_file_row_correspondence"]["passed"] is True

    # Mismatched row IDs in atk
    a_mismatch = a.copy()
    a_mismatch.loc[0, "row_id"] = 9999
    res_mismatch = val.evaluate_gates_on_tables(f, c, a_mismatch, expected_total_rows=100)
    assert res_mismatch["gate_details"]["GATE-10_cross_file_row_correspondence"]["passed"] is False
    return True


def test_gate_11_provenance():
    """GATE-11: Provenance columns preservation."""
    val = OutputValidator("reduced_test")
    f, c, a = create_valid_synthetic_bundle(100)

    # Valid
    res_valid = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100)
    assert res_valid["gate_details"]["GATE-11_source_provenance"]["passed"] is True

    # Missing provenance column
    c_noprov = c.drop(columns=["source_row_index"])
    res_noprov = val.evaluate_gates_on_tables(f, c_noprov, a, expected_total_rows=100)
    assert res_noprov["gate_details"]["GATE-11_source_provenance"]["passed"] is False
    return True


def test_gate_12_timestamps():
    """GATE-12: Monotonic non-regressing timestamps."""
    val = OutputValidator("reduced_test")
    f, c, a = create_valid_synthetic_bundle(100)

    # Valid
    res_valid = val.evaluate_gates_on_tables(f, c, a, expected_total_rows=100)
    assert res_valid["gate_details"]["GATE-12_timestamp_session_validation"]["passed"] is True

    # Injected timestamp regression
    f_regress = f.copy()
    f_regress.loc[50, "timestamp"] = f_regress.loc[49, "timestamp"] - 1.0
    res_regress = val.evaluate_gates_on_tables(f_regress, c, a, expected_total_rows=100)
    assert res_regress["gate_details"]["GATE-12_timestamp_session_validation"]["passed"] is False
    assert res_regress["gate_details"]["GATE-12_timestamp_session_validation"]["timestamp_regressions_detected"] == 1
    return True


def test_gate_13_sentinel_rule():
    """GATE-13: Sentinel rule enforcement and corruption detection."""
    # 1. Non-truncated partition must have 0 sentinels
    val_r = OutputValidator("reduced_test")
    f_r, c_r, a_r = create_valid_synthetic_bundle(100, partition="reduced_test")
    res_r_valid = val_r.evaluate_gates_on_tables(f_r, c_r, a_r, expected_total_rows=100)
    assert res_r_valid["gate_details"]["GATE-13_sentinel_truncation_rule"]["passed"] is True

    # Corruption 1: accidental sentinel in reduced_test
    a_r_bad = a_r.copy()
    a_r_bad.loc[10, "label_atk"] = TRUNCATION_SENTINEL
    res_r_bad = val_r.evaluate_gates_on_tables(f_r, c_r, a_r_bad, expected_total_rows=100)
    assert res_r_bad["gate_details"]["GATE-13_sentinel_truncation_rule"]["passed"] is False

    # 2. Full Test partition: sentinels allowed strictly at Session 9 tail
    val_ft = OutputValidator("full_test")
    n_sample = 200
    f_ft, c_ft, a_ft = create_valid_synthetic_bundle(n_sample, partition="full_test")
    a_ft["source_file"] = "9"
    # Pre-truncation rows: source_row_index from 3,211,371 to 3,211,470 (100 rows)
    # Post-truncation rows: source_row_index from 3,211,471 to 3,211,570 (100 rows)
    indices = np.arange(3211371, 3211371 + n_sample, dtype=np.int64)
    a_ft["source_row_index"] = indices
    c_ft["source_row_index"] = indices

    # Correct placement: exactly rows with source_row_index >= 3211471 are UNKNOWN_TRUNCATED
    a_ft["label_atk"] = "normal"
    a_ft.loc[a_ft["source_row_index"] >= 3211471, "label_atk"] = TRUNCATION_SENTINEL

    res_ft_valid = val_ft.evaluate_gates_on_tables(f_ft, c_ft, a_ft, expected_total_rows=n_sample)
    assert res_ft_valid["gate_details"]["GATE-13_sentinel_truncation_rule"]["passed"] is True

    # Corruption 2: Sentinel in non-Session 9 file (e.g. File 8)
    a_ft_corrupt_file = a_ft.copy()
    a_ft_corrupt_file.loc[0, "source_file"] = "8"
    a_ft_corrupt_file.loc[0, "label_atk"] = TRUNCATION_SENTINEL
    res_corrupt_file = val_ft.evaluate_gates_on_tables(f_ft, c_ft, a_ft_corrupt_file, expected_total_rows=n_sample)
    assert res_corrupt_file["gate_details"]["GATE-13_sentinel_truncation_rule"]["passed"] is False

    # Corruption 3: Sentinel placed BEFORE truncation boundary (e.g. index 3,211,400)
    a_ft_corrupt_pre = a_ft.copy()
    a_ft_corrupt_pre.loc[a_ft["source_row_index"] == 3211400, "label_atk"] = TRUNCATION_SENTINEL
    res_corrupt_pre = val_ft.evaluate_gates_on_tables(f_ft, c_ft, a_ft_corrupt_pre, expected_total_rows=n_sample)
    assert res_corrupt_pre["gate_details"]["GATE-13_sentinel_truncation_rule"]["passed"] is False

    # Corruption 4: Missing sentinel in tail (inferred label instead of UNKNOWN_TRUNCATED)
    a_ft_corrupt_post = a_ft.copy()
    a_ft_corrupt_post.loc[a_ft["source_row_index"] == 3211500, "label_atk"] = "impersonation"
    res_corrupt_post = val_ft.evaluate_gates_on_tables(f_ft, c_ft, a_ft_corrupt_post, expected_total_rows=n_sample)
    assert res_corrupt_post["gate_details"]["GATE-13_sentinel_truncation_rule"]["passed"] is False

    # Corruption 5: Sentinel leaked into CLS ground-truth
    c_ft_corrupt_cls = c_ft.copy()
    c_ft_corrupt_cls.loc[10, "label_cls"] = TRUNCATION_SENTINEL
    res_corrupt_cls = val_ft.evaluate_gates_on_tables(f_ft, c_ft, a_ft_corrupt_cls, a_ft, expected_total_rows=n_sample)
    assert res_corrupt_cls["gate_details"]["GATE-13_sentinel_truncation_rule"]["passed"] is False

    return True


def run_all_gate_tests() -> Dict[str, Any]:
    """Runs all 13 quality gate tests and reports results."""
    test_suite = [
        ("GATE-01: Row Count Preservation", test_gate_01_row_count),
        ("GATE-02: Per-File Reconciliation", test_gate_02_reconciliation),
        ("GATE-03: Feature Schema Conformance", test_gate_03_schema),
        ("GATE-04: Float32 Dtypes Lock", test_gate_04_dtypes),
        ("GATE-05: Null & NaN Separation", test_gate_05_null_and_nan),
        ("GATE-06: Infinity Detection", test_gate_06_infinities),
        ("GATE-07: Physical Feature Bounds", test_gate_07_bounds),
        ("GATE-08: Label Decoupling", test_gate_08_decoupling),
        ("GATE-09: Unique & Continuous Row IDs", test_gate_09_row_ids),
        ("GATE-10: Cross-File Correspondence", test_gate_10_correspondence),
        ("GATE-11: Source Provenance Preservation", test_gate_11_provenance),
        ("GATE-12: Timestamp Session Validation", test_gate_12_timestamps),
        ("GATE-13: Sentinel Truncation Rule", test_gate_13_sentinel_rule)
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
        "suite": "13 Quality Validation Gates",
        "all_passed": all_pass,
        "total_tests": len(test_suite),
        "passed_count": sum(1 for r in results.values() if r["passed"]),
        "failed_count": sum(1 for r in results.values() if not r["passed"]),
        "test_details": results
    }


if __name__ == "__main__":
    res = run_all_gate_tests()
    print(f"=== QUALITY GATE VALIDATOR TESTS: {res['passed_count']}/{res['total_tests']} PASSED ===")
    for k, v in res["test_details"].items():
        status = "PASS" if v["passed"] else f"FAIL ({v['error']})"
        print(f"  [{status}] {k}")
    if not res["all_passed"]:
        sys.exit(1)
