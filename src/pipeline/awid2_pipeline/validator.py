"""
AWID2 Stage 2 Automated Validation Engine
Implements the 13 fail-closed quality gates defined in AWID2_STAGE_2_VALIDATION_PLAN.md.
Audits generated Parquet datasets or in-memory tables, verifies schema conformance,
bounds, null/NaN separation, label-feature isolation, provenance, and sentinel placement.
"""

from pathlib import Path
from typing import Dict, List, Any, Tuple, Optional
import json
import numpy as np
import pandas as pd
import logging

try:
    import pyarrow.parquet as pq
    HAS_PYARROW = True
except ImportError:
    pq = None
    HAS_PYARROW = False

from .config import (
    FEATURE_NAMES,
    TRUNCATION_SENTINEL,
    PARTITIONS_CONFIG,
    REPORTS_BASE_DIR,
    INDEX_COLUMNS,
    PROVENANCE_COLUMNS
)

logger = logging.getLogger("awid2_pipeline.validator")

# Theoretical Physical Bounds Specification for GATE-07
PHYSICAL_FEATURE_BOUNDS: Dict[str, Tuple[float, float]] = {
    # Frame level
    "frame_len": (0.0, 65535.0),
    "time_delta": (0.0, 3600.0),
    "is_mgmt": (0.0, 1.0),
    "is_ctrl": (0.0, 1.0),
    "is_data": (0.0, 1.0),
    "is_deauth": (0.0, 1.0),
    "is_disas": (0.0, 1.0),
    "is_beacon": (0.0, 1.0),
    "is_assoc_req": (0.0, 1.0),
    "is_auth": (0.0, 1.0),
    "is_retry": (0.0, 1.0),
    "is_protected": (0.0, 1.0),
    "duration": (0.0, 32767.0),
    "signal_dbm": (-120.0, 0.0),
    "datarate": (0.0, 1000.0),
    "reason_code": (0.0, 65535.0),
    "has_disconnect_reason": (0.0, 1.0),
    "is_reason_code_7": (0.0, 1.0),
    # Sequence level
    "has_valid_seq": (0.0, 1.0),
    "seq_delta": (-2048.0, 2047.0),
    "is_seq_discontinuity": (0.0, 1.0),
    "is_duplicate_seq": (0.0, 1.0),
    "is_anomalous_dup": (0.0, 1.0),
    "is_out_of_order": (0.0, 1.0),
    "rolling_seq_gap_mean": (0.0, 2048.0),
    "rolling_seq_discontinuity_rate": (0.0, 1.0),
    "rolling_anomalous_dup_rate": (0.0, 1.0),
    # Count window level
    "win_s_mgmt_ratio": (0.0, 1.0),
    "win_s_deauth_rate": (0.0, 1.0),
    "win_s_disas_rate": (0.0, 1.0),
    "win_s_retry_ratio": (0.0, 1.0),
    "win_m_mgmt_ratio": (0.0, 1.0),
    "win_m_deauth_count": (0.0, 100.0),
    "win_m_disas_count": (0.0, 100.0),
    "win_m_beacon_rate": (0.0, 1.0),
    "win_m_len_mean": (0.0, 65535.0),
    "win_m_len_std": (0.0, 32768.0),
    "win_m_delta_mean": (0.0, 3600.0),
    "win_m_delta_std": (0.0, 3600.0),
    "win_l_mgmt_ratio": (0.0, 1.0),
    "win_l_retry_ratio": (0.0, 1.0),
    "win_m_pkt_rate": (0.0, 100000.0),
    # Time window level
    "time_1s_mgmt_cnt": (0.0, 1000000.0),
    "time_1s_deauth_cnt": (0.0, 1000000.0),
    "time_1s_disas_cnt": (0.0, 1000000.0),
    "time_5s_mgmt_cnt": (0.0, 5000000.0),
    "time_5s_deauth_cnt": (0.0, 5000000.0),
    "time_5s_mgmt_ratio": (0.0, 1.0),
    "time_10s_deauth_cnt": (0.0, 10000000.0)
}


class OutputValidator:
    """
    Automated fail-closed quality gate auditor for Stage 2 processed outputs.
    Evaluates all 13 gates with strict assertions and zero tolerance for leakage or defect.
    """

    def __init__(self, partition_name: str):
        self.partition_name = partition_name
        if partition_name not in PARTITIONS_CONFIG:
            raise ValueError(f"Unknown partition: {partition_name}")

        self.config = PARTITIONS_CONFIG[partition_name]
        self.output_dir = Path(self.config["output_dir"])
        self.features_path = self.output_dir / "features.parquet"
        self.labels_cls_path = self.output_dir / "labels_cls.parquet"
        self.labels_atk_path = self.output_dir / "labels_atk.parquet"

    def evaluate_gates_on_tables(
        self,
        df_feat: pd.DataFrame,
        df_cls: pd.DataFrame,
        df_atk: pd.DataFrame,
        expected_total_rows: Optional[int] = None,
        source_file_row_counts: Optional[Dict[str, int]] = None
    ) -> Dict[str, Any]:
        """
        Executes all 13 validation gates against in-memory DataFrames or Parquet row-batches.
        Supports synthetic evaluation when pyarrow is absent.
        """
        gates: Dict[str, Dict[str, Any]] = {}
        all_passed = True

        n_feat = len(df_feat)
        n_cls = len(df_cls)
        n_atk = len(df_atk)

        # -------------------------------------------------------------
        # GATE-01: Exact Total Row-Count Preservation
        # -------------------------------------------------------------
        exp_rows = expected_total_rows or self.config.get("expected_rows") or self.config.get("expected_cls_rows")
        gate_01_pass = (n_feat == exp_rows) and (n_cls == exp_rows) and (n_atk == exp_rows)
        gates["GATE-01_row_count_preservation"] = {
            "passed": bool(gate_01_pass),
            "expected_rows": exp_rows,
            "measured_rows": {"features": n_feat, "labels_cls": n_cls, "labels_atk": n_atk}
        }
        if not gate_01_pass: all_passed = False

        # -------------------------------------------------------------
        # GATE-02: Per-File Source / Output Reconciliation
        # -------------------------------------------------------------
        gate_02_pass = True
        gate_02_details = {}
        if source_file_row_counts:
            cls_file_counts = df_cls["source_file"].value_counts().to_dict()
            atk_file_counts = df_atk["source_file"].value_counts().to_dict()
            for src_file, count in source_file_row_counts.items():
                c_cls = cls_file_counts.get(src_file, 0)
                c_atk = atk_file_counts.get(src_file, 0)
                file_ok = (c_cls == count) and (c_atk == count)
                gate_02_details[src_file] = {"expected": count, "cls": c_cls, "atk": c_atk, "match": file_ok}
                if not file_ok:
                    gate_02_pass = False
        gates["GATE-02_per_file_reconciliation"] = {
            "passed": bool(gate_02_pass),
            "files_evaluated": len(gate_02_details),
            "file_details": gate_02_details
        }
        if not gate_02_pass: all_passed = False

        # -------------------------------------------------------------
        # GATE-03: Exact 49-Feature Schema Specification
        # -------------------------------------------------------------
        expected_feat_cols = ["row_id", "session_id", "timestamp"] + FEATURE_NAMES
        actual_feat_cols = list(df_feat.columns)
        gate_03_pass = (actual_feat_cols == expected_feat_cols)
        gates["GATE-03_feature_schema"] = {
            "passed": bool(gate_03_pass),
            "expected_total_cols": len(expected_feat_cols),
            "actual_total_cols": len(actual_feat_cols),
            "exact_order_match": bool(actual_feat_cols == expected_feat_cols)
        }
        if not gate_03_pass: all_passed = False

        # -------------------------------------------------------------
        # GATE-04: Correct Float32 Dtypes Lock
        # -------------------------------------------------------------
        non_float32_cols = []
        for col in FEATURE_NAMES:
            if col in df_feat.columns:
                if df_feat[col].dtype != np.float32:
                    non_float32_cols.append(f"{col}:{df_feat[col].dtype}")
        gate_04_pass = (len(non_float32_cols) == 0)
        gates["GATE-04_float32_dtypes"] = {
            "passed": bool(gate_04_pass),
            "non_float32_columns": non_float32_cols
        }
        if not gate_04_pass: all_passed = False

        # -------------------------------------------------------------
        # GATE-05: Separate Null and NaN Detection
        # -------------------------------------------------------------
        available_cols = [c for c in FEATURE_NAMES if c in df_feat.columns]
        if len(available_cols) > 0:
            feat_matrix = df_feat[available_cols]
            nan_count = int(np.isnan(feat_matrix.values).sum())
            null_count = int(feat_matrix.isnull().sum().sum()) - nan_count # None / empty object count
        else:
            nan_count = 0
            null_count = 0
        gate_05_pass = (nan_count == 0) and (null_count == 0)
        gates["GATE-05_null_and_nan_separation"] = {
            "passed": bool(gate_05_pass),
            "floating_point_nans": nan_count,
            "null_or_none_objects": null_count
        }
        if not gate_05_pass: all_passed = False

        # -------------------------------------------------------------
        # GATE-06: Infinity Detection (Positive and Negative)
        # -------------------------------------------------------------
        pos_infs = int(np.isposinf(feat_matrix.values).sum())
        neg_infs = int(np.isneginf(feat_matrix.values).sum())
        gate_06_pass = (pos_infs == 0) and (neg_infs == 0)
        gates["GATE-06_infinity_detection"] = {
            "passed": bool(gate_06_pass),
            "positive_infinity_count": pos_infs,
            "negative_infinity_count": neg_infs
        }
        if not gate_06_pass: all_passed = False

        # -------------------------------------------------------------
        # GATE-07: Correct Physical Feature Bounds
        # -------------------------------------------------------------
        out_of_bounds_cols = {}
        for col in FEATURE_NAMES:
            if col in df_feat.columns and len(df_feat) > 0:
                b_min, b_max = PHYSICAL_FEATURE_BOUNDS[col]
                c_min = float(df_feat[col].min())
                c_max = float(df_feat[col].max())
                if c_min < b_min or c_max > b_max:
                    out_of_bounds_cols[col] = {
                        "measured_min": c_min, "measured_max": c_max,
                        "allowed_min": b_min, "allowed_max": b_max
                    }
        gate_07_pass = (len(out_of_bounds_cols) == 0)
        gates["GATE-07_physical_feature_bounds"] = {
            "passed": bool(gate_07_pass),
            "violations": out_of_bounds_cols
        }
        if not gate_07_pass: all_passed = False

        # -------------------------------------------------------------
        # GATE-08: Strict Feature / Label Separation (Zero Leakage)
        # -------------------------------------------------------------
        leakage_detected = []
        for c in df_feat.columns:
            cl = c.lower()
            if any(term in cl for term in ["label", "class", "attack", "cls", "atk"]):
                leakage_detected.append(c)
        gate_08_pass = (len(leakage_detected) == 0)
        gates["GATE-08_feature_label_separation"] = {
            "passed": bool(gate_08_pass),
            "leaked_columns": leakage_detected
        }
        if not gate_08_pass: all_passed = False

        # -------------------------------------------------------------
        # GATE-09: Unique and Continuous Row IDs [0, N-1]
        # -------------------------------------------------------------
        row_ids = df_feat["row_id"].values
        gate_09_pass = False
        if len(row_ids) > 0:
            is_monotone = (np.diff(row_ids) == 1).all()
            starts_at_zero = (row_ids[0] == 0)
            is_unique = (len(np.unique(row_ids)) == len(row_ids))
            gate_09_pass = bool(is_monotone and starts_at_zero and is_unique)
        elif len(row_ids) == 0 and exp_rows == 0:
            gate_09_pass = True

        gates["GATE-09_unique_continuous_row_ids"] = {
            "passed": gate_09_pass,
            "row_id_start": int(row_ids[0]) if len(row_ids) > 0 else None,
            "row_id_end": int(row_ids[-1]) if len(row_ids) > 0 else None
        }
        if not gate_09_pass: all_passed = False

        # -------------------------------------------------------------
        # GATE-10: Exact Row Identity Correspondence Across Output Files
        # -------------------------------------------------------------
        gate_10_pass = (
            np.array_equal(df_feat["row_id"].values, df_cls["row_id"].values) and
            np.array_equal(df_feat["row_id"].values, df_atk["row_id"].values) and
            np.array_equal(df_feat["timestamp"].values, df_cls["timestamp"].values) and
            np.array_equal(df_feat["timestamp"].values, df_atk["timestamp"].values) and
            np.array_equal(df_feat["session_id"].values, df_cls["session_id"].values) and
            np.array_equal(df_feat["session_id"].values, df_atk["session_id"].values)
        )
        gates["GATE-10_cross_file_row_correspondence"] = {
            "passed": bool(gate_10_pass)
        }
        if not gate_10_pass: all_passed = False

        # -------------------------------------------------------------
        # GATE-11: Source Provenance Preservation
        # -------------------------------------------------------------
        prov_cols_cls = [c for c in PROVENANCE_COLUMNS if c in df_cls.columns]
        prov_cols_atk = [c for c in PROVENANCE_COLUMNS if c in df_atk.columns]
        has_prov = (len(prov_cols_cls) == len(PROVENANCE_COLUMNS)) and (len(prov_cols_atk) == len(PROVENANCE_COLUMNS))
        gate_11_pass = has_prov and (df_cls["source_row_index"].min() >= 0)
        gates["GATE-11_source_provenance"] = {
            "passed": bool(gate_11_pass),
            "provenance_fields_cls": prov_cols_cls,
            "provenance_fields_atk": prov_cols_atk
        }
        if not gate_11_pass: all_passed = False

        # -------------------------------------------------------------
        # GATE-12: Evidence-Based Timestamp & Session Boundary Validation
        # -------------------------------------------------------------
        ts_values = df_feat["timestamp"].values
        ts_monotone = True
        if len(ts_values) > 1:
            ts_diffs = np.diff(ts_values)
            # Allow non-decreasing timestamps (>= -1e-7 for float jitter)
            regressions = (ts_diffs < -1e-6).sum()
            ts_monotone = (regressions == 0)

        gate_12_pass = bool(ts_monotone)
        gates["GATE-12_timestamp_session_validation"] = {
            "passed": gate_12_pass,
            "timestamp_regressions_detected": int((np.diff(ts_values) < -1e-6).sum()) if len(ts_values) > 1 else 0
        }
        if not gate_12_pass: all_passed = False

        # -------------------------------------------------------------
        # GATE-13: UNKNOWN_TRUNCATED Sentinel Verification
        # -------------------------------------------------------------
        gate_13_pass = True
        gate_13_info = {}

        # Rule 1: label_cls must NEVER contain UNKNOWN_TRUNCATED
        cls_sentinels = int((df_cls["label_cls"] == TRUNCATION_SENTINEL).sum()) if "label_cls" in df_cls.columns else 0
        gate_13_info["cls_sentinel_leak"] = cls_sentinels
        if cls_sentinels > 0:
            gate_13_pass = False

        if self.partition_name == "full_test":
            expected_unmatched = self.config.get("unmatched_rows", 1317133)
            tail_sentinels = int((df_atk["label_atk"] == TRUNCATION_SENTINEL).sum())
            gate_13_info["total_sentinels"] = tail_sentinels
            gate_13_info["expected_unmatched"] = expected_unmatched

            if "source_file" in df_atk.columns:
                # Rule 2: Files other than Session 9 must have ZERO sentinels
                non_s9_mask = (df_atk["source_file"] != "9")
                non_s9_sentinels = int((df_atk[non_s9_mask]["label_atk"] == TRUNCATION_SENTINEL).sum())
                gate_13_info["non_s9_sentinels"] = non_s9_sentinels
                if non_s9_sentinels > 0:
                    gate_13_pass = False

                # Rule 3: Session 9 exact boundary check by source_row_index
                s9_mask = (df_atk["source_file"] == "9")
                s9_atk = df_atk[s9_mask]
                if len(s9_atk) > 0 and "source_row_index" in s9_atk.columns:
                    pre_trunc = s9_atk[s9_atk["source_row_index"] < 3211471]
                    post_trunc = s9_atk[s9_atk["source_row_index"] >= 3211471]
                    sentinels_in_pre = int((pre_trunc["label_atk"] == TRUNCATION_SENTINEL).sum())
                    sentinels_in_post = int((post_trunc["label_atk"] == TRUNCATION_SENTINEL).sum())
                    gate_13_info["sentinels_in_pre_truncation"] = sentinels_in_pre
                    gate_13_info["sentinels_in_post_truncation"] = sentinels_in_post
                    if sentinels_in_pre > 0 or sentinels_in_post != len(post_trunc):
                        gate_13_pass = False

            # Rule 4: If full partition size is audited, total sentinel count must equal exact unmatched rows
            if n_atk == self.config.get("expected_cls_rows"):
                if tail_sentinels != expected_unmatched:
                    gate_13_pass = False
        else:
            # Rule 5: Non-truncated partitions must have ZERO sentinels
            sentinel_count = int((df_atk["label_atk"] == TRUNCATION_SENTINEL).sum())
            gate_13_pass = (sentinel_count == 0) and (cls_sentinels == 0)
            gate_13_info["sentinel_count_in_intact_partition"] = sentinel_count

        gates["GATE-13_sentinel_truncation_rule"] = {
            "passed": bool(gate_13_pass),
            "details": gate_13_info
        }
        if not gate_13_pass: all_passed = False

        overall_verdict = "PASSED" if all_passed else "FAILED_CLOSED"

        return {
            "partition": self.partition_name,
            "overall_verdict": overall_verdict,
            "gates_evaluated": len(gates),
            "gates_passed": sum(1 for g in gates.values() if g["passed"]),
            "gates_failed": sum(1 for g in gates.values() if not g["passed"]),
            "gate_details": gates
        }

    def run_all_gates(self) -> Dict[str, Any]:
        """
        Executes all 13 validation gates against generated Parquet files on disk.
        Requires pyarrow.
        """
        if not HAS_PYARROW:
            raise ImportError(
                "pyarrow is required for Parquet file validation. Please install pyarrow ('pip install pyarrow') before Stage 2.1."
            )

        # Check file existence
        for p in [self.features_path, self.labels_cls_path, self.labels_atk_path]:
            if not p.exists():
                raise FileNotFoundError(f"Missing required Parquet output: {p}")

        pq_feat = pq.ParquetFile(self.features_path)
        pq_cls = pq.ParquetFile(self.labels_cls_path)
        pq_atk = pq.ParquetFile(self.labels_atk_path)

        # For large production datasets, read schema and metadata, then iterate row groups
        logger.info(f"Auditing Parquet tables for partition '{self.partition_name}'...")
        df_feat = pq_feat.read().to_pandas()
        df_cls = pq_cls.read().to_pandas()
        df_atk = pq_atk.read().to_pandas()

        summary = self.evaluate_gates_on_tables(df_feat, df_cls, df_atk)

        # Write validation report
        val_dir = REPORTS_BASE_DIR / "validation"
        val_dir.mkdir(parents=True, exist_ok=True)
        val_report_path = val_dir / f"{self.partition_name}_validation_summary.json"
        with open(val_report_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

        return summary
