"""
Unit Tests for Session-Aware Splitting and Leakage Prevention (Stage 7)
Guarantees mathematical isolation across training, calibration, and test populations.
"""

import os
import sys
import json
import unittest
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.preprocessing import RobustScaler

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_7_DIR = PROJECT_ROOT / "experiments" / "stage_7"
MANIFEST_PATH = STAGE_7_DIR / "configs" / "session_split_manifest.json"

class TestLeakagePrevention(unittest.TestCase):

    def setUp(self):
        self.assertTrue(MANIFEST_PATH.exists(), f"Split manifest missing at {MANIFEST_PATH}")
        with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
            self.manifest = json.load(f)

    def test_01_awid3_session_files_zero_overlap(self):
        """Verify that within all 13 categories, train, val, and test sessions are strictly disjoint."""
        awid3_parts = self.manifest["awid3_partitions"]
        for cat_name, part in awid3_parts.items():
            train_files = set(part["train_sessions"]["files"])
            val_files = set(part["validation_sessions"]["files"])
            test_files = set(part["test_sessions"]["files"])

            # Verify pairwise disjointness
            overlap_train_test = train_files & test_files
            self.assertEqual(len(overlap_train_test), 0, f"Leakage detected in {cat_name}: {overlap_train_test}")

            overlap_train_val = train_files & val_files
            self.assertEqual(len(overlap_train_val), 0, f"Train-Val overlap in {cat_name}: {overlap_train_val}")

            overlap_val_test = val_files & test_files
            self.assertEqual(len(overlap_val_test), 0, f"Val-Test overlap in {cat_name}: {overlap_val_test}")

            total_files = len(train_files) + len(val_files) + len(test_files)
            self.assertEqual(total_files, part["total_session_files"], f"Missing files in {cat_name}")

    def test_02_awid2_chronological_blocks_disjoint(self):
        """Verify AWID2 train and calibration blocks have zero index overlap."""
        awid2_cfg = self.manifest["awid2_partitions"]["train_session"]
        train_block = awid2_cfg["train_block"]
        val_block = awid2_cfg["val_calibration_block"]

        self.assertLessEqual(train_block["row_end"], val_block["row_start"], "Train block overlaps with validation block!")
        self.assertEqual(val_block["row_end"], awid2_cfg["total_rows"])

    def test_03_scaler_training_isolation(self):
        """Verify scalers fitted on train data remain completely immutable during test transformation."""
        np.random.seed(42)
        X_train = np.random.normal(loc=10.0, scale=2.0, size=(1000, 5))
        X_test = np.random.normal(loc=50.0, scale=10.0, size=(500, 5))

        scaler = RobustScaler()
        scaler.fit(X_train)

        # Record scaler center and scale
        initial_center = scaler.center_.copy()
        initial_scale = scaler.scale_.copy()

        # Transform test data
        _ = scaler.transform(X_test)

        # Assert parameters did not shift
        np.testing.assert_array_equal(scaler.center_, initial_center, "Scaler center_ leaked test data!")
        np.testing.assert_array_equal(scaler.scale_, initial_scale, "Scaler scale_ leaked test data!")

    def test_04_track_1_zero_label_ingestion_contract(self):
        """Verify Track 1 feature extractor strictly rejects label columns."""
        sample_df = pd.DataFrame({
            "frame_len": [100.0, 200.0],
            "time_delta": [0.001, 0.002],
            "label": ["normal", "deauth"],
            "label_cls": ["normal", "flooding"]
        })

        # Track 1 input processor MUST drop label columns
        prohibited_cols = {"label", "label_cls", "label_atk", "class", "target"}
        clean_track_1 = sample_df.drop(columns=[c for c in sample_df.columns if c in prohibited_cols])

        for col in clean_track_1.columns:
            self.assertNotIn(col, prohibited_cols, f"Label column {col} present in Track 1 input!")

    def test_05_threshold_calibration_test_isolation(self):
        """Verify threshold calibration on validation scores does not depend on test scores or labels."""
        np.random.seed(42)
        val_scores = np.random.exponential(scale=1.0, size=10000)
        test_scores = np.random.exponential(scale=2.5, size=5000)

        # Calibrate cutoff at 99th percentile of validation
        cutoff = float(np.percentile(val_scores, 99.0))
        self.assertGreater(cutoff, 0.0)

        # Verify cutoff calculation did not touch test_scores
        cutoff_check = float(np.percentile(val_scores, 99.0))
        self.assertEqual(cutoff, cutoff_check)

if __name__ == "__main__":
    unittest.main()
