"""
Unit Tests for Cross-Dataset Feature Compatibility and Alignment (Stage 7)
Uses standard library unittest for seamless execution in the project environment.
"""

import os
import sys
import json
import unittest
from pathlib import Path
import pyarrow.parquet as pq
import pandas as pd
import joblib

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_7_DIR = PROJECT_ROOT / "experiments" / "stage_7"
SCHEMA_DIR = STAGE_7_DIR / "schemas"
AWID2_PARQUET_PATH = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\awid2_filtered\reduced_train\features.parquet")
AWID3_SAMPLE_PATH = PROJECT_ROOT / "data" / "processed" / "1.Deauth" / "Deauth_0_features.csv.gz"
STAGE_5_MODEL_DIR = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k\models")

class TestCrossDatasetFeatureCompatibility(unittest.TestCase):

    def setUp(self):
        self.common_schema_path = SCHEMA_DIR / "common_feature_schema.json"
        self.awid2_schema_path = SCHEMA_DIR / "awid2_schema.json"
        self.awid3_schema_path = SCHEMA_DIR / "awid3_schema.json"

    def test_01_schema_files_exist_and_are_valid_json(self):
        """Verify all three schema files exist and are valid JSON."""
        for path in [self.common_schema_path, self.awid2_schema_path, self.awid3_schema_path]:
            self.assertTrue(path.exists(), f"Schema file missing: {path}")
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                self.assertIsInstance(data, dict, f"Schema at {path} should be a dictionary")

    def test_02_common_feature_schema_specification(self):
        """Verify the common schema contains exactly 45 features with proper classifications."""
        with open(self.common_schema_path, "r", encoding="utf-8") as f:
            schema = json.load(f)
        
        self.assertEqual(schema["feature_count"], 45)
        retained = schema["retained_feature_list"]
        self.assertEqual(len(retained), 45)
        self.assertEqual(len(schema["features"]), 45)

        # Check category mappings
        cats = schema["category_breakdown"]
        self.assertIn("Category A (Directly Compatible)", cats)
        self.assertIn("Category B (Compatible with Transformation)", cats)
        self.assertIn("Category C (Dataset-Specific Pruned)", cats)
        self.assertIn("Category D (Incompatible - Excluded)", cats)

        # Ensure no overlap between retained and pruned
        pruned = cats["Category C (Dataset-Specific Pruned)"]
        for p in pruned:
            self.assertNotIn(p, retained, f"Pruned collinear feature {p} must not be in retained common features")

    def test_03_awid2_parquet_contains_all_common_features(self):
        """Verify AWID2 features.parquet matches the 45 common feature schema."""
        self.assertTrue(AWID2_PARQUET_PATH.exists(), f"AWID2 parquet missing at {AWID2_PARQUET_PATH}")
        with open(self.common_schema_path, "r", encoding="utf-8") as f:
            common_schema = json.load(f)
        common_features = set(common_schema["retained_feature_list"])

        pf = pq.ParquetFile(AWID2_PARQUET_PATH)
        awid2_cols = set(pf.schema_arrow.names)

        # Check all 45 features are in AWID2
        missing_in_awid2 = common_features - awid2_cols
        self.assertEqual(len(missing_in_awid2), 0, f"AWID2 missing common features: {missing_in_awid2}")

    def test_04_awid3_csv_contains_all_common_features(self):
        """Verify AWID3 features.csv.gz contains all 45 common features."""
        self.assertTrue(AWID3_SAMPLE_PATH.exists(), f"AWID3 sample file missing at {AWID3_SAMPLE_PATH}")
        with open(self.common_schema_path, "r", encoding="utf-8") as f:
            common_schema = json.load(f)
        common_features = set(common_schema["retained_feature_list"])

        df_awid3 = pd.read_csv(AWID3_SAMPLE_PATH, nrows=5)
        awid3_cols = set(df_awid3.columns)

        missing_in_awid3 = common_features - awid3_cols
        self.assertEqual(len(missing_in_awid3), 0, f"AWID3 missing common features: {missing_in_awid3}")

    def test_05_collinear_pruned_features_are_identified(self):
        """Verify the 4 collinear features are accurately tagged."""
        expected_pruned = {"has_disconnect_reason", "is_reason_code_7", "has_valid_seq", "time_10s_deauth_cnt"}
        with open(self.awid2_schema_path, "r", encoding="utf-8") as f:
            awid2_schema = json.load(f)
        pruned_awid2 = set(awid2_schema.get("collinear_pruned_features", []))
        self.assertEqual(expected_pruned, pruned_awid2)

    def test_06_sample_data_integrity_and_zero_nulls(self):
        """Verify zero null or NaN values in sample batches from both datasets."""
        with open(self.common_schema_path, "r", encoding="utf-8") as f:
            common_schema = json.load(f)
        common_features = common_schema["retained_feature_list"]

        # AWID2 row group 0 sample
        pf = pq.ParquetFile(AWID2_PARQUET_PATH)
        df_awid2 = pf.read_row_group(0, columns=common_features).to_pandas()
        null_counts_awid2 = df_awid2.isna().sum().sum()
        self.assertEqual(null_counts_awid2, 0, f"AWID2 sample contains {null_counts_awid2} null values")

        # AWID3 sample
        df_awid3 = pd.read_csv(AWID3_SAMPLE_PATH, nrows=500, usecols=common_features)
        null_counts_awid3 = df_awid3.isna().sum().sum()
        self.assertEqual(null_counts_awid3, 0, f"AWID3 sample contains {null_counts_awid3} null values")

    def test_07_stage_5_frozen_baseline_model_conformance(self):
        """Verify Stage 5 baseline models expect exactly the 45 common features."""
        if STAGE_5_MODEL_DIR.exists():
            iforest_path = STAGE_5_MODEL_DIR / "isolation_forest.joblib"
            pca_path = STAGE_5_MODEL_DIR / "pca_model.joblib"

            if iforest_path.exists():
                model_wrapper = joblib.load(iforest_path)
                n_feat = getattr(model_wrapper, 'model', model_wrapper).n_features_in_
                self.assertEqual(n_feat, 45, f"Stage 5 Isolation Forest expects {n_feat} features, expected 45")
            
            if pca_path.exists():
                pca_wrapper = joblib.load(pca_path)
                n_feat_pca = getattr(pca_wrapper, 'pca', pca_wrapper).n_features_in_
                self.assertEqual(n_feat_pca, 45, f"Stage 5 PCA expects {n_feat_pca} features, expected 45")

if __name__ == "__main__":
    unittest.main()
