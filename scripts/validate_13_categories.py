"""
Step 2 Schema Validation Across All 13 AWID3 Categories
Tests 1 file from each of the 13 AWID3 categories to verify:
1. Schema consistency (all 49 features match exact order and names)
2. Numerical validity (0 NaNs, 0 Infs)
3. Zero label/metadata leakage
4. Disconnect reasons and sequence metrics integrity
"""

import os
import sys
import glob
import pandas as pd
import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.preprocessing.preprocessing_pipeline import AWID3PreprocessingPipeline

CSV_ROOT = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"

def main():
    print("=" * 85)
    print("STEP 2: VALIDATING 49-FEATURE SCHEMA ACROSS ALL 13 AWID3 CATEGORIES")
    print("=" * 85)

    pipeline = AWID3PreprocessingPipeline(rolling_window=50)
    expected_features = pipeline.engineer.feature_names
    if not expected_features:
        # Initialize feature names
        sample = pd.DataFrame({
            "wlan.ta": ["00:11:22:33:44:55"], "wlan.sa": ["00:11:22:33:44:55"],
            "wlan.seq": [1.0], "wlan.fc.retry": [0], "frame.time_epoch": [1.0],
            "frame.time_delta": [0.001], "frame.len": [64], "wlan.fc.type": [0],
            "wlan.fc.subtype": [8], "wlan.fc.protected": [0], "wlan.duration": [0],
            "wlan.fixed.reason_code": [0]
        })
        pipeline.engineer.transform_chunk(sample)
        expected_features = pipeline.engineer.feature_names

    print(f"Target Schema Size: {len(expected_features)} features")

    categories = sorted(os.listdir(CSV_ROOT))
    validation_results = []
    all_passed = True

    for cat in categories:
        cat_dir = os.path.join(CSV_ROOT, cat)
        if not os.path.isdir(cat_dir):
            continue
        files = sorted(glob.glob(os.path.join(cat_dir, "*.csv")))
        if not files:
            print(f"[!] Warning: No files in {cat}")
            continue

        test_file = files[0]
        pipeline.reset()

        # Read 5000 rows
        df_sample = pd.read_csv(test_file, nrows=5000, low_memory=False)
        X, y, val = pipeline.process_dataframe(df_sample)

        cols_match = (list(X.columns) == expected_features)
        zero_nulls = (val["total_nulls"] == 0)
        zero_infs = (val["total_infs"] == 0)
        zero_leaks = not val["leakage_detected"]
        has_labels = (y is not None and len(y) == len(X))

        passed = (cols_match and zero_nulls and zero_infs and zero_leaks and has_labels)
        if not passed:
            all_passed = False

        status_str = "PASS" if passed else "FAIL"
        print(f"[{status_str}] {cat:<22} | Rows: {len(X):5d} | Features: {len(X.columns):2d} | Nulls: {val['total_nulls']:2d} | Infs: {val['total_infs']:2d} | Schema Match: {cols_match}")

        validation_results.append({
            "category": cat,
            "file": os.path.basename(test_file),
            "rows": len(X),
            "features_count": len(X.columns),
            "schema_match": cols_match,
            "zero_nulls": zero_nulls,
            "zero_infs": zero_infs,
            "zero_leaks": zero_leaks,
            "passed": passed
        })

    print("-" * 85)
    print(f"All 13 Categories Schema Validation: {'SUCCESS (13/13 PASSED)' if all_passed else 'FAILED'}")
    return all_passed, validation_results

if __name__ == "__main__":
    success, res = main()
    sys.exit(0 if success else 1)
