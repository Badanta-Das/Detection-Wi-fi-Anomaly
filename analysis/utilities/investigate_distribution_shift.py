"""
Phase 3.1: Distribution Shift and False Positive Investigation
Analyzes statistical distribution shifts between Train Normal, Val Normal, and Test Normal.
Computes KS-divergence for all 49 features and evaluates per-capture False Positive Rates.
"""

import os
import sys
import json
import time
import numpy as np
import pandas as pd
from scipy.stats import ks_2samp

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.data.dataset_loader import AWID3DatasetLoader
from src.data.split_manager import AWID3SplitManager
from src.features.preprocessor import WiFiFeaturePreprocessor
from src.models.iforest_model import WiFiIsolationForest

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"
REPORTS_DIR = r"d:\Study\Unsupervised Learning\Project anti 2\reports\phase3"
MODELS_DIR = r"d:\Study\Unsupervised Learning\Project anti 2\models"

def main():
    print("=" * 85)
    print("PHASE 3.1: CAPTURE DISTRIBUTION & FALSE POSITIVE INVESTIGATION")
    print("=" * 85)

    loader = AWID3DatasetLoader(PROCESSED_ROOT)
    split_mgr = AWID3SplitManager(PROCESSED_ROOT)
    splits = split_mgr.get_standard_baseline_splits()

    # Load baseline model
    model_path = os.path.join(MODELS_DIR, "iforest_baseline.joblib")
    iforest = WiFiIsolationForest.load(model_path)
    thresh = iforest.threshold
    print(f"[✓] Loaded baseline Isolation Forest model (calibrated threshold = {thresh:.6f})")

    # 1. Load Training and Validation Normal Sets
    print("\n[*] Loading Training Normal data (250k)...")
    X_train_df, y_train, _ = loader.load_splits_collection(splits["train"])
    
    print("[*] Loading Validation Normal data (250k)...")
    X_val_df, y_val, _ = loader.load_splits_collection(splits["validation"])

    # Fit preprocessor on training data
    preprocessor = WiFiFeaturePreprocessor(scaling_method="robust")
    preprocessor.fit(X_train_df)

    # 2. Load Test Splits Independently to evaluate Per-Capture False Positive Rates
    print("\n[*] Evaluating each of the 13 Test splits independently...")
    per_file_fpr = {}
    test_normal_dfs = []
    test_attack_dfs = []

    print(f"{'Category':<22} | {'Split':<22} | {'Total':>8} | {'Normal':>8} | {'FP Count':>8} | {'File FPR':>10} | {'Attack':>8} | {'TP Count':>8} | {'File Recall':>11}")
    print("-" * 125)

    for cat, base in splits["test"]:
        X_file, y_file = loader.load_single_split(cat, base)
        X_file_scaled = preprocessor.transform(X_file)
        scores_file = iforest.score_samples(X_file_scaled)
        preds_file = (scores_file >= thresh).astype(int)

        normal_mask = (y_file == 'Normal').values
        attack_mask = (y_file != 'Normal') & (y_file != 'Unlabelled').values

        n_norm = int(normal_mask.sum())
        n_att = int(attack_mask.sum())

        fp = int((preds_file[normal_mask] == 1).sum()) if n_norm > 0 else 0
        tp = int((preds_file[attack_mask] == 1).sum()) if n_att > 0 else 0

        fpr = fp / n_norm if n_norm > 0 else 0.0
        recall = tp / n_att if n_att > 0 else 0.0

        per_file_fpr[f"{cat}/{base}"] = {
            "category": cat,
            "split": base,
            "total_packets": len(X_file),
            "normal_packets": n_norm,
            "false_positives": fp,
            "false_positive_rate": round(fpr, 4),
            "attack_packets": n_att,
            "true_positives": tp,
            "recall": round(recall, 4),
            "mean_normal_score": round(float(scores_file[normal_mask].mean()), 4) if n_norm > 0 else 0.0,
            "mean_attack_score": round(float(scores_file[attack_mask].mean()), 4) if n_att > 0 else 0.0
        }

        print(f"{cat:<22} | {base:<22} | {len(X_file):>8,} | {n_norm:>8,} | {fp:>8,} | {fpr*100:>9.2f}% | {n_att:>8,} | {tp:>8,} | {recall*100:>10.2f}%")

        # Collect normal rows for overall distribution comparison
        if n_norm > 0:
            test_normal_dfs.append(X_file[normal_mask])
        if n_att > 0:
            test_attack_dfs.append(X_file[attack_mask])

    X_test_normal_df = pd.concat(test_normal_dfs, ignore_index=True)
    X_test_attack_df = pd.concat(test_attack_dfs, ignore_index=True)

    print(f"\nTotal Test Normal Packets: {len(X_test_normal_df):,}")
    print(f"Total Test Attack Packets: {len(X_test_attack_df):,}")

    # 3. Comprehensive Feature-by-Feature Distribution Drift Analysis
    print("\n[*] Computing Kolmogorov-Smirnov (KS) divergence across all 49 features...")
    ks_results = []

    for col in X_train_df.columns:
        train_vals = X_train_df[col].values
        val_vals = X_val_df[col].values
        test_norm_vals = X_test_normal_df[col].values

        # KS between Train Normal and Validation Normal
        ks_val, p_val = ks_2samp(train_vals, val_vals)

        # KS between Train Normal and Test Normal
        ks_test, p_test = ks_2samp(train_vals, test_norm_vals)

        # Basic summary stats
        ks_results.append({
            "feature": col,
            "ks_train_vs_val": round(float(ks_val), 4),
            "ks_train_vs_test_norm": round(float(ks_test), 4),
            "train_norm_mean": round(float(train_vals.mean()), 4),
            "val_norm_mean": round(float(val_vals.mean()), 4),
            "test_norm_mean": round(float(test_norm_vals.mean()), 4),
            "train_norm_std": round(float(train_vals.std()), 4),
            "test_norm_std": round(float(test_norm_vals.std()), 4),
            "train_norm_p99": round(float(np.percentile(train_vals, 99)), 4),
            "test_norm_p99": round(float(np.percentile(test_norm_vals, 99)), 4)
        })

    df_ks = pd.DataFrame(ks_results).sort_values(by="ks_train_vs_test_norm", ascending=False)

    print("\nTop 15 Features with Highest Distribution Drift (Train Normal vs Test Normal):")
    print(f"{'Feature Name':<30} | {'KS (Train vs Test)':<20} | {'KS (Train vs Val)':<18} | {'Train Mean':>12} | {'Test Norm Mean':>15}")
    print("-" * 105)
    for _, row in df_ks.head(15).iterrows():
        print(f"{row['feature']:<30} | {row['ks_train_vs_test_norm']:<20.4f} | {row['ks_train_vs_val']:<18.4f} | {row['train_norm_mean']:>12.4f} | {row['test_norm_mean']:>15.4f}")

    # Bottom 10 Features (Least Drift)
    print("\nBottom 10 Features with Lowest Distribution Drift:")
    for _, row in df_ks.tail(10).iterrows():
        print(f"{row['feature']:<30} | {row['ks_train_vs_test_norm']:<20.4f} | {row['ks_train_vs_val']:<18.4f} | {row['train_norm_mean']:>12.4f} | {row['test_norm_mean']:>15.4f}")

    # Save detailed drift report
    drift_output = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "per_file_fpr": per_file_fpr,
        "feature_drift_rankings": ks_results
    }
    with open(os.path.join(REPORTS_DIR, "phase3_1_distribution_drift.json"), "w", encoding="utf-8") as f:
        json.dump(drift_output, f, indent=2)

    print(f"\n[✓] Saved distribution drift analysis to: {os.path.join(REPORTS_DIR, 'phase3_1_distribution_drift.json')}")

if __name__ == "__main__":
    main()
