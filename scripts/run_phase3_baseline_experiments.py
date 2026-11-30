"""
Master Script: Phase 3.0 Baseline Unsupervised Anomaly Detection Experiments
Trains Isolation Forest (primary) and Local Outlier Factor (comparison) on pure normal traffic,
calibrates decision thresholds on separate normal validation captures,
and evaluates performance across all 13 AWID3 attack categories.
"""

import os
import sys
import time
import json
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.data.dataset_loader import AWID3DatasetLoader
from src.data.split_manager import AWID3SplitManager
from src.features.preprocessor import WiFiFeaturePreprocessor
from src.models.iforest_model import WiFiIsolationForest
from src.models.lof_model import WiFiLocalOutlierFactor
from src.evaluation.metrics import WiFiAnomalyEvaluator

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"
REPORTS_DIR = r"d:\Study\Unsupervised Learning\Project anti 2\reports\phase3"
MODELS_DIR = r"d:\Study\Unsupervised Learning\Project anti 2\models"


def main():
    print("=" * 85)
    print("PHASE 3.0: UNSUPERVISED MODELING PREPARATION & BASELINE EXPERIMENTS")
    print("=" * 85)
    os.makedirs(REPORTS_DIR, exist_ok=True)
    os.makedirs(MODELS_DIR, exist_ok=True)

    loader = AWID3DatasetLoader(PROCESSED_ROOT)
    split_mgr = AWID3SplitManager(PROCESSED_ROOT)
    splits = split_mgr.get_standard_baseline_splits()

    # Save split manifest
    manifest_path = os.path.join(REPORTS_DIR, "split_manifest.json")
    split_mgr.export_split_manifest(manifest_path, splits)
    print(f"[✓] Saved split manifest to: {manifest_path}")

    # =========================================================================
    # 1. LOAD TRAINING DATA (PURE NORMAL ONLY)
    # =========================================================================
    print("\n[*] Loading Training Set (Pure Normal captures)...")
    t0 = time.time()
    X_train_df, y_train_labels, meta_train = loader.load_splits_collection(splits["train"])
    print(f"[✓] Loaded Training Set: {X_train_df.shape[0]:,} rows, {X_train_df.shape[1]} features in {time.time()-t0:.2f}s")
    
    # Verify pure normal
    unique_train_labels = y_train_labels.unique().tolist()
    print(f"    Unique labels in Training: {unique_train_labels}")
    assert unique_train_labels == ["Normal"], f"Training data must contain only 'Normal', got {unique_train_labels}"

    # =========================================================================
    # 2. FEATURE PREPROCESSING & DISTRIBUTION AUDIT (STEP 4)
    # =========================================================================
    print("\n[*] Performing Feature Distribution & Correlation Audit on Training Set...")
    preprocessor = WiFiFeaturePreprocessor(scaling_method="robust")
    preprocessor.fit(X_train_df)
    
    audit_path = os.path.join(REPORTS_DIR, "feature_preprocessing_audit.json")
    preprocessor.export_config(audit_path)
    print(f"[✓] Feature audit completed and exported to: {audit_path}")
    print(f"    - Constant features in normal traffic ({len(preprocessor.constant_features)}): {preprocessor.constant_features}")
    print(f"    - Near-constant features ({len(preprocessor.near_constant_features)}): {preprocessor.near_constant_features}")
    print(f"    - High correlation pairs (|r| >= 0.95): {len(preprocessor.high_correlation_pairs)} pairs")

    print("\n[*] Transforming Training data with RobustScaler...")
    X_train_scaled = preprocessor.transform(X_train_df)

    # =========================================================================
    # 3. LOAD VALIDATION DATA (PURE NORMAL ONLY)
    # =========================================================================
    print("\n[*] Loading Validation Set (Separate Normal captures)...")
    t0 = time.time()
    X_val_df, y_val_labels, meta_val = loader.load_splits_collection(splits["validation"])
    print(f"[✓] Loaded Validation Set: {X_val_df.shape[0]:,} rows, {X_val_df.shape[1]} features in {time.time()-t0:.2f}s")
    unique_val_labels = y_val_labels.unique().tolist()
    print(f"    Unique labels in Validation: {unique_val_labels}")
    assert unique_val_labels == ["Normal"], f"Validation data must contain only 'Normal', got {unique_val_labels}"

    X_val_scaled = preprocessor.transform(X_val_df)

    # =========================================================================
    # 4. PRIMARY EXPERIMENT: ISOLATION FOREST
    # =========================================================================
    print("\n" + "=" * 85)
    print("TRAINING PRIMARY MODEL: ISOLATION FOREST")
    print("=" * 85)
    iforest = WiFiIsolationForest(
        n_estimators=150,
        max_samples=256,
        contamination=0.01,
        random_state=42,
        n_jobs=-1
    )
    t_if_train = time.time()
    print("[*] Fitting Isolation Forest on 249,997 normal training frames...")
    iforest.fit(X_train_scaled)
    t_if_elapsed = time.time() - t_if_train
    print(f"[✓] Isolation Forest fitted in {t_if_elapsed:.2f} seconds.")

    # Calibrate decision threshold on validation set (target FPR = 0.01 / 1%)
    print("[*] Calibrating decision threshold on Validation set (target normal false alarm rate = 1%)...")
    thresh_if = iforest.calibrate_threshold_on_validation(X_val_scaled, target_false_positive_rate=0.01)
    print(f"[✓] Calibrated Isolation Forest Decision Threshold: {thresh_if:.6f}")

    if_model_path = os.path.join(MODELS_DIR, "iforest_baseline.joblib")
    iforest.save(if_model_path)
    print(f"[✓] Saved fitted model to: {if_model_path}")

    # =========================================================================
    # 5. COMPARISON EXPERIMENT: LOCAL OUTLIER FACTOR (LOF)
    # =========================================================================
    print("\n" + "=" * 85)
    print("TRAINING COMPARISON MODEL: LOCAL OUTLIER FACTOR (LOF)")
    print("=" * 85)
    # For LOF, evaluate computational requirement: sample 15,000 normal packets
    N_LOF = 15000
    print(f"[*] Subsampling {N_LOF:,} normal training packets for LOF (O(N^2) complexity control)...")
    np.random.seed(42)
    lof_indices = np.random.choice(len(X_train_scaled), size=N_LOF, replace=False)
    X_train_lof = X_train_scaled[lof_indices]

    lof = WiFiLocalOutlierFactor(
        n_neighbors=20,
        contamination=0.01,
        metric="euclidean",
        n_jobs=-1
    )
    t_lof_train = time.time()
    print(f"[*] Fitting LOF on {N_LOF:,} samples...")
    lof.fit(X_train_lof)
    t_lof_elapsed = time.time() - t_lof_train
    print(f"[✓] LOF fitted in {t_lof_elapsed:.2f} seconds.")

    # Calibrate LOF threshold on validation sample
    val_lof_indices = np.random.choice(len(X_val_scaled), size=10000, replace=False)
    X_val_lof = X_val_scaled[val_lof_indices]
    print("[*] Calibrating LOF decision threshold on Validation sample (target FPR = 1%)...")
    thresh_lof = lof.calibrate_threshold_on_validation(X_val_lof, target_false_positive_rate=0.01)
    print(f"[✓] Calibrated LOF Decision Threshold: {thresh_lof:.6f}")

    lof_model_path = os.path.join(MODELS_DIR, "lof_baseline.joblib")
    lof.save(lof_model_path)
    print(f"[✓] Saved LOF model to: {lof_model_path}")

    # =========================================================================
    # 6. EVALUATION ON TEST SET ACROSS ALL 13 ATTACK CATEGORIES
    # =========================================================================
    print("\n" + "=" * 85)
    print("EVALUATING ON TEST SET (650,000 PACKETS ACROSS 13 CATEGORIES)")
    print("=" * 85)

    print("[*] Loading Test Set splits...")
    t_test_load = time.time()
    X_test_df, y_test_labels, meta_test = loader.load_splits_collection(splits["test"])
    print(f"[✓] Loaded Test Set: {X_test_df.shape[0]:,} rows in {time.time()-t_test_load:.2f}s")
    
    test_label_counts = y_test_labels.value_counts().to_dict()
    print("\nTest Set Ground Truth Composition:")
    for lbl, count in sorted(test_label_counts.items(), key=lambda x: -x[1]):
        print(f"  - {lbl:<22}: {count:>8,} frames ({count/len(y_test_labels)*100:>5.2f}%)")

    print("\n[*] Scaling Test features with fitted preprocessor...")
    X_test_scaled = preprocessor.transform(X_test_df)

    # 6.1 Evaluate Isolation Forest
    print("\n[*] Running Isolation Forest inference on 650,000 test packets...")
    t_if_inf = time.time()
    if_scores = iforest.score_samples(X_test_scaled)
    if_preds = iforest.predict(X_test_scaled, threshold=thresh_if)
    t_if_inf_elapsed = time.time() - t_if_inf
    print(f"[✓] Isolation Forest inference completed in {t_if_inf_elapsed:.2f}s ({len(X_test_scaled)/t_if_inf_elapsed:,.0f} pkts/s)")

    if_eval = WiFiAnomalyEvaluator.evaluate(
        y_true_labels=y_test_labels,
        anomaly_scores=if_scores,
        binary_predictions=if_preds,
        threshold=thresh_if,
        model_name="Isolation Forest (Baseline)"
    )

    if_eval["execution_timings"] = {
        "train_seconds": round(t_if_elapsed, 2),
        "inference_seconds": round(t_if_inf_elapsed, 2),
        "inference_pkts_per_sec": round(len(X_test_scaled) / t_if_inf_elapsed, 1)
    }

    if_results_path = os.path.join(REPORTS_DIR, "iforest_evaluation_results.json")
    with open(if_results_path, "w", encoding="utf-8") as f:
        json.dump(if_eval, f, indent=2)
    print(f"[✓] Saved Isolation Forest results to: {if_results_path}")

    # 6.2 Evaluate LOF (Chunked Inference to manage memory)
    print("\n[*] Running Local Outlier Factor (LOF) inference on test packets (in chunks of 50k)...")
    t_lof_inf = time.time()
    chunk_size = 50000
    lof_scores_list = []
    
    for start_idx in range(0, len(X_test_scaled), chunk_size):
        end_idx = min(start_idx + chunk_size, len(X_test_scaled))
        chunk_scaled = X_test_scaled[start_idx:end_idx]
        s_chunk = lof.score_samples(chunk_scaled)
        lof_scores_list.append(s_chunk)
        print(f"    Processed LOF chunk [{start_idx:,} to {end_idx:,}] ({end_idx/len(X_test_scaled)*100:.1f}%)")

    lof_scores = np.concatenate(lof_scores_list)
    lof_preds = (lof_scores >= thresh_lof).astype(int)
    t_lof_inf_elapsed = time.time() - t_lof_inf
    print(f"[✓] LOF inference completed in {t_lof_inf_elapsed:.2f}s ({len(X_test_scaled)/t_lof_inf_elapsed:,.0f} pkts/s)")

    lof_eval = WiFiAnomalyEvaluator.evaluate(
        y_true_labels=y_test_labels,
        anomaly_scores=lof_scores,
        binary_predictions=lof_preds,
        threshold=thresh_lof,
        model_name="Local Outlier Factor (Baseline)"
    )

    lof_eval["execution_timings"] = {
        "train_seconds": round(t_lof_elapsed, 2),
        "inference_seconds": round(t_lof_inf_elapsed, 2),
        "inference_pkts_per_sec": round(len(X_test_scaled) / t_lof_inf_elapsed, 1)
    }

    lof_results_path = os.path.join(REPORTS_DIR, "lof_evaluation_results.json")
    with open(lof_results_path, "w", encoding="utf-8") as f:
        json.dump(lof_eval, f, indent=2)
    print(f"[✓] Saved LOF results to: {lof_results_path}")

    # =========================================================================
    # 7. SUMMARY COMPARISON & REPORT GENERATION
    # =========================================================================
    print("\n" + "=" * 85)
    print("BASELINE MODEL COMPARISON SUMMARY")
    print("=" * 85)
    print(f"{'Metric':<26} | {'Isolation Forest':<20} | {'Local Outlier Factor':<20}")
    print("-" * 72)
    m_if = if_eval["metrics"]
    m_lof = lof_eval["metrics"]
    for k in ["precision", "recall", "f1_score", "false_positive_rate", "specificity", "roc_auc", "pr_auc"]:
        print(f"{k.replace('_', ' ').title():<26} | {m_if[k]:<20.4f} | {m_lof[k]:<20.4f}")

    print("\nPer-Attack Family Recall Comparison:")
    print(f"{'Attack Family':<22} | {'Total Packets':>13} | {'IF Recall':>12} | {'LOF Recall':>12}")
    print("-" * 65)
    for att in sorted(if_eval["per_attack_metrics"].keys()):
        att_stat_if = if_eval["per_attack_metrics"][att]
        att_stat_lof = lof_eval["per_attack_metrics"].get(att, {"recall": 0.0})
        print(f"{att:<22} | {att_stat_if['total_packets']:>13,} | {att_stat_if['recall']*100:>11.2f}% | {att_stat_lof['recall']*100:>11.2f}%")

    print("\n[✓] Baseline Experiment Execution Completed Successfully!")


if __name__ == "__main__":
    main()
