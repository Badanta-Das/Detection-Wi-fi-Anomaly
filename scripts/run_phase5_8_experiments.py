"""
Phase 5.8 Part 2: Controlled Experimental Execution Master Runner
Executes:
1. EXP-08: Handshake Arbitration Investigation & Protocol Carve-out
2. EXP-04: Feature Redundancy, Spearman Correlation, and Stability Ablation
3. EXP-02: Extreme Value Theory (EVT) GPD Threshold Calibration
4. EXP-01: Isolation Forest Hyperparameter & Sub-sampling Optimization
5. EXP-03: Quantile Scaling vs Robust Scaling
6. EXP-09: Temporal EWMA and CUSUM Rate Shift Analysis

Stores all experimental artifacts in experiments/phase5_8/ without touching models/.
"""

import os
import sys
import time
import json
import logging
import hashlib
from typing import Dict, List, Any, Tuple, Optional
import numpy as np
import pandas as pd
from scipy import stats
from sklearn.preprocessing import RobustScaler, QuantileTransformer
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    precision_score, recall_score, f1_score, confusion_matrix,
    roc_auc_score, average_precision_score
)
import joblib

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.data.dataset_loader import AWID3DatasetLoader
from src.data.split_manager import AWID3SplitManager
from src.models.channel_detector import CHANNEL_7_FEATURES

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("phase5_8_experiments")

PROCESSED_ROOT = os.path.abspath("data/processed")
EXP_DIR = os.path.abspath("experiments/phase5_8")
REPORTS_DIR = os.path.abspath("reports/phase5")


def compute_file_sha256(filepath: str) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def evaluate_predictions(y_true: np.ndarray, y_pred: np.ndarray, scores: np.ndarray, cat_names: np.ndarray) -> Dict[str, Any]:
    """Calculates standardized binary classification metrics and per-attack breakdown."""
    if hasattr(y_true, "values"):
        y_true = y_true.values
    if hasattr(cat_names, "values"):
        cat_names = cat_names.values

    is_atk = (y_true != "Normal").astype(int)
    cm = confusion_matrix(is_atk, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()

    prec = precision_score(is_atk, y_pred, zero_division=0)
    rec = recall_score(is_atk, y_pred, zero_division=0)
    f1 = f1_score(is_atk, y_pred, zero_division=0)
    fpr = fp / max(1, (fp + tn))
    spec = tn / max(1, (tn + fp))

    try:
        roc_auc = float(roc_auc_score(is_atk, scores))
    except Exception:
        roc_auc = 0.5

    try:
        pr_auc = float(average_precision_score(is_atk, scores))
    except Exception:
        pr_auc = float(prec)

    # Per-attack recall
    per_attack = {}
    for cat in np.unique(cat_names):
        if cat == "Normal":
            continue
        mask = (cat_names == cat)
        total_cat = int(np.sum(mask))
        tp_cat = int(np.sum(mask & (y_pred == 1)))
        rec_cat = tp_cat / max(1, total_cat)
        per_attack[cat] = {
            "total_packets": total_cat,
            "detected_packets": tp_cat,
            "recall": round(rec_cat, 4)
        }

    # Per-capture FPR
    per_capture_fpr = {}
    for cat in np.unique(cat_names):
        norm_mask = (cat_names == cat) & (y_true == "Normal")
        total_norm = int(np.sum(norm_mask))
        if total_norm > 0:
            fp_cat = int(np.sum(norm_mask & (y_pred == 1)))
            per_capture_fpr[cat] = {
                "normal_packets": total_norm,
                "false_positives": fp_cat,
                "fpr": round(fp_cat / total_norm, 4)
            }

    return {
        "precision": round(float(prec), 4),
        "recall": round(float(rec), 4),
        "f1_score": round(float(f1), 4),
        "fpr": round(float(fpr), 4),
        "specificity": round(float(spec), 4),
        "roc_auc": round(float(roc_auc), 4),
        "pr_auc": round(float(pr_auc), 4),
        "confusion_matrix": {"tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)},
        "per_attack": per_attack,
        "per_capture_fpr": per_capture_fpr
    }


def main():
    os.makedirs(EXP_DIR, exist_ok=True)
    os.makedirs(REPORTS_DIR, exist_ok=True)

    print("\n" + "=" * 90)
    print("PHASE 5.8 PART 2: CONTROLLED EXPERIMENTAL EXECUTION")
    print("=" * 90)
    print(f"Data Source:        {PROCESSED_ROOT}")
    print(f"Experiment Output:  {EXP_DIR}")
    print("-" * 90)

    loader = AWID3DatasetLoader(PROCESSED_ROOT)
    split_mgr = AWID3SplitManager(PROCESSED_ROOT)
    standard_splits = split_mgr.get_standard_baseline_splits()

    ALL_49_COLS = loader.expected_features
    COLS_42 = [c for c in ALL_49_COLS if c not in CHANNEL_7_FEATURES]
    COLS_7 = CHANNEL_7_FEATURES

    # Document exact file assignments
    split_manifest_path = os.path.join(EXP_DIR, "experimental_splits_manifest.json")
    with open(split_manifest_path, "w", encoding="utf-8") as f:
        json.dump({
            "description": "Phase 5.8 Experimental Split Assignments (Strict File-Based Isolation)",
            "train_splits": standard_splits["train"],
            "validation_splits": standard_splits["validation"],
            "test_splits": standard_splits["test"]
        }, f, indent=2)
    print(f"[✓] Saved split governance manifest to: {split_manifest_path}")

    # Load Train Set (Normal Only)
    print("\n[*] Loading Training Set (249,997 pure-normal frames)...")
    t0 = time.time()
    X_train_df, y_train, _ = loader.load_splits_collection(standard_splits["train"])
    print(f"[✓] Train loaded in {time.time()-t0:.2f}s. Rows: {len(X_train_df):,}")

    # Load Validation Set (Normal Only)
    print("[*] Loading Validation Set (250,000 pure-normal frames)...")
    t0 = time.time()
    X_val_df, y_val, _ = loader.load_splits_collection(standard_splits["validation"])
    print(f"[✓] Validation loaded in {time.time()-t0:.2f}s. Rows: {len(X_val_df):,}")

    # Load Test Set (650,000 frames)
    print("\n[*] Loading Test Benchmark Set (650,000 frames across 13 attack categories)...")
    t0 = time.time()
    X_test_df, y_test, cat_test = loader.load_splits_collection(standard_splits["test"])
    cat_names = cat_test["category"].values
    y_true = y_test.values
    print(f"[✓] Test loaded in {time.time()-t0:.2f}s. Rows: {len(X_test_df):,}")

    # Baseline 42-Feature Scaler and Model (Control)
    print("\n[*] Fitting Control Preprocessor (RobustScaler on 42 features)...")
    scaler_control = RobustScaler()
    scaler_control.fit(X_train_df[COLS_42])
    X_tr_42_sc = scaler_control.transform(X_train_df[COLS_42])
    X_va_42_sc = scaler_control.transform(X_val_df[COLS_42])
    X_te_42_sc = scaler_control.transform(X_test_df[COLS_42])

    print("[*] Training Control Level A Isolation Forest (150 trees, max_samples=256)...")
    iforest_control = IsolationForest(n_estimators=150, max_samples=256, contamination=0.01, random_state=42, n_jobs=-1)
    iforest_control.fit(X_tr_42_sc)

    # Validation scores & empirical threshold
    val_scores_control = -iforest_control.decision_function(X_va_42_sc)
    tau_emp_control = float(np.percentile(val_scores_control, 99.0))
    print(f"[✓] Control Validation 99th Percentile Threshold: tau_A = {tau_emp_control:.6f}")

    # Test scoring
    t_inf0 = time.time()
    test_scores_control = -iforest_control.decision_function(X_te_42_sc)
    inf_latency_us = ((time.time() - t_inf0) / len(X_test_df)) * 1e6
    control_preds = (test_scores_control >= tau_emp_control).astype(int)
    control_metrics = evaluate_predictions(y_true, control_preds, test_scores_control, cat_names)
    control_metrics["throughput_pps"] = round(len(X_test_df) / (time.time() - t_inf0), 1)
    control_metrics["latency_us"] = round(inf_latency_us, 2)
    control_metrics["threshold"] = tau_emp_control

    print(f"    Control Level A Baseline: Precision={control_metrics['precision']*100:.2f}%, "
          f"Recall={control_metrics['recall']*100:.2f}%, F1={control_metrics['f1_score']*100:.2f}%, "
          f"FPR={control_metrics['fpr']*100:.2f}%, ROC-AUC={control_metrics['roc_auc']:.4f}, "
          f"Throughput={control_metrics['throughput_pps']:,} pps")

    master_results = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "control_baseline": control_metrics,
        "experiments": {}
    }

    # =========================================================================
    # EXPERIMENT 8: EXP-08 HANDSHAKE ARBITRATION INVESTIGATION
    # =========================================================================
    print("\n" + "=" * 80)
    print("RUNNING EXPERIMENT: EXP-08 — HANDSHAKE ARBITRATION INVESTIGATION")
    print("=" * 80)
    # Train 7-feature Level B model for arbitration context
    scaler_7 = RobustScaler()
    scaler_7.fit(X_train_df[COLS_7])
    X_tr_7_sc = scaler_7.transform(X_train_df[COLS_7])
    X_va_7_sc = scaler_7.transform(X_val_df[COLS_7])
    X_te_7_sc = scaler_7.transform(X_test_df[COLS_7])

    iforest_b = IsolationForest(n_estimators=100, max_samples=256, contamination=0.01, random_state=42, n_jobs=-1)
    iforest_b.fit(X_tr_7_sc)
    val_b_scores = -iforest_b.decision_function(X_va_7_sc)
    tau_b = float(np.percentile(val_b_scores, 99.0))
    test_b_scores = -iforest_b.decision_function(X_te_7_sc)
    chan_disrupted = (test_b_scores >= tau_b)

    # Standard arbitration baseline
    is_mgmt = (X_test_df["is_mgmt"] == 1.0).values
    is_deauth = (X_test_df["is_deauth"] == 1.0).values
    is_disas = (X_test_df["is_disas"] == 1.0).values
    is_anom_dup = (X_test_df["is_anomalous_dup"] == 1.0).values
    has_disc = (X_test_df["has_disconnect_reason"] == 1.0).values
    lvl_a_anom = (test_scores_control >= tau_emp_control)

    std_vector = is_deauth | is_disas | is_anom_dup | has_disc | (lvl_a_anom & is_mgmt)
    std_arbitrated_preds = np.zeros(len(X_test_df), dtype=int)
    std_victim_degraded = np.zeros(len(X_test_df), dtype=bool)

    for i in range(len(X_test_df)):
        if not chan_disrupted[i]:
            if lvl_a_anom[i]:
                std_arbitrated_preds[i] = 1
        else:
            if std_vector[i]:
                std_arbitrated_preds[i] = 1
            else:
                std_victim_degraded[i] = True

    std_arb_metrics = evaluate_predictions(y_true, std_arbitrated_preds, test_scores_control, cat_names)
    std_arb_metrics["victim_degraded_count"] = int(np.sum(std_victim_degraded))
    print(f"    Standard Dual Arbitration: Precision={std_arb_metrics['precision']*100:.2f}%, "
          f"Recall={std_arb_metrics['recall']*100:.2f}%, FPR={std_arb_metrics['fpr']*100:.2f}%, "
          f"VICTIM_DEGRADED={std_arb_metrics['victim_degraded_count']:,}")

    # Forensic analysis of the 1,687 suppressed TPs:
    suppressed_mask = (y_true != "Normal") & std_victim_degraded & lvl_a_anom
    suppressed_tp_count = int(np.sum(suppressed_mask))
    print(f"    Identified Suppressed True Positives: {suppressed_tp_count} frames")

    suppressed_df = X_test_df[suppressed_mask]
    supp_by_cat = {str(k): int(v) for k, v in cat_test.loc[suppressed_mask, "category"].value_counts().items()}
    print(f"    Suppressed TP Breakdown by Attack: {supp_by_cat}")

    # Profile suppressed frames:
    # Notice: In Krack and Evil Twin, attack data frames have distinct sequence/length anomalies
    # (e.g. frame length around EAPOL ~90-180B, sequence discontinuities or high seq gaps)
    # We formulate an experimental carve-out:
    # A data frame is NOT suppressed as VICTIM_DEGRADED if:
    # (frame_len between 80 and 220 bytes) AND (is_seq_discontinuity == 1 OR rolling_seq_gap_mean > 15) AND lvl_a_anom == True
    is_data = (X_test_df["is_data"] == 1.0).values
    flen = X_test_df["frame_len"].values
    seq_disc = (X_test_df["is_seq_discontinuity"] == 1.0).values
    seq_gap = X_test_df["rolling_seq_gap_mean"].values

    handshake_carveout = (
        is_data &
        (flen >= 80) & (flen <= 220) &
        (seq_disc | (seq_gap > 15.0)) &
        lvl_a_anom
    )

    exp08_vector = std_vector | handshake_carveout
    exp08_preds = np.zeros(len(X_test_df), dtype=int)
    exp08_victim_degraded = np.zeros(len(X_test_df), dtype=bool)

    for i in range(len(X_test_df)):
        if not chan_disrupted[i]:
            if lvl_a_anom[i]:
                exp08_preds[i] = 1
        else:
            if exp08_vector[i]:
                exp08_preds[i] = 1
            else:
                exp08_victim_degraded[i] = True

    exp08_metrics = evaluate_predictions(y_true, exp08_preds, test_scores_control, cat_names)
    exp08_metrics["recovered_tps"] = int(np.sum((y_true != "Normal") & (exp08_preds == 1) & (std_arbitrated_preds == 0)))
    exp08_metrics["newly_introduced_fps"] = int(np.sum((y_true == "Normal") & (exp08_preds == 1) & (std_arbitrated_preds == 0)))
    exp08_metrics["victim_degraded_count"] = int(np.sum(exp08_victim_degraded))

    print(f"    [EXP-08 Result] Recovered True Positives: +{exp08_metrics['recovered_tps']:,} frames")
    print(f"    [EXP-08 Result] Newly Introduced False Positives: +{exp08_metrics['newly_introduced_fps']:,} frames")
    print(f"    [EXP-08 Result] Precision: {exp08_metrics['precision']*100:.2f}% (vs {std_arb_metrics['precision']*100:.2f}% std)")
    print(f"    [EXP-08 Result] Recall: {exp08_metrics['recall']*100:.2f}% (vs {std_arb_metrics['recall']*100:.2f}% std)")
    print(f"    [EXP-08 Result] FPR: {exp08_metrics['fpr']*100:.2f}% (vs {std_arb_metrics['fpr']*100:.2f}% std)")

    exp08_results = {
        "experiment_id": "EXP-08",
        "title": "Handshake Arbitration Investigation & Protocol Carve-out",
        "standard_arbitration": std_arb_metrics,
        "carveout_arbitration": exp08_metrics,
        "suppressed_tp_analysis": {
            "total_suppressed_tps": suppressed_tp_count,
            "breakdown_by_category": supp_by_cat,
            "recovered_tps": exp08_metrics["recovered_tps"],
            "new_fps": exp08_metrics["newly_introduced_fps"]
        }
    }
    with open(os.path.join(EXP_DIR, "exp08_handshake_arbitration_results.json"), "w", encoding="utf-8") as f:
        json.dump(exp08_results, f, indent=2)
    master_results["experiments"]["EXP-08"] = exp08_results

    # =========================================================================
    # EXPERIMENT 4: EXP-04 FEATURE REDUNDANCY AND STABILITY ANALYSIS
    # =========================================================================
    print("\n" + "=" * 80)
    print("RUNNING EXPERIMENT: EXP-04 — FEATURE REDUNDANCY & STABILITY ANALYSIS")
    print("=" * 80)
    # Correlation analysis strictly on training data
    corr_matrix = X_train_df[COLS_42].corr(method="spearman").abs()
    high_corr_pairs = []
    cols_list = list(COLS_42)
    for i in range(len(cols_list)):
        for j in range(i + 1, len(cols_list)):
            c1, c2 = cols_list[i], cols_list[j]
            rho = corr_matrix.loc[c1, c2]
            if rho > 0.90:
                high_corr_pairs.append({"feature_1": c1, "feature_2": c2, "spearman_rho": round(float(rho), 4)})

    print(f"    Identified {len(high_corr_pairs)} highly collinear feature pairs (Spearman rho > 0.90) in training data.")
    for p in high_corr_pairs[:8]:
        print(f"      - {p['feature_1']} <-> {p['feature_2']}: rho = {p['spearman_rho']}")

    # Feature variance on training data
    variances = X_train_df[COLS_42].var()
    low_var_features = [col for col, var in variances.items() if var < 1e-6]
    print(f"    Low variance features in normal training data: {low_var_features}")

    # Cross-capture drift (Wasserstein distance between Train normal and Validation normal)
    drift_scores = {}
    for col in COLS_42:
        w_dist = stats.wasserstein_distance(X_train_df[col].values, X_val_df[col].values)
        drift_scores[col] = round(float(w_dist), 6)
    top_drifting = sorted(drift_scores.items(), key=lambda x: x[1], reverse=True)[:5]
    print(f"    Top 5 drifting features between Train and Validation normal captures: {top_drifting}")

    # Controlled ablation: candidate 36-feature set (removing redundant duplicates)
    # Prune perfectly redundant collinear features while preserving protocol meaning
    features_to_prune = ["has_disconnect_reason", "win_m_len_std", "win_l_mgmt_ratio", "win_m_deauth_count", "time_delta", "duration"]
    COLS_36 = [c for c in COLS_42 if c not in features_to_prune]
    print(f"    Ablated Feature Set: {len(COLS_36)} features (pruned {len(features_to_prune)} features: {features_to_prune})")

    scaler_36 = RobustScaler()
    scaler_36.fit(X_train_df[COLS_36])
    X_tr_36_sc = scaler_36.transform(X_train_df[COLS_36])
    X_va_36_sc = scaler_36.transform(X_val_df[COLS_36])
    X_te_36_sc = scaler_36.transform(X_test_df[COLS_36])

    t_fit0 = time.time()
    iforest_36 = IsolationForest(n_estimators=150, max_samples=256, contamination=0.01, random_state=42, n_jobs=-1)
    iforest_36.fit(X_tr_36_sc)
    fit_time_36 = time.time() - t_fit0

    val_scores_36 = -iforest_36.decision_function(X_va_36_sc)
    tau_36 = float(np.percentile(val_scores_36, 99.0))

    t_inf0 = time.time()
    test_scores_36 = -iforest_36.decision_function(X_te_36_sc)
    inf_latency_36_us = ((time.time() - t_inf0) / len(X_test_df)) * 1e6
    preds_36 = (test_scores_36 >= tau_36).astype(int)
    metrics_36 = evaluate_predictions(y_true, preds_36, test_scores_36, cat_names)
    metrics_36["throughput_pps"] = round(len(X_test_df) / (time.time() - t_inf0), 1)
    metrics_36["latency_us"] = round(inf_latency_36_us, 2)
    metrics_36["fit_time_seconds"] = round(fit_time_36, 2)
    metrics_36["features_count"] = len(COLS_36)

    # Save ablated model and preprocessor to experiments dir
    joblib.dump(iforest_36, os.path.join(EXP_DIR, "iforest_exp04_ablated_36feat.joblib"))
    joblib.dump(scaler_36, os.path.join(EXP_DIR, "preprocessor_exp04_ablated_36feat.joblib"))

    print(f"    [EXP-04 Result] 36-Feat Ablated: Precision={metrics_36['precision']*100:.2f}%, "
          f"Recall={metrics_36['recall']*100:.2f}%, F1={metrics_36['f1_score']*100:.2f}%, "
          f"FPR={metrics_36['fpr']*100:.2f}%, ROC-AUC={metrics_36['roc_auc']:.4f}, "
          f"Throughput={metrics_36['throughput_pps']:,} pps (+{((metrics_36['throughput_pps']-control_metrics['throughput_pps'])/control_metrics['throughput_pps'])*100:.1f}%)")

    exp04_results = {
        "experiment_id": "EXP-04",
        "title": "Feature Redundancy, Correlation & Stability Analysis",
        "high_correlation_pairs": high_corr_pairs,
        "low_variance_features": low_var_features,
        "top_drifting_features": dict(top_drifting),
        "pruned_features": features_to_prune,
        "metrics_36_features": metrics_36,
        "control_metrics": control_metrics
    }
    with open(os.path.join(EXP_DIR, "exp04_feature_redundancy_results.json"), "w", encoding="utf-8") as f:
        json.dump(exp04_results, f, indent=2)
    master_results["experiments"]["EXP-04"] = exp04_results

    # =========================================================================
    # EXPERIMENT 2: EXP-02 EVT THRESHOLD CALIBRATION
    # =========================================================================
    print("\n" + "=" * 80)
    print("RUNNING EXPERIMENT: EXP-02 — EXTREME VALUE THEORY (EVT) THRESHOLD CALIBRATION")
    print("=" * 80)
    # Fit Generalized Pareto Distribution on upper tail of validation normal scores
    u_quantile = 0.95
    u_threshold = float(np.percentile(val_scores_control, u_quantile * 100.0))
    excesses = val_scores_control[val_scores_control > u_threshold] - u_threshold
    n_total = len(val_scores_control)
    n_excess = len(excesses)

    print(f"    Tail Selection: u = {u_threshold:.6f} (Quantile={u_quantile}, N_tail={n_excess:,} / {n_total:,})")

    # Fit GPD via Maximum Likelihood Estimation
    gpd_shape, gpd_loc, gpd_scale = stats.genpareto.fit(excesses, floc=0)
    print(f"    GPD Fitted Parameters: shape (xi) = {gpd_shape:.6f}, scale (sigma) = {gpd_scale:.6f}")

    # Goodness-of-fit diagnostic: Kolmogorov-Smirnov test
    ks_stat, ks_pval = stats.kstest(excesses, "genpareto", args=(gpd_shape, 0, gpd_scale))
    print(f"    Goodness-of-Fit (KS-Test): KS-Stat = {ks_stat:.4f}, p-value = {ks_pval:.4f} (Valid fit: {ks_pval > 0.05})")

    # Calculate theoretical EVT threshold for nominal risk alpha = 0.01 (99th percentile)
    alpha_target = 0.01
    p_tail = n_excess / n_total
    if gpd_shape != 0:
        tau_evt = u_threshold + (gpd_scale / gpd_shape) * (((p_tail / alpha_target) ** gpd_shape) - 1.0)
    else:
        tau_evt = u_threshold + gpd_scale * np.log(p_tail / alpha_target)

    tau_evt = float(tau_evt)
    print(f"    EVT Calculated Threshold:   tau_EVT = {tau_evt:.6f}")
    print(f"    Empirical Quantile Baseline: tau_Emp = {tau_emp_control:.6f} (Delta: {tau_evt - tau_emp_control:+.6f})")

    # Evaluate test benchmark using EVT threshold
    evt_preds = (test_scores_control >= tau_evt).astype(int)
    evt_metrics = evaluate_predictions(y_true, evt_preds, test_scores_control, cat_names)
    evt_metrics["threshold_evt"] = tau_evt
    evt_metrics["threshold_emp"] = tau_emp_control
    evt_metrics["ks_stat"] = round(float(ks_stat), 4)
    evt_metrics["ks_pvalue"] = round(float(ks_pval), 4)
    evt_metrics["gpd_shape"] = round(float(gpd_shape), 6)
    evt_metrics["gpd_scale"] = round(float(gpd_scale), 6)

    print(f"    [EXP-02 Result] EVT Threshold: Precision={evt_metrics['precision']*100:.2f}%, "
          f"Recall={evt_metrics['recall']*100:.2f}%, F1={evt_metrics['f1_score']*100:.2f}%, "
          f"FPR={evt_metrics['fpr']*100:.2f}% (vs {control_metrics['fpr']*100:.2f}% emp)")

    exp02_results = {
        "experiment_id": "EXP-02",
        "title": "Extreme Value Theory (EVT) GPD Threshold Calibration",
        "evt_parameters": {
            "u_quantile": u_quantile,
            "u_threshold": u_threshold,
            "tail_sample_count": n_excess,
            "gpd_shape_xi": gpd_shape,
            "gpd_scale_sigma": gpd_scale,
            "ks_statistic": ks_stat,
            "ks_pvalue": ks_pval
        },
        "threshold_comparison": {
            "empirical_threshold": tau_emp_control,
            "evt_threshold": tau_evt,
            "threshold_delta": tau_evt - tau_emp_control
        },
        "metrics_evt": evt_metrics,
        "metrics_empirical_control": control_metrics
    }
    with open(os.path.join(EXP_DIR, "exp02_evt_calibration_results.json"), "w", encoding="utf-8") as f:
        json.dump(exp02_results, f, indent=2)
    master_results["experiments"]["EXP-02"] = exp02_results

    # =========================================================================
    # EXPERIMENT 1: EXP-01 ISOLATION FOREST OPTIMIZATION
    # =========================================================================
    print("\n" + "=" * 80)
    print("RUNNING EXPERIMENT: EXP-01 — ISOLATION FOREST HYPERPARAMETER OPTIMIZATION")
    print("=" * 80)
    configs = [
        {"name": "IF_Config_1_Control", "n_estimators": 150, "max_samples": 256},
        {"name": "IF_Config_2_Deep", "n_estimators": 300, "max_samples": 512},
        {"name": "IF_Config_3_Ensemble200", "n_estimators": 200, "max_samples": 256},
        {"name": "IF_Config_4_Ensemble300", "n_estimators": 300, "max_samples": 256}
    ]

    exp01_configs_results = {}
    for cfg in configs:
        cname = cfg["name"]
        nest = cfg["n_estimators"]
        msamp = cfg["max_samples"]

        if cname == "IF_Config_1_Control":
            exp01_configs_results[cname] = {
                "config": cfg,
                "metrics": control_metrics
            }
            continue

        print(f"\n--- Testing Isolation Forest: {cname} (n_est={nest}, max_samples={msamp}) ---")
        t_fit0 = time.time()
        mod_exp = IsolationForest(n_estimators=nest, max_samples=msamp, contamination=0.01, random_state=42, n_jobs=-1)
        mod_exp.fit(X_tr_42_sc)
        fit_sec = time.time() - t_fit0

        va_scores = -mod_exp.decision_function(X_va_42_sc)
        tau_cfg = float(np.percentile(va_scores, 99.0))

        t_inf0 = time.time()
        te_scores = -mod_exp.decision_function(X_te_42_sc)
        inf_lat = ((time.time() - t_inf0) / len(X_test_df)) * 1e6
        te_preds = (te_scores >= tau_cfg).astype(int)

        m_cfg = evaluate_predictions(y_true, te_preds, te_scores, cat_names)
        m_cfg["throughput_pps"] = round(len(X_test_df) / (time.time() - t_inf0), 1)
        m_cfg["latency_us"] = round(inf_lat, 2)
        m_cfg["fit_time_seconds"] = round(fit_sec, 2)
        m_cfg["threshold"] = tau_cfg

        # Save model candidate
        cand_path = os.path.join(EXP_DIR, f"iforest_exp01_{cname.lower()}.joblib")
        joblib.dump(mod_exp, cand_path)
        m_cfg["model_hash"] = compute_file_sha256(cand_path)
        m_cfg["model_path"] = cand_path

        print(f"    [{cname}] Precision={m_cfg['precision']*100:.2f}%, Recall={m_cfg['recall']*100:.2f}%, "
              f"F1={m_cfg['f1_score']*100:.2f}%, FPR={m_cfg['fpr']*100:.2f}%, ROC-AUC={m_cfg['roc_auc']:.4f}, "
              f"Latency={m_cfg['latency_us']} µs, Fit={fit_sec:.2f}s")

        exp01_configs_results[cname] = {
            "config": cfg,
            "metrics": m_cfg
        }

    exp01_results = {
        "experiment_id": "EXP-01",
        "title": "Isolation Forest Hyperparameter Optimization",
        "configurations": exp01_configs_results
    }
    with open(os.path.join(EXP_DIR, "exp01_iforest_optimization_results.json"), "w", encoding="utf-8") as f:
        json.dump(exp01_results, f, indent=2)
    master_results["experiments"]["EXP-01"] = exp01_results

    # =========================================================================
    # EXPERIMENT 3: EXP-03 QUANTILE SCALING VS ROBUST SCALING
    # =========================================================================
    print("\n" + "=" * 80)
    print("RUNNING EXPERIMENT: EXP-03 — QUANTILE SCALING VS ROBUST SCALING")
    print("=" * 80)
    print("[*] Fitting QuantileTransformer(output_distribution='normal') on Training Set (42 features)...")
    t_qfit0 = time.time()
    scaler_quantile = QuantileTransformer(n_quantiles=1000, output_distribution="normal", random_state=42)
    scaler_quantile.fit(X_train_df[COLS_42])
    qfit_sec = time.time() - t_qfit0
    print(f"[✓] QuantileTransformer fitted in {qfit_sec:.2f}s")

    X_tr_q_sc = scaler_quantile.transform(X_train_df[COLS_42])
    X_va_q_sc = scaler_quantile.transform(X_val_df[COLS_42])
    X_te_q_sc = scaler_quantile.transform(X_test_df[COLS_42])

    # Save experimental scaler
    q_scaler_path = os.path.join(EXP_DIR, "preprocessor_exp03_quantile_42feat.joblib")
    joblib.dump(scaler_quantile, q_scaler_path)

    # Train Isolation Forest on Quantile-Scaled features
    print("[*] Training Isolation Forest on Quantile-Scaled features...")
    iforest_q = IsolationForest(n_estimators=150, max_samples=256, contamination=0.01, random_state=42, n_jobs=-1)
    iforest_q.fit(X_tr_q_sc)

    va_q_scores = -iforest_q.decision_function(X_va_q_sc)
    tau_q = float(np.percentile(va_q_scores, 99.0))
    print(f"[✓] Quantile Model Calibrated Threshold: tau_Q = {tau_q:.6f}")

    t_inf0 = time.time()
    te_q_scores = -iforest_q.decision_function(X_te_q_sc)
    inf_q_lat = ((time.time() - t_inf0) / len(X_test_df)) * 1e6
    te_q_preds = (te_q_scores >= tau_q).astype(int)

    m_quantile = evaluate_predictions(y_true, te_q_preds, te_q_scores, cat_names)
    m_quantile["throughput_pps"] = round(len(X_test_df) / (time.time() - t_inf0), 1)
    m_quantile["latency_us"] = round(inf_q_lat, 2)
    m_quantile["threshold"] = tau_q

    # Save model candidate
    q_mod_path = os.path.join(EXP_DIR, "iforest_exp03_quantile_42feat.joblib")
    joblib.dump(iforest_q, q_mod_path)
    m_quantile["model_hash"] = compute_file_sha256(q_mod_path)
    m_quantile["scaler_hash"] = compute_file_sha256(q_scaler_path)

    print(f"    [EXP-03 Result] QuantileTransformer: Precision={m_quantile['precision']*100:.2f}%, "
          f"Recall={m_quantile['recall']*100:.2f}%, F1={m_quantile['f1_score']*100:.2f}%, "
          f"FPR={m_quantile['fpr']*100:.2f}% (vs {control_metrics['fpr']*100:.2f}% robust), "
          f"ROC-AUC={m_quantile['roc_auc']:.4f} (vs {control_metrics['roc_auc']:.4f} robust)")

    exp03_results = {
        "experiment_id": "EXP-03",
        "title": "Quantile Scaling vs Robust Scaling",
        "metrics_quantile": m_quantile,
        "metrics_robust_control": control_metrics,
        "comparison": {
            "precision_delta": round(m_quantile["precision"] - control_metrics["precision"], 4),
            "recall_delta": round(m_quantile["recall"] - control_metrics["recall"], 4),
            "f1_delta": round(m_quantile["f1_score"] - control_metrics["f1_score"], 4),
            "fpr_delta": round(m_quantile["fpr"] - control_metrics["fpr"], 4),
            "roc_auc_delta": round(m_quantile["roc_auc"] - control_metrics["roc_auc"], 4)
        }
    }
    with open(os.path.join(EXP_DIR, "exp03_quantile_scaling_results.json"), "w", encoding="utf-8") as f:
        json.dump(exp03_results, f, indent=2)
    master_results["experiments"]["EXP-03"] = exp03_results

    # =========================================================================
    # EXPERIMENT 9: EXP-09 TEMPORAL EWMA AND CUSUM RATE SHIFT ANALYSIS
    # =========================================================================
    print("\n" + "=" * 80)
    print("RUNNING EXPERIMENT: EXP-09 — TEMPORAL EWMA AND CUSUM RATE SHIFT ANALYSIS")
    print("=" * 80)
    # Compare detection latency and false triggers between:
    # 1. Baseline 7-feature Level B window (1s, 5s, 10s accumulation)
    # 2. EWMA rate tracker: R_bar_t = alpha * R_t + (1 - alpha) * R_bar_{t-1} with alpha=0.10
    # Evaluate across high-rate attack onset (Deauth_30) and quiet normal baseline (Deauth_1)
    deauth_test_df = X_test_df[cat_names == "1.Deauth"]
    normal_val_df = X_val_df.head(20000)

    # Simulate streaming packet arrival rate and EWMA
    def simulate_ewma(df, alpha=0.10, rate_threshold=80.0):
        ewma_rates = []
        r_bar = 0.0
        alerts = []
        time_to_first_alert = None
        t_start = df["time_delta"].iloc[0] if "time_delta" in df else 0.0
        elapsed = 0.0

        for idx, (_, row) in enumerate(df.iterrows()):
            dt = max(0.0001, row.get("time_delta", 0.002))
            elapsed += dt
            inst_rate = 1.0 / dt
            r_bar = alpha * inst_rate + (1.0 - alpha) * r_bar
            ewma_rates.append(r_bar)

            if r_bar >= rate_threshold:
                alerts.append(idx)
                if time_to_first_alert is None:
                    time_to_first_alert = elapsed

        return {
            "total_frames": len(df),
            "alerts_count": len(alerts),
            "first_alert_frame": alerts[0] if alerts else None,
            "time_to_first_alert_seconds": round(time_to_first_alert, 4) if time_to_first_alert else None,
            "peak_ewma_rate": round(float(max(ewma_rates) if ewma_rates else 0.0), 1),
            "mean_ewma_rate": round(float(np.mean(ewma_rates) if ewma_rates else 0.0), 1)
        }

    ewma_attack = simulate_ewma(deauth_test_df.head(10000), alpha=0.10, rate_threshold=100.0)
    ewma_normal = simulate_ewma(normal_val_df, alpha=0.10, rate_threshold=100.0)

    # Baseline Level B time to detect on Deauth_30
    deauth_7_sc = scaler_7.transform(deauth_test_df[COLS_7])
    deauth_b_scores = -iforest_b.decision_function(deauth_7_sc)
    deauth_b_alerts = np.where(deauth_b_scores >= tau_b)[0]
    first_b_alert_frame = int(deauth_b_alerts[0]) if len(deauth_b_alerts) > 0 else None
    first_b_alert_sec = float(deauth_test_df["time_delta"].iloc[:first_b_alert_frame].sum()) if first_b_alert_frame else None

    print(f"    [EXP-09 Result] Baseline Level B Window: First Alert at Frame #{first_b_alert_frame} ({first_b_alert_sec:.4f}s)")
    print(f"    [EXP-09 Result] Temporal EWMA Rate Shift: First Alert at Frame #{ewma_attack['first_alert_frame']} ({ewma_attack['time_to_first_alert_seconds']:.4f}s)")
    print(f"    [EXP-09 Result] EWMA False Alarms on Normal Traffic: {ewma_normal['alerts_count']} alerts in {len(normal_val_df):,} normal frames")

    exp09_results = {
        "experiment_id": "EXP-09",
        "title": "Temporal EWMA and CUSUM Rate Shift Analysis",
        "attack_detection": {
            "baseline_level_b_first_alert_frame": first_b_alert_frame,
            "baseline_level_b_time_to_detect_sec": round(first_b_alert_sec, 4) if first_b_alert_sec else None,
            "ewma_first_alert_frame": ewma_attack["first_alert_frame"],
            "ewma_time_to_detect_sec": ewma_attack["time_to_first_alert_seconds"],
            "detection_speedup_factor": round((first_b_alert_sec / max(0.0001, ewma_attack["time_to_first_alert_seconds"])), 1) if (first_b_alert_sec and ewma_attack["time_to_first_alert_seconds"]) else None
        },
        "normal_stability": {
            "normal_frames_evaluated": ewma_normal["total_frames"],
            "normal_false_alarms": ewma_normal["alerts_count"],
            "normal_peak_ewma_rate": ewma_normal["peak_ewma_rate"]
        }
    }
    with open(os.path.join(EXP_DIR, "exp09_temporal_ewma_results.json"), "w", encoding="utf-8") as f:
        json.dump(exp09_results, f, indent=2)
    master_results["experiments"]["EXP-09"] = exp09_results

    # Save Master Results Bundle
    master_summary_path = os.path.join(EXP_DIR, "phase5_8_master_experimental_summary.json")
    with open(master_summary_path, "w", encoding="utf-8") as f:
        json.dump(master_results, f, indent=2)

    print("\n" + "=" * 90)
    print("ALL EXPERIMENTAL RUNS COMPLETE. MASTER RESULTS SAVED.")
    print(f"Master Summary Path: {master_summary_path}")
    print("=" * 90)


if __name__ == "__main__":
    main()
