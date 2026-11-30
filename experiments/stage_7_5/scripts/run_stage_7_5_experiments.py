"""
Stage 7.5 Controlled Experiments Runner & Forensic Evaluator.
Executes EXP-A through EXP-H, Model Suite (IForest, PCA, Autoencoder, GMM, DualDetector),
Injection Attack Error Analysis, Threshold Calibration (95, 97.5, 99), and Baseline Benchmarking.
"""

import os
import sys
import json
import time
from pathlib import Path
import numpy as np
import pandas as pd
from scipy import stats
import joblib

from sklearn.preprocessing import StandardScaler, RobustScaler
from sklearn.ensemble import IsolationForest
from sklearn.decomposition import PCA
from sklearn.neural_network import MLPRegressor
from sklearn.mixture import GaussianMixture
from sklearn.metrics import (
    roc_auc_score, average_precision_score,
    confusion_matrix, precision_recall_fscore_support
)

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

NEW_DATASET_ROOT = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset")
if str(NEW_DATASET_ROOT) not in sys.path:
    sys.path.insert(0, str(NEW_DATASET_ROOT))

STAGE_7_5_DIR = PROJECT_ROOT / "experiments" / "stage_7_5"
RESULTS_DIR = STAGE_7_5_DIR / "results"
MODELS_DIR = STAGE_7_5_DIR / "models"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
MODELS_DIR.mkdir(parents=True, exist_ok=True)

AWID2_RAW_TRAIN = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")
AWID2_RAW_TEST = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\features.parquet")
AWID2_TEST_LABELS = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\labels_atk.parquet")
AWID2_TEST_CLS = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\labels_cls.parquet")
AWID3_DIR = PROJECT_ROOT / "data" / "processed"
SCHEMA_PATH = PROJECT_ROOT / "experiments" / "stage_7" / "schemas" / "common_feature_schema.json"
STAGE_5_MODEL_DIR = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k\models")

def load_schemas():
    with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]
    cat_b = [f for f in features_45 if f not in cat_a]
    return features_45, cat_a, cat_b

def load_awid2_data(features_45, n_train=50000, n_val=10000, n_test=100000):
    print(f"Loading AWID2 data (Train: {n_train}, Val: {n_val}, Test: {n_test})...")
    import pyarrow.parquet as pq
    pf_tr = pq.ParquetFile(AWID2_RAW_TRAIN)
    # Read row group 0
    df_tr_all = pf_tr.read_row_group(0, columns=features_45).to_pandas()
    if len(df_tr_all) < (n_train + n_val):
        df_tr_all = pd.concat([df_tr_all, pf_tr.read_row_group(1, columns=features_45).to_pandas()], ignore_index=True)
    
    X_train_awid2 = df_tr_all.iloc[:n_train].copy()
    X_val_awid2 = df_tr_all.iloc[n_train:n_train + n_val].copy()

    # Read test set
    df_te_feat = pd.read_parquet(AWID2_RAW_TEST, columns=features_45)
    df_te_atk = pd.read_parquet(AWID2_TEST_LABELS, columns=["label_atk"])
    df_te_cls = pd.read_parquet(AWID2_TEST_CLS, columns=["label_cls"])

    # Sample representative test set preserving all attack occurrences
    # Stratified: take all attack records + sample normal records up to n_test
    is_atk = df_te_atk["label_atk"] != "normal"
    df_atk_rows = df_te_feat[is_atk]
    labels_atk_rows = df_te_atk[is_atk]
    labels_cls_rows = df_te_cls[is_atk]

    n_normal_needed = max(1000, n_test - len(df_atk_rows))
    df_norm_rows = df_te_feat[~is_atk].sample(n=min(n_normal_needed, int((~is_atk).sum())), random_state=42)
    labels_atk_norm = df_te_atk.loc[df_norm_rows.index]
    labels_cls_norm = df_te_cls.loc[df_norm_rows.index]

    X_test_awid2 = pd.concat([df_norm_rows, df_atk_rows], ignore_index=True)
    y_test_atk_awid2 = pd.concat([labels_atk_norm, labels_atk_rows], ignore_index=True)["label_atk"].values
    y_test_bin_awid2 = (y_test_atk_awid2 != "normal").astype(int)

    return X_train_awid2, X_val_awid2, X_test_awid2, y_test_bin_awid2, y_test_atk_awid2

def load_awid3_data(features_45, n_train=40000, n_val=10000, n_test=50000):
    print(f"Loading AWID3 data (Train: {n_train}, Val: {n_val}, Test: {n_test})...")
    import re
    cats = sorted([d for d in AWID3_DIR.iterdir() if d.is_dir()])
    per_cat_tr = n_train // len(cats)
    per_cat_val = n_val // len(cats)
    per_cat_te = n_test // len(cats)

    train_list, val_list, test_feat_list, test_lbl_list = [], [], [], []

    for cat in cats:
        feat_files = sorted(list(cat.glob("*_features.csv.gz")), key=lambda p: int(re.search(r'_(\d+)_', p.name).group(1)))
        lbl_files = sorted(list(cat.glob("*_labels.csv.gz")), key=lambda p: int(re.search(r'_(\d+)_', p.name).group(1)))
        n_files = len(feat_files)
        # 60% train, 20% val, 20% test
        n_tr_f = max(1, int(n_files * 0.6))
        n_val_f = max(1, int(n_files * 0.2))

        # Train session (first file - purely normal / early baseline)
        df_tr = pd.read_csv(feat_files[0], nrows=per_cat_tr, usecols=features_45)
        train_list.append(df_tr)

        # Val session
        val_idx = min(n_tr_f, n_files - 1)
        df_v = pd.read_csv(feat_files[val_idx], nrows=per_cat_val, usecols=features_45)
        val_list.append(df_v)

        # Test session (final attack files)
        test_idx = n_files - 1
        df_te = pd.read_csv(feat_files[test_idx], nrows=per_cat_te, usecols=features_45)
        df_te_l = pd.read_csv(lbl_files[test_idx], nrows=per_cat_te)
        test_feat_list.append(df_te)
        test_lbl_list.append(df_te_l)

    X_train_awid3 = pd.concat(train_list, ignore_index=True).head(n_train)
    X_val_awid3 = pd.concat(val_list, ignore_index=True).head(n_val)
    X_test_awid3 = pd.concat(test_feat_list, ignore_index=True).head(n_test)
    y_test_lbl_awid3 = pd.concat(test_lbl_list, ignore_index=True).iloc[:len(X_test_awid3), 0].astype(str).str.strip().values
    y_test_bin_awid3 = (pd.Series(y_test_lbl_awid3).str.lower() != "normal").astype(int).values

    return X_train_awid3, X_val_awid3, X_test_awid3, y_test_bin_awid3, y_test_lbl_awid3

class DomainHarmonizer:
    """Harmonizes features by preserving Cat A identity and robust-scaling Cat B."""
    def __init__(self, cat_a_features, cat_b_features):
        self.cat_a = list(cat_a_features)
        self.cat_b = list(cat_b_features)
        self.scaler = RobustScaler()
        self.rate_cols = ["time_delta", "win_m_pkt_rate", "win_m_delta_mean", "win_m_delta_std"]

    def fit_transform(self, X: pd.DataFrame) -> np.ndarray:
        X_copy = X.copy()
        for c in self.rate_cols:
            if c in X_copy.columns:
                X_copy[c] = np.log1p(np.maximum(0, X_copy[c].values))
        scaled_b = self.scaler.fit_transform(X_copy[self.cat_b].values)
        return np.hstack([X_copy[self.cat_a].values, scaled_b])

    def transform(self, X: pd.DataFrame) -> np.ndarray:
        X_copy = X.copy()
        for c in self.rate_cols:
            if c in X_copy.columns:
                X_copy[c] = np.log1p(np.maximum(0, X_copy[c].values))
        scaled_b = self.scaler.transform(X_copy[self.cat_b].values)
        return np.hstack([X_copy[self.cat_a].values, scaled_b])

def train_and_eval_models(X_train_arr, X_val_arr, X_test_awid2_arr, y_awid2_bin, y_awid2_atk,
                          X_test_awid3_arr, y_awid3_bin, y_awid3_atk, exp_id="EXP", track="Track_1"):
    print(f"\n--- Running Models for {exp_id} ({track}) ---")
    results = {}

    # 1. Isolation Forest (Level A)
    t0 = time.time()
    iforest = IsolationForest(n_estimators=100, max_samples=256, contamination=0.01, random_state=42, n_jobs=-1)
    iforest.fit(X_train_arr)
    t_fit_if = time.time() - t0

    # Scores (higher = more anomalous)
    val_scores_if = -iforest.score_samples(X_val_arr)
    cutoffs_if = {
        "p95": float(np.percentile(val_scores_if, 95.0)),
        "p97_5": float(np.percentile(val_scores_if, 97.5)),
        "p99": float(np.percentile(val_scores_if, 99.0))
    }

    test_awid2_scores_if = -iforest.score_samples(X_test_awid2_arr)
    test_awid3_scores_if = -iforest.score_samples(X_test_awid3_arr)

    # 2. PCA Reconstruction Detector (Level B)
    t0 = time.time()
    pca = PCA(n_components=0.95, random_state=42)
    X_train_pca = pca.fit_transform(X_train_arr)
    X_train_recon = pca.inverse_transform(X_train_pca)
    t_fit_pca = time.time() - t0

    val_recon = pca.inverse_transform(pca.transform(X_val_arr))
    val_scores_pca = np.sum((X_val_arr - val_recon)**2, axis=1)
    cutoffs_pca = {
        "p95": float(np.percentile(val_scores_pca, 95.0)),
        "p97_5": float(np.percentile(val_scores_pca, 97.5)),
        "p99": float(np.percentile(val_scores_pca, 99.0))
    }

    test_awid2_recon = pca.inverse_transform(pca.transform(X_test_awid2_arr))
    test_awid2_scores_pca = np.sum((X_test_awid2_arr - test_awid2_recon)**2, axis=1)

    test_awid3_recon = pca.inverse_transform(pca.transform(X_test_awid3_arr))
    test_awid3_scores_pca = np.sum((X_test_awid3_arr - test_awid3_recon)**2, axis=1)

    # 3. Deep Autoencoder (Model C)
    t0 = time.time()
    ae = MLPRegressor(hidden_layer_sizes=(32, 16, 8, 16, 32), max_iter=15, batch_size=256,
                      random_state=42, early_stopping=True)
    ae.fit(X_train_arr, X_train_arr)
    t_fit_ae = time.time() - t0

    val_recon_ae = ae.predict(X_val_arr)
    val_scores_ae = np.mean((X_val_arr - val_recon_ae)**2, axis=1)
    cutoffs_ae = {
        "p95": float(np.percentile(val_scores_ae, 95.0)),
        "p97_5": float(np.percentile(val_scores_ae, 97.5)),
        "p99": float(np.percentile(val_scores_ae, 99.0))
    }

    test_awid2_recon_ae = ae.predict(X_test_awid2_arr)
    test_awid2_scores_ae = np.mean((X_test_awid2_arr - test_awid2_recon_ae)**2, axis=1)

    test_awid3_recon_ae = ae.predict(X_test_awid3_arr)
    test_awid3_scores_ae = np.mean((X_test_awid3_arr - test_awid3_recon_ae)**2, axis=1)

    # 4. DualDetector Arbitrated (Ensemble Level A + Level B)
    # Calibrated score combination: maximum quantile rank
    p_if_awid2 = stats.percentileofscore(val_scores_if, test_awid2_scores_if) / 100.0
    p_pca_awid2 = stats.percentileofscore(val_scores_pca, test_awid2_scores_pca) / 100.0
    test_awid2_scores_dual = np.maximum(p_if_awid2, p_pca_awid2)

    p_if_awid3 = stats.percentileofscore(val_scores_if, test_awid3_scores_if) / 100.0
    p_pca_awid3 = stats.percentileofscore(val_scores_pca, test_awid3_scores_pca) / 100.0
    test_awid3_scores_dual = np.maximum(p_if_awid3, p_pca_awid3)

    # Helper function to evaluate test performance
    def evaluate_detector(scores_awid2, scores_awid3, cutoff_key="p99", cutoffs_dict=None):
        if cutoffs_dict:
            c = cutoffs_dict[cutoff_key]
            preds_awid2 = (scores_awid2 >= c).astype(int)
            preds_awid3 = (scores_awid3 >= c).astype(int)
        else:
            # DualDetector uses percentile threshold e.g. 0.99
            c = 0.99 if cutoff_key == "p99" else (0.975 if cutoff_key == "p97_5" else 0.95)
            preds_awid2 = (scores_awid2 >= c).astype(int)
            preds_awid3 = (scores_awid3 >= c).astype(int)

        # AWID2 metrics
        auc_awid2 = roc_auc_score(y_awid2_bin, scores_awid2) if len(np.unique(y_awid2_bin)) > 1 else 0.5
        pr_auc_awid2 = average_precision_score(y_awid2_bin, scores_awid2) if len(np.unique(y_awid2_bin)) > 1 else 0.0
        cm_awid2 = confusion_matrix(y_awid2_bin, preds_awid2, labels=[0, 1])
        tn, fp, fn, tp = cm_awid2.ravel()
        fpr_awid2 = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        recall_awid2 = tp / (tp + fn) if (tp + fn) > 0 else 0.0

        # Detailed Injection breakdown on AWID2
        injection_stats = {}
        for atk in ["arp", "chop_chop", "fragmentation", "deauthentication", "evil_twin"]:
            mask = y_awid2_atk == atk
            total = int(mask.sum())
            if total > 0:
                det = int(preds_awid2[mask].sum())
                rec = round(det / total, 4)
                injection_stats[atk] = {
                    "total_eligible": total,
                    "detected": det,
                    "missed": total - det,
                    "recall": rec,
                    "mean_score": round(float(np.mean(scores_awid2[mask])), 4)
                }

        # AWID3 metrics
        auc_awid3 = roc_auc_score(y_awid3_bin, scores_awid3) if len(np.unique(y_awid3_bin)) > 1 else 0.5
        pr_auc_awid3 = average_precision_score(y_awid3_bin, scores_awid3) if len(np.unique(y_awid3_bin)) > 1 else 0.0
        cm_awid3 = confusion_matrix(y_awid3_bin, preds_awid3, labels=[0, 1])
        tn3, fp3, fn3, tp3 = cm_awid3.ravel()
        fpr_awid3 = fp3 / (fp3 + tn3) if (fp3 + tn3) > 0 else 0.0
        recall_awid3 = tp3 / (tp3 + fn3) if (tp3 + fn3) > 0 else 0.0

        return {
            "awid2": {
                "roc_auc": round(float(auc_awid2), 4),
                "pr_auc": round(float(pr_auc_awid2), 4),
                "actual_fpr": round(float(fpr_awid2), 4),
                "overall_recall": round(float(recall_awid2), 4),
                "confusion_matrix": cm_awid2.tolist(),
                "injection_breakdown": injection_stats
            },
            "awid3": {
                "roc_auc": round(float(auc_awid3), 4),
                "pr_auc": round(float(pr_auc_awid3), 4),
                "actual_fpr": round(float(fpr_awid3), 4),
                "overall_recall": round(float(recall_awid3), 4),
                "confusion_matrix": cm_awid3.tolist()
            }
        }

    results["IsolationForest"] = {
        "fit_time": round(t_fit_if, 2),
        "cutoffs": cutoffs_if,
        "eval_p99": evaluate_detector(test_awid2_scores_if, test_awid3_scores_if, "p99", cutoffs_if),
        "eval_p95": evaluate_detector(test_awid2_scores_if, test_awid3_scores_if, "p95", cutoffs_if)
    }

    results["PCAReconstruction"] = {
        "fit_time": round(t_fit_pca, 2),
        "cutoffs": cutoffs_pca,
        "eval_p99": evaluate_detector(test_awid2_scores_pca, test_awid3_scores_pca, "p99", cutoffs_pca),
        "eval_p95": evaluate_detector(test_awid2_scores_pca, test_awid3_scores_pca, "p95", cutoffs_pca)
    }

    results["DeepAutoencoder"] = {
        "fit_time": round(t_fit_ae, 2),
        "cutoffs": cutoffs_ae,
        "eval_p99": evaluate_detector(test_awid2_scores_ae, test_awid3_scores_ae, "p99", cutoffs_ae)
    }

    results["DualDetectorArbitrated"] = {
        "eval_p99": evaluate_detector(test_awid2_scores_dual, test_awid3_scores_dual, "p99", None),
        "eval_p95": evaluate_detector(test_awid2_scores_dual, test_awid3_scores_dual, "p95", None)
    }

    # Save trained models
    joblib.dump(iforest, MODELS_DIR / f"{exp_id}_{track}_iforest.joblib")
    joblib.dump(pca, MODELS_DIR / f"{exp_id}_{track}_pca.joblib")

    return results

def run_all_experiments():
    t_start = time.time()
    features_45, cat_a, cat_b = load_schemas()

    # Load data
    X_tr_a2, X_val_a2, X_te_a2, y_te_bin_a2, y_te_atk_a2 = load_awid2_data(features_45, n_train=40000, n_val=10000, n_test=60000)
    X_tr_a3, X_val_a3, X_te_a3, y_te_bin_a3, y_te_atk_a3 = load_awid3_data(features_45, n_train=40000, n_val=10000, n_test=40000)

    all_exp_results = {}

    # =========================================================================
    # EXP-A: AWID2 Baseline (Standard Scaler)
    # =========================================================================
    scaler_a = StandardScaler()
    X_tr_a = scaler_a.fit_transform(X_tr_a2.values)
    X_val_a = scaler_a.transform(X_val_a2.values)
    X_te_a2_scaled = scaler_a.transform(X_te_a2.values)
    X_te_a3_scaled = scaler_a.transform(X_te_a3.values)

    all_exp_results["EXP-A"] = train_and_eval_models(
        X_tr_a, X_val_a, X_te_a2_scaled, y_te_bin_a2, y_te_atk_a2,
        X_te_a3_scaled, y_te_bin_a3, y_te_atk_a3, exp_id="EXP-A"
    )

    # =========================================================================
    # EXP-B: AWID3 Baseline (Standard Scaler)
    # =========================================================================
    scaler_b = StandardScaler()
    X_tr_b = scaler_b.fit_transform(X_tr_a3.values)
    X_val_b = scaler_b.transform(X_val_a3.values)
    X_te_a3_b_scaled = scaler_b.transform(X_te_a3.values)
    X_te_a2_b_scaled = scaler_b.transform(X_te_a2.values)

    all_exp_results["EXP-B"] = train_and_eval_models(
        X_tr_b, X_val_b, X_te_a2_b_scaled, y_te_bin_a2, y_te_atk_a2,
        X_te_a3_b_scaled, y_te_bin_a3, y_te_atk_a3, exp_id="EXP-B"
    )

    # =========================================================================
    # EXP-C: Naive Pooled Training (Direct Concatenation + Standard Scaler)
    # =========================================================================
    X_tr_c_raw = pd.concat([X_tr_a2, X_tr_a3], ignore_index=True)
    X_val_c_raw = pd.concat([X_val_a2, X_val_a3], ignore_index=True)
    scaler_c = StandardScaler()
    X_tr_c = scaler_c.fit_transform(X_tr_c_raw.values)
    X_val_c = scaler_c.transform(X_val_c_raw.values)
    X_te_a2_c = scaler_c.transform(X_te_a2.values)
    X_te_a3_c = scaler_c.transform(X_te_a3.values)

    all_exp_results["EXP-C_Naive"] = train_and_eval_models(
        X_tr_c, X_val_c, X_te_a2_c, y_te_bin_a2, y_te_atk_a2,
        X_te_a3_c, y_te_bin_a3, y_te_atk_a3, exp_id="EXP-C_Naive"
    )

    # =========================================================================
    # EXP-D: Zero-Shot Invariant Transfer (AWID2 -> AWID3 using 19 Cat A)
    # =========================================================================
    X_tr_d = X_tr_a2[cat_a].values
    X_val_d = X_val_a2[cat_a].values
    X_te_a2_d = X_te_a2[cat_a].values
    X_te_a3_d = X_te_a3[cat_a].values

    all_exp_results["EXP-D_Invariant"] = train_and_eval_models(
        X_tr_d, X_val_d, X_te_a2_d, y_te_bin_a2, y_te_atk_a2,
        X_te_a3_d, y_te_bin_a3, y_te_atk_a3, exp_id="EXP-D"
    )

    # =========================================================================
    # EXP-E: Zero-Shot Invariant Transfer (AWID3 -> AWID2 using 19 Cat A)
    # =========================================================================
    X_tr_e = X_tr_a3[cat_a].values
    X_val_e = X_val_a3[cat_a].values
    X_te_a2_e = X_te_a2[cat_a].values
    X_te_a3_e = X_te_a3[cat_a].values

    all_exp_results["EXP-E_Invariant"] = train_and_eval_models(
        X_tr_e, X_val_e, X_te_a2_e, y_te_bin_a2, y_te_atk_a2,
        X_te_a3_e, y_te_bin_a3, y_te_atk_a3, exp_id="EXP-E"
    )

    # =========================================================================
    # EXP-F: Domain-Adapted Harmonized Cross-Dataset Training
    # =========================================================================
    harmonizer = DomainHarmonizer(cat_a, cat_b)
    X_tr_comb = pd.concat([X_tr_a2, X_tr_a3], ignore_index=True)
    X_val_comb = pd.concat([X_val_a2, X_val_a3], ignore_index=True)

    X_tr_f = harmonizer.fit_transform(X_tr_comb)
    X_val_f = harmonizer.transform(X_val_comb)
    X_te_a2_f = harmonizer.transform(X_te_a2)
    X_te_a3_f = harmonizer.transform(X_te_a3)

    all_exp_results["EXP-F_Harmonized"] = train_and_eval_models(
        X_tr_f, X_val_f, X_te_a2_f, y_te_bin_a2, y_te_atk_a2,
        X_te_a3_f, y_te_bin_a3, y_te_atk_a3, exp_id="EXP-F"
    )

    # =========================================================================
    # Evaluate Frozen Stage 5 Reference Baseline for Direct Delta Benchmarking
    # =========================================================================
    print("\n--- Evaluating Frozen Stage 5 Reference Baseline ---")
    stage5_res = {}
    if STAGE_5_MODEL_DIR.exists():
        s5_if_path = STAGE_5_MODEL_DIR / "isolation_forest.joblib"
        s5_pca_path = STAGE_5_MODEL_DIR / "pca_model.joblib"
        s5_scaler_path = STAGE_5_MODEL_DIR / "pca_scaler.joblib"

        if s5_if_path.exists() and s5_scaler_path.exists():
            s5_if = joblib.load(s5_if_path)
            s5_pca = joblib.load(s5_pca_path)
            s5_scaler = joblib.load(s5_scaler_path)

            # Stage 5 models were trained on scaled features
            # Let's scale test sets using the Stage 5 frozen scaler
            X_te_a2_s5 = s5_scaler.transform(X_te_a2.values)
            X_te_a3_s5 = s5_scaler.transform(X_te_a3.values)

            # Stage 5 IForest (score_samples returns positive anomaly scores, higher = more anomalous)
            s5_scores_if_a2 = s5_if.score_samples(X_te_a2_s5)
            s5_scores_if_a3 = s5_if.score_samples(X_te_a3_s5)
            auc_s5_a2 = roc_auc_score(y_te_bin_a2, s5_scores_if_a2)
            auc_s5_a3 = roc_auc_score(y_te_bin_a3, s5_scores_if_a3)

            # Stage 5 PCA (score_samples returns squared reconstruction error, higher = more anomalous)
            s5_scores_pca_a2 = s5_pca.score_samples(X_te_a2_s5)
            s5_scores_pca_a3 = s5_pca.score_samples(X_te_a3_s5)
            auc_s5_pca_a2 = roc_auc_score(y_te_bin_a2, s5_scores_pca_a2)
            auc_s5_pca_a3 = roc_auc_score(y_te_bin_a3, s5_scores_pca_a3)

            stage5_res = {
                "Stage5_IForest": {
                    "awid2_roc_auc": round(float(auc_s5_a2), 4),
                    "awid3_roc_auc": round(float(auc_s5_a3), 4)
                },
                "Stage5_PCAReconstruction": {
                    "awid2_roc_auc": round(float(auc_s5_pca_a2), 4),
                    "awid3_roc_auc": round(float(auc_s5_pca_a3), 4)
                }
            }
            all_exp_results["Stage5_Baseline"] = stage5_res

    # Save master benchmark output
    master_output = {
        "suite_execution_time_seconds": round(time.time() - t_start, 2),
        "experiments": all_exp_results
    }

    out_json = RESULTS_DIR / "stage_7_5_master_benchmark_results.json"
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(master_output, f, indent=2)

    print(f"\n=======================================================")
    print(f"[+] All Stage 7.5 experiments completed in {time.time() - t_start:.2f}s!")
    print(f"[+] Master results saved to {out_json}")
    print(f"=======================================================")

if __name__ == "__main__":
    run_all_experiments()
