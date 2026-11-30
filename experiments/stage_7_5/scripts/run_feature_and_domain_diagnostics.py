"""
Feature Redundancy, Domain Shift Analysis, and EXP-G Dataset-Origin Diagnostic Runner.
Operates strictly on unlabeled feature data without any ground-truth attack labels.
"""

import sys
import json
import time
from pathlib import Path
import numpy as np
import pandas as pd
from scipy import stats
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, RobustScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, accuracy_score, confusion_matrix

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_7_5_DIR = PROJECT_ROOT / "experiments" / "stage_7_5"
RESULTS_DIR = STAGE_7_5_DIR / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

AWID2_PARQUET = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")
AWID2_TEST_PARQUET = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\features.parquet")
AWID3_DIR = PROJECT_ROOT / "data" / "processed"
SCHEMA_PATH = PROJECT_ROOT / "experiments" / "stage_7" / "schemas" / "common_feature_schema.json"

def calculate_psi(expected: np.ndarray, actual: np.ndarray, num_buckets: int = 10) -> float:
    """Calculates Population Stability Index between two distributions."""
    try:
        # Determine quantile breakpoints from combined or expected distribution
        percentiles = np.linspace(0, 100, num_buckets + 1)
        breakpoints = np.percentile(expected, percentiles)
        breakpoints[0] = -np.inf
        breakpoints[-1] = np.inf

        # Handle identical breakpoints (e.g. constant or binary feature)
        if len(np.unique(breakpoints)) < len(breakpoints):
            # For discrete/binary features, use unique values
            unique_vals = np.unique(np.concatenate([expected, actual]))
            if len(unique_vals) <= num_buckets:
                exp_counts = pd.Series(expected).value_counts(normalize=True).to_dict()
                act_counts = pd.Series(actual).value_counts(normalize=True).to_dict()
                psi = 0.0
                for v in unique_vals:
                    e = exp_counts.get(v, 1e-4)
                    a = act_counts.get(v, 1e-4)
                    psi += (a - e) * np.log(a / e)
                return float(max(0.0, psi))

        exp_counts, _ = np.histogram(expected, bins=breakpoints)
        act_counts, _ = np.histogram(actual, bins=breakpoints)

        exp_pct = np.where(exp_counts == 0, 1e-4, exp_counts) / len(expected)
        act_pct = np.where(act_counts == 0, 1e-4, act_counts) / len(actual)

        psi = np.sum((act_pct - exp_pct) * np.log(act_pct / exp_pct))
        return float(max(0.0, psi))
    except Exception:
        return 0.0

def load_data(sample_size: int = 50000):
    print(f"Loading {sample_size} unlabeled samples from AWID2...")
    import pyarrow.parquet as pq
    with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        schema = json.load(f)
    features = schema["retained_feature_list"]
    cat_a = set(schema["category_breakdown"]["Category A (Directly Compatible)"])

    pf = pq.ParquetFile(AWID2_PARQUET)
    # Read row group 0 and slice
    df_awid2 = pf.read_row_group(0, columns=features).to_pandas().head(sample_size)
    if len(df_awid2) < sample_size:
        # read row group 1 if needed
        df_rg1 = pf.read_row_group(1, columns=features).to_pandas().head(sample_size - len(df_awid2))
        df_awid2 = pd.concat([df_awid2, df_rg1], ignore_index=True)

    print(f"Loading {sample_size} unlabeled samples from AWID3 across categories...")
    # Stratified sample across all 13 categories
    cats = sorted([d for d in AWID3_DIR.iterdir() if d.is_dir()])
    samples_per_cat = sample_size // len(cats)
    awid3_dfs = []
    for cat in cats:
        files = sorted(list(cat.glob("*_features.csv.gz")))
        if files:
            # Load from first session file (training session)
            df_cat = pd.read_csv(files[0], nrows=samples_per_cat, usecols=features)
            awid3_dfs.append(df_cat)
    df_awid3 = pd.concat(awid3_dfs, ignore_index=True).head(sample_size)

    return df_awid2[features], df_awid3[features], features, cat_a

def run_diagnostics():
    t0 = time.time()
    df_awid2, df_awid3, features, cat_a_set = load_data(sample_size=25000)

    # 1. Feature Redundancy (Unlabeled)
    print("\n[1] Evaluating Unlabeled Feature Redundancy...")
    combined_X = pd.concat([df_awid2, df_awid3], ignore_index=True)
    corr_pearson = combined_X.corr(method="pearson")
    corr_spearman = combined_X.corr(method="spearman")

    # High collinearity pairs (|r| > 0.90)
    high_corr_pairs = []
    for i in range(len(features)):
        for j in range(i + 1, len(features)):
            f1 = features[i]
            f2 = features[j]
            r_p = float(corr_pearson.loc[f1, f2])
            r_s = float(corr_spearman.loc[f1, f2])
            if abs(r_p) >= 0.85 or abs(r_s) >= 0.85:
                high_corr_pairs.append({
                    "feature_1": f1,
                    "feature_2": f2,
                    "pearson_r": round(r_p, 4),
                    "spearman_rho": round(r_s, 4)
                })

    # Near-zero variance features
    variances = combined_X.var().to_dict()
    near_zero_var = {k: float(v) for k, v in variances.items() if v < 1e-4}

    # 2. Domain Shift Metrics
    print("\n[2] Computing Cross-Dataset Distribution Drift Metrics...")
    drift_metrics = {}
    for f in features:
        v_a = df_awid2[f].values.astype(float)
        v_b = df_awid3[f].values.astype(float)

        ks_stat, ks_pval = stats.ks_2samp(v_a, v_b)
        w_dist = stats.wasserstein_distance(v_a, v_b)
        psi_val = calculate_psi(v_a, v_b)

        med_a, iqr_a = float(np.median(v_a)), float(stats.iqr(v_a))
        med_b, iqr_b = float(np.median(v_b)), float(stats.iqr(v_b))

        drift_metrics[f] = {
            "category": "Category A (Invariant)" if f in cat_a_set else "Category B (Scale-Adapted)",
            "awid2_median": round(med_a, 4),
            "awid2_iqr": round(iqr_a, 4),
            "awid3_median": round(med_b, 4),
            "awid3_iqr": round(iqr_b, 4),
            "ks_stat": round(float(ks_stat), 4),
            "ks_pval": float(ks_pval),
            "wasserstein_dist": round(float(w_dist), 4),
            "psi": round(psi_val, 4)
        }

    # 3. EXP-G: Dataset-Origin Detection Diagnostic
    print("\n[3] Executing EXP-G: Dataset-Origin Detection Diagnostic...")
    y_origin = np.array([0] * len(df_awid2) + [1] * len(df_awid3))
    X_raw = combined_X.values

    # Test 1: Standard-Scaled Raw Features
    scaler_std = StandardScaler()
    X_std = scaler_std.fit_transform(X_raw)

    X_tr_std, X_te_std, y_tr, y_te = train_test_split(X_std, y_origin, test_size=0.20, random_state=42, stratify=y_origin)
    rf_std = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42, n_jobs=-1)
    rf_std.fit(X_tr_std, y_tr)
    probs_rf_std = rf_std.predict_proba(X_te_std)[:, 1]
    preds_rf_std = rf_std.predict(X_te_std)

    auc_rf_std = roc_auc_score(y_te, probs_rf_std)
    acc_rf_std = accuracy_score(y_te, preds_rf_std)
    cm_rf_std = confusion_matrix(y_te, preds_rf_std).tolist()

    importances_std = [
        {"feature": features[i], "importance": round(float(rf_std.feature_importances_[i]), 4)}
        for i in np.argsort(-rf_std.feature_importances_)[:10]
    ]

    # Test 2: Domain-Adapted / Harmonized Features
    # Log1p on heavy-tailed rates, RobustScaler on Cat B, Identity on Cat A
    X_harm = combined_X.copy()
    rate_cols = [c for c in ["time_delta", "win_m_pkt_rate", "win_m_delta_mean", "win_m_delta_std"] if c in features]
    for c in rate_cols:
        X_harm[c] = np.log1p(np.maximum(0, X_harm[c].values))

    cat_b_cols = [c for c in features if c not in cat_a_set]
    rob_scaler = RobustScaler()
    X_harm[cat_b_cols] = rob_scaler.fit_transform(X_harm[cat_b_cols])

    X_tr_h, X_te_h, _, _ = train_test_split(X_harm.values, y_origin, test_size=0.20, random_state=42, stratify=y_origin)
    rf_harm = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42, n_jobs=-1)
    rf_harm.fit(X_tr_h, y_tr)
    probs_rf_harm = rf_harm.predict_proba(X_te_h)[:, 1]
    preds_rf_harm = rf_harm.predict(X_te_h)

    auc_rf_harm = roc_auc_score(y_te, probs_rf_harm)
    acc_rf_harm = accuracy_score(y_te, preds_rf_harm)
    cm_rf_harm = confusion_matrix(y_te, preds_rf_harm).tolist()

    importances_harm = [
        {"feature": features[i], "importance": round(float(rf_harm.feature_importances_[i]), 4)}
        for i in np.argsort(-rf_harm.feature_importances_)[:10]
    ]

    results_data = {
        "execution_time_seconds": round(time.time() - t0, 2),
        "sample_size_per_dataset": len(df_awid2),
        "total_diagnostic_records": len(combined_X),
        "near_zero_variance_features": near_zero_var,
        "high_correlation_pairs": high_corr_pairs,
        "drift_metrics": drift_metrics,
        "exp_g_dataset_origin_diagnostic": {
            "unadapted_standard_representation": {
                "roc_auc": round(float(auc_rf_std), 4),
                "accuracy": round(float(acc_rf_std), 4),
                "confusion_matrix": cm_rf_std,
                "top_origin_signatures": importances_std
            },
            "domain_adapted_harmonized_representation": {
                "roc_auc": round(float(auc_rf_harm), 4),
                "accuracy": round(float(acc_rf_harm), 4),
                "confusion_matrix": cm_rf_harm,
                "top_origin_signatures": importances_harm
            }
        }
    }

    out_file = RESULTS_DIR / "feature_and_domain_diagnostics.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(results_data, f, indent=2)

    print(f"\n[+] Diagnostics complete in {time.time() - t0:.2f}s. Results written to {out_file}")
    print(f"EXP-G Unadapted ROC-AUC: {auc_rf_std:.4f}, Accuracy: {acc_rf_std:.4f}")
    print(f"EXP-G Harmonized ROC-AUC: {auc_rf_harm:.4f}, Accuracy: {acc_rf_harm:.4f}")
    print(f"Top Unadapted Origin Signatures: {[item['feature'] for item in importances_std[:5]]}")

if __name__ == "__main__":
    run_diagnostics()
