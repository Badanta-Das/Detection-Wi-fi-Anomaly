import sys, os, time, json, re
from pathlib import Path
import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import roc_auc_score, average_precision_score, confusion_matrix
from sklearn.preprocessing import RobustScaler
import pyarrow.parquet as pq

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_9_DIR = PROJECT_ROOT / "experiments" / "stage_9"
RESULTS_DIR = STAGE_9_DIR / "results"
CONFIGS_DIR = STAGE_9_DIR / "configs"
REPORTS_DIR = STAGE_9_DIR / "reports"

def main():
    print("[*] Running Phase 5: AWID3 Zero-Shot Generalization Acceptance Audit...")

    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]

    AWID2_RAW_TRAIN = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")
    AWID3_DIR = PROJECT_ROOT / "data" / "processed"

    # 1. Load AWID2 Normal Validation Slice for Threshold Calibration
    pf_tr = pq.ParquetFile(AWID2_RAW_TRAIN)
    df_rg0 = pf_tr.read_row_group(0, columns=features_45).to_pandas()
    df_tr_a2 = df_rg0.iloc[:40000]
    df_val_a2 = df_rg0.iloc[40000:50000]

    # Load frozen Stage 8 production models (trained on AWID2)
    s75_dir = PROJECT_ROOT / "experiments/stage_7_5/models"
    p_if = s75_dir / "EXP-F_Track_1_iforest.joblib"
    p_pca = s75_dir / "EXP-D_Track_1_pca.joblib"
    if_model = joblib.load(p_if)
    pca_model = joblib.load(p_pca)

    scaler_a2 = RobustScaler()
    scaler_a2.fit(df_tr_a2[features_45].values)

    val_e1 = -if_model.score_samples(scaler_a2.transform(df_val_a2[features_45].values))
    val_e2_rec = pca_model.inverse_transform(pca_model.transform(df_val_a2[cat_a].values))
    val_e2 = np.sum((df_val_a2[cat_a].values - val_e2_rec)**2, axis=1)

    sorted_v1 = np.sort(val_e1)
    sorted_v2 = np.sort(val_e2)
    val_p1 = np.searchsorted(sorted_v1, val_e1) / float(len(sorted_v1))
    val_p2 = np.searchsorted(sorted_v2, val_e2) / float(len(sorted_v2))
    val_max = np.maximum(val_p1, val_p2)

    # Frozen AWID2 Thresholds
    th_e1_p99 = float(np.percentile(val_e1, 99.0))
    th_e1_p98 = float(np.percentile(val_e1, 98.0))
    th_e2_p99 = float(np.percentile(val_e2, 99.0))
    th_e2_p98 = float(np.percentile(val_e2, 98.0))
    th_max_p99 = float(np.percentile(val_max, 99.0))
    th_max_p98 = float(np.percentile(val_max, 98.0))

    # 2. Load AWID3 Evaluation Corpus
    print("[*] Loading AWID3 test partitions across all attack categories...")
    cats = sorted([d for d in AWID3_DIR.iterdir() if d.is_dir()])
    per_cat_te = 40000 // len(cats)

    test_feat_list, test_lbl_list, cat_manifest = [], [], []

    for cat in cats:
        feat_files = sorted(list(cat.glob("*_features.csv.gz")), key=lambda p: int(re.search(r'_(\d+)_', p.name).group(1)))
        lbl_files = sorted(list(cat.glob("*_labels.csv.gz")), key=lambda p: int(re.search(r'_(\d+)_', p.name).group(1)))
        test_idx = len(feat_files) - 1

        df_te = pd.read_csv(feat_files[test_idx], nrows=per_cat_te, usecols=features_45)
        df_te_l = pd.read_csv(lbl_files[test_idx], nrows=per_cat_te)
        test_feat_list.append(df_te)
        test_lbl_list.append(df_te_l)
        
        lbl_series = df_te_l.iloc[:, 0].astype(str).str.strip().str.lower()
        atk_cnt = int((lbl_series != "normal").sum())
        norm_cnt = int((lbl_series == "normal").sum())
        cat_manifest.append({
            "category": cat.name,
            "feature_file": feat_files[test_idx].name,
            "label_file": lbl_files[test_idx].name,
            "rows_evaluated": len(df_te),
            "attack_count": atk_cnt,
            "normal_count": norm_cnt
        })

    X_te_a3 = pd.concat(test_feat_list, ignore_index=True).head(40000)
    y_raw_a3 = pd.concat(test_lbl_list, ignore_index=True).iloc[:len(X_te_a3), 0].astype(str).str.strip().values
    y_bin_a3 = (pd.Series(y_raw_a3).str.lower() != "normal").astype(int).values

    total_a3 = len(y_bin_a3)
    atk_a3 = int(y_bin_a3.sum())
    norm_a3 = int((y_bin_a3 == 0).sum())
    print(f"[+] Loaded AWID3 Test Population: Total={total_a3}, Normal={norm_a3}, Attacks={atk_a3} (Prevalence={atk_a3/total_a3*100:.2f}%)")

    manifest_data = {
        "dataset": "AWID3 Zero-Shot Test Evaluation Partition",
        "total_records": total_a3,
        "normal_records": norm_a3,
        "attack_records": atk_a3,
        "attack_prevalence_pct": round(atk_a3 / total_a3 * 100, 2),
        "source_categories": cat_manifest,
        "frozen_calibration_origin": "AWID2 Validation Normal Partition (rows 40,000 to 50,000)"
    }
    with open(CONFIGS_DIR / "stage9_awid3_population_manifest.json", "w") as f:
        json.dump(manifest_data, f, indent=2)

    # 3. Score AWID3 with Frozen AWID2 Models
    print("[*] Scoring AWID3 with frozen Stage 8 models...")
    te_e1_a3 = -if_model.score_samples(scaler_a2.transform(X_te_a3[features_45].values))
    te_e2_a3_rec = pca_model.inverse_transform(pca_model.transform(X_te_a3[cat_a].values))
    te_e2_a3 = np.sum((X_te_a3[cat_a].values - te_e2_a3_rec)**2, axis=1)

    te_p1_a3 = np.searchsorted(sorted_v1, te_e1_a3) / float(len(sorted_v1))
    te_p2_a3 = np.searchsorted(sorted_v2, te_e2_a3) / float(len(sorted_v2))
    te_max_a3 = np.maximum(te_p1_a3, te_p2_a3)

    # Helper function for complete metrics
    def evaluate_detector(scores, y_true, threshold, model_name, operating_point):
        preds = (scores >= threshold).astype(int)
        auc = float(roc_auc_score(y_true, scores)) if len(np.unique(y_true)) > 1 else 0.5
        ap = float(average_precision_score(y_true, scores)) if len(np.unique(y_true)) > 1 else 0.0

        cm = confusion_matrix(y_true, preds, labels=[0, 1])
        tn, fp, fn, tp = cm.ravel()
        recall = tp / max(1, tp + fn)
        fnr = fn / max(1, tp + fn)
        specificity = tn / max(1, tn + fp)
        fpr = fp / max(1, tn + fp)
        precision = tp / max(1, tp + fp)

        return {
            "model": model_name,
            "operating_point": operating_point,
            "threshold": round(threshold, 6),
            "roc_auc": round(auc, 4),
            "average_precision": round(ap, 4),
            "recall_tpr": round(recall * 100, 2),
            "fnr": round(fnr * 100, 2),
            "specificity_tnr": round(specificity * 100, 2),
            "fpr": round(fpr * 100, 2),
            "precision": round(precision * 100, 2),
            "tp": int(tp),
            "fp": int(fp),
            "tn": int(tn),
            "fn": int(fn)
        }

    results = []
    # Engine 1 (IForest) at p99 and p98
    results.append(evaluate_detector(te_e1_a3, y_bin_a3, th_e1_p99, "Stage 8 Engine 1 (Isolation Forest 45f)", "Frozen AWID2 p99"))
    results.append(evaluate_detector(te_e1_a3, y_bin_a3, th_e1_p98, "Stage 8 Engine 1 (Isolation Forest 45f)", "Frozen AWID2 p98"))

    # Engine 2 (PCA) at p99 and p98
    results.append(evaluate_detector(te_e2_a3, y_bin_a3, th_e2_p99, "Stage 8 Engine 2 (Invariant PCA 23f)", "Frozen AWID2 p99"))
    results.append(evaluate_detector(te_e2_a3, y_bin_a3, th_e2_p98, "Stage 8 Engine 2 (Invariant PCA 23f)", "Frozen AWID2 p98"))

    # DualEngine Max at p99 and p98
    results.append(evaluate_detector(te_max_a3, y_bin_a3, th_max_p99, "Stage 8 Dual-Engine (Max Arbitrated)", "Frozen AWID2 p99"))
    results.append(evaluate_detector(te_max_a3, y_bin_a3, th_max_p98, "Stage 8 Dual-Engine (Max Arbitrated)", "Frozen AWID2 p98"))

    df_res = pd.DataFrame(results)
    df_res.to_csv(RESULTS_DIR / "stage9_awid3_metrics.csv", index=False)

    print("\n=== AWID3 Zero-Shot Generalization Acceptance Metrics ===")
    print(df_res[["model", "operating_point", "roc_auc", "average_precision", "recall_tpr", "fpr", "specificity_tnr", "precision"]].to_string(index=False))
    print("\n[+] Full metrics saved to stage9_awid3_metrics.csv and stage9_awid3_population_manifest.json")

if __name__ == "__main__":
    main()
