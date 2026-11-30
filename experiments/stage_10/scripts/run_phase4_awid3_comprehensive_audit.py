import sys, os, time, json, re
from pathlib import Path
import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import roc_auc_score, average_precision_score, confusion_matrix
from sklearn.preprocessing import RobustScaler
import pyarrow.parquet as pq

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_10_DIR = PROJECT_ROOT / "experiments" / "stage_10"
RESULTS_DIR = STAGE_10_DIR / "results"
CONFIGS_DIR = STAGE_10_DIR / "configs"
REPORTS_DIR = STAGE_10_DIR / "reports"

def wilson_ci(k, n, confidence=0.95):
    if n == 0:
        return 0.0, 0.0
    from scipy import stats
    z = stats.norm.ppf(1 - (1 - confidence) / 2)
    p = k / n
    denom = 1 + z**2 / n
    centre = (p + z**2 / (2 * n)) / denom
    spread = z * np.sqrt(p * (1 - p) / n + z**2 / (4 * n**2)) / denom
    return max(0.0, centre - spread), min(1.0, centre + spread)

def main():
    print("[*] Running Phase 4: Comprehensive AWID3 Zero-Shot Generalization Audit...")

    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]

    AWID2_RAW_TRAIN = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")
    AWID3_DIR = PROJECT_ROOT / "data" / "processed"

    # Load frozen Stage 8 models
    s75_dir = PROJECT_ROOT / "experiments/stage_7_5/models"
    if_model = joblib.load(s75_dir / "EXP-F_Track_1_iforest.joblib")
    pca_model = joblib.load(s75_dir / "EXP-D_Track_1_pca.joblib")

    # Load AWID2 normal validation slice for frozen threshold calibration
    pf_tr = pq.ParquetFile(AWID2_RAW_TRAIN)
    df_rg0 = pf_tr.read_row_group(0, columns=features_45).to_pandas()
    df_tr = df_rg0.iloc[:40000]
    df_val = df_rg0.iloc[40000:50000]

    scaler = RobustScaler()
    scaler.fit(df_tr[features_45].values)

    val_e1 = -if_model.score_samples(scaler.transform(df_val[features_45].values))
    val_e2_rec = pca_model.inverse_transform(pca_model.transform(df_val[cat_a].values))
    val_e2 = np.sum((df_val[cat_a].values - val_e2_rec)**2, axis=1)

    sorted_v1 = np.sort(val_e1)
    sorted_v2 = np.sort(val_e2)
    val_p1 = np.searchsorted(sorted_v1, val_e1) / float(len(sorted_v1))
    val_p2 = np.searchsorted(sorted_v2, val_e2) / float(len(sorted_v2))
    val_max = np.maximum(val_p1, val_p2)

    th_e1_p99 = float(np.percentile(val_e1, 99.0))
    th_e2_p99 = float(np.percentile(val_e2, 99.0))
    th_max_p99 = float(np.percentile(val_max, 99.0))
    th_max_p98 = float(np.percentile(val_max, 98.0))

    # Evaluate Each AWID3 Category Separately
    cats = sorted([d for d in AWID3_DIR.iterdir() if d.is_dir()])
    
    mac_layer_attacks = ["1.Deauth", "2.Disas", "3.(Re)Assoc", "4.Rogue_AP", "5.Krack", "6.Kr00k", "12.Evil_Twin"]
    app_layer_attacks = ["7.SSH", "8.Botnet", "9.Malware", "10.SQL_Injection", "11.SSDP", "13.Website_spoofing"]

    cat_records = []
    all_dfs_feat = []
    all_dfs_lbl = []
    all_cat_names = []

    print("[*] Scoring each AWID3 category under frozen dual-engine models...")
    for cat in cats:
        feat_files = sorted(list(cat.glob("*_features.csv.gz")), key=lambda p: int(re.search(r'_(\d+)_', p.name).group(1)))
        lbl_files = sorted(list(cat.glob("*_labels.csv.gz")), key=lambda p: int(re.search(r'_(\d+)_', p.name).group(1)))
        
        # Load test partition (last chunk)
        idx = len(feat_files) - 1
        df_f = pd.read_csv(feat_files[idx], nrows=5000, usecols=features_45)
        df_l = pd.read_csv(lbl_files[idx], nrows=5000)

        y_labels = df_l.iloc[:, 0].astype(str).str.strip().values
        y_bin = (pd.Series(y_labels).str.lower() != "normal").astype(int).values

        # Inference
        sc_e1 = -if_model.score_samples(scaler.transform(df_f[features_45].values))
        rec_e2 = pca_model.inverse_transform(pca_model.transform(df_f[cat_a].values))
        sc_e2 = np.sum((df_f[cat_a].values - rec_e2)**2, axis=1)

        p1 = np.searchsorted(sorted_v1, sc_e1) / float(len(sorted_v1))
        p2 = np.searchsorted(sorted_v2, sc_e2) / float(len(sorted_v2))
        s_max = np.maximum(p1, p2)

        pred_dual_p98 = (s_max >= th_max_p98).astype(int)
        pred_dual_p99 = (s_max >= th_max_p99).astype(int)
        pred_pca_p99 = (sc_e2 >= th_e2_p99).astype(int)
        pred_if_p99 = (sc_e1 >= th_e1_p99).astype(int)

        n_total = len(y_bin)
        n_atk = int(y_bin.sum())
        n_norm = int((y_bin == 0).sum())

        # Metrics for DualEngine p98
        tp = int(np.sum((pred_dual_p98 == 1) & (y_bin == 1)))
        fp = int(np.sum((pred_dual_p98 == 1) & (y_bin == 0)))
        fn = int(np.sum((pred_dual_p98 == 0) & (y_bin == 1)))
        tn = int(np.sum((pred_dual_p98 == 0) & (y_bin == 0)))

        rec_dual_p98 = tp / max(1, n_atk)
        fpr_dual_p98 = fp / max(1, n_norm)
        prec_dual_p98 = tp / max(1, tp + fp)
        ci_l, ci_u = wilson_ci(tp, n_atk)

        # ROC-AUC if both classes present
        auc = float(roc_auc_score(y_bin, s_max)) if (n_atk > 0 and n_norm > 0) else -1.0
        ap = float(average_precision_score(y_bin, s_max)) if (n_atk > 0 and n_norm > 0) else -1.0

        rec_pca_p99 = float(np.sum((pred_pca_p99 == 1) & (y_bin == 1))) / max(1, n_atk)
        rec_if_p99 = float(np.sum((pred_if_p99 == 1) & (y_bin == 1))) / max(1, n_atk)

        layer_type = "Wi-Fi Layer 2 MAC" if cat.name in mac_layer_attacks else "Layer 7 Application"

        cat_records.append({
            "category": cat.name,
            "layer_type": layer_type,
            "total_frames": n_total,
            "attack_frames": n_atk,
            "normal_frames": n_norm,
            "attack_prevalence_pct": round(n_atk / n_total * 100, 2),
            "dual_engine_p98_recall": round(rec_dual_p98 * 100, 2),
            "recall_ci95_low": round(ci_l * 100, 2),
            "recall_ci95_high": round(ci_u * 100, 2),
            "dual_engine_p98_fpr": round(fpr_dual_p98 * 100, 2),
            "precision_pct": round(prec_dual_p98 * 100, 2),
            "pca_alone_recall_p99": round(rec_pca_p99 * 100, 2),
            "iforest_alone_recall_p99": round(rec_if_p99 * 100, 2),
            "roc_auc": round(auc, 4) if auc >= 0 else "N/A",
            "average_precision": round(ap, 4) if ap >= 0 else "N/A"
        })

        all_dfs_feat.append(df_f)
        all_dfs_lbl.append(y_bin)
        all_cat_names.extend([cat.name] * len(df_f))

    df_cat = pd.DataFrame(cat_records)
    df_cat.to_csv(RESULTS_DIR / "stage10_awid3_category_metrics.csv", index=False)

    print("\n=== AWID3 Zero-Shot Generalization by Attack Category ===")
    print(df_cat[["category", "layer_type", "attack_frames", "dual_engine_p98_recall", "recall_ci95_low", "recall_ci95_high", "pca_alone_recall_p99", "iforest_alone_recall_p99"]].to_string(index=False))

    # Layer Breakdown Comparison
    df_all_f = pd.concat(all_dfs_feat, ignore_index=True)
    y_all_bin = np.concatenate(all_dfs_lbl)
    cats_arr = np.array(all_cat_names)

    is_mac_mask = np.isin(cats_arr, mac_layer_attacks)
    is_app_mask = np.isin(cats_arr, app_layer_attacks)

    layer_summary = []
    for layer_name, mask in [("Wi-Fi Layer 2 MAC Attacks", is_mac_mask), ("Layer 7 Application Attacks", is_app_mask), ("All Combined AWID3", np.ones(len(y_all_bin), dtype=bool))]:
        sub_y = y_all_bin[mask]
        sub_f = df_all_f.iloc[mask]

        sc_e1 = -if_model.score_samples(scaler.transform(sub_f[features_45].values))
        rec_e2 = pca_model.inverse_transform(pca_model.transform(sub_f[cat_a].values))
        sc_e2 = np.sum((sub_f[cat_a].values - rec_e2)**2, axis=1)

        p1 = np.searchsorted(sorted_v1, sc_e1) / float(len(sorted_v1))
        p2 = np.searchsorted(sorted_v2, sc_e2) / float(len(sorted_v2))
        s_max = np.maximum(p1, p2)

        pred_p98 = (s_max >= th_max_p98).astype(int)
        pred_p99 = (s_max >= th_max_p99).astype(int)

        tp = int(np.sum((pred_p98 == 1) & (sub_y == 1)))
        fp = int(np.sum((pred_p98 == 1) & (sub_y == 0)))
        fn = int(np.sum((pred_p98 == 0) & (sub_y == 1)))
        tn = int(np.sum((pred_p98 == 0) & (sub_y == 0)))

        rec = tp / max(1, tp + fn)
        fpr = fp / max(1, fp + tn)
        prec = tp / max(1, tp + fp)
        auc = float(roc_auc_score(sub_y, s_max)) if (np.sum(sub_y == 1) > 0 and np.sum(sub_y == 0) > 0) else -1.0
        ap = float(average_precision_score(sub_y, s_max)) if (np.sum(sub_y == 1) > 0 and np.sum(sub_y == 0) > 0) else -1.0

        layer_summary.append({
            "evaluation_group": layer_name,
            "total_frames": len(sub_y),
            "attack_frames": int(sub_y.sum()),
            "normal_frames": int((sub_y == 0).sum()),
            "roc_auc": round(auc, 4),
            "average_precision": round(ap, 4),
            "recall_p98_pct": round(rec * 100, 2),
            "fpr_p98_pct": round(fpr * 100, 2),
            "precision_p98_pct": round(prec * 100, 2)
        })

    df_layer = pd.DataFrame(layer_summary)
    df_layer.to_csv(RESULTS_DIR / "stage10_awid3_layer_breakdown.csv", index=False)
    print("\n=== Layer Breakdown Summary ===")
    print(df_layer.to_string(index=False))

    print("\n[+] Phase 4 complete. Artifacts saved to results/.")

if __name__ == "__main__":
    main()
