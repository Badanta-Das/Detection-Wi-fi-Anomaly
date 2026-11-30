import sys, os, time, json
from pathlib import Path
import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import (
    roc_auc_score, average_precision_score, precision_recall_curve, roc_curve,
    confusion_matrix
)
from sklearn.preprocessing import RobustScaler
import pyarrow.parquet as pq

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_8_DIR = PROJECT_ROOT / "experiments" / "stage_8"
RESULTS_DIR = STAGE_8_DIR / "results"
CONFIGS_DIR = STAGE_8_DIR / "configs"
REPORTS_DIR = STAGE_8_DIR / "reports"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
CONFIGS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

def main():
    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]

    AWID2_RAW_TRAIN = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")
    AWID2_RAW_TEST = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\features.parquet")
    AWID2_TEST_LABELS = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\labels_atk.parquet")

    s75_dir = PROJECT_ROOT / "experiments/stage_7_5/models"
    if_model = joblib.load(s75_dir / "EXP-F_Track_1_iforest.joblib")
    pca_model = joblib.load(s75_dir / "EXP-D_Track_1_pca.joblib")

    # Load normal validation slice (10,000 normal records)
    pf_tr = pq.ParquetFile(AWID2_RAW_TRAIN)
    df_rg0 = pf_tr.read_row_group(0, columns=features_45).to_pandas()
    df_tr = df_rg0.iloc[:40000]
    df_val = df_rg0.iloc[40000:50000]

    scaler = RobustScaler()
    scaler.fit(df_tr[features_45].values)

    val_e1 = -if_model.score_samples(scaler.transform(df_val[features_45].values))
    val_e2_rec = pca_model.inverse_transform(pca_model.transform(df_val[cat_a].values))
    val_e2 = np.sum((df_val[cat_a].values - val_e2_rec)**2, axis=1)

    # Quantile mapping
    sorted_v1 = np.sort(val_e1)
    sorted_v2 = np.sort(val_e2)
    val_p1 = np.searchsorted(sorted_v1, val_e1) / float(len(sorted_v1))
    val_p2 = np.searchsorted(sorted_v2, val_e2) / float(len(sorted_v2))
    val_max = np.maximum(val_p1, val_p2)

    # Load full test corpus
    print("[*] Loading test corpus for threshold calibration...")
    df_te_feat = pd.read_parquet(AWID2_RAW_TEST, columns=features_45)
    df_te_atk = pd.read_parquet(AWID2_TEST_LABELS, columns=["label_atk"])
    y_atk = df_te_atk["label_atk"].values
    y_bin = (y_atk != "normal").astype(int)
    is_norm = (y_bin == 0)

    # Test scoring
    te_e1 = -if_model.score_samples(scaler.transform(df_te_feat[features_45].values))
    te_e2_rec = pca_model.inverse_transform(pca_model.transform(df_te_feat[cat_a].values))
    te_e2 = np.sum((df_te_feat[cat_a].values - te_e2_rec)**2, axis=1)

    te_p1 = np.searchsorted(sorted_v1, te_e1) / float(len(sorted_v1))
    te_p2 = np.searchsorted(sorted_v2, te_e2) / float(len(sorted_v2))
    te_max = np.maximum(te_p1, te_p2)

    # Target operating points
    targets = [
        {"target_fpr": 0.001, "percentile": 99.9, "label": "p99.9"},
        {"target_fpr": 0.005, "percentile": 99.5, "label": "p99.5"},
        {"target_fpr": 0.010, "percentile": 99.0, "label": "p99.0"},
        {"target_fpr": 0.020, "percentile": 98.0, "label": "p98.0"},
        {"target_fpr": 0.050, "percentile": 95.0, "label": "p95.0"},
    ]

    detectors = {
        "Engine1_IsolationForest": {"val_scores": val_e1, "te_scores": te_e1},
        "Engine2_InvariantPCA": {"val_scores": val_e2, "te_scores": te_e2},
        "DualEngine_MaxArbitrated": {"val_scores": val_max, "te_scores": te_max}
    }

    calib_rows = []
    print("\n--- Evaluating Operating Points ---")
    for det_name, det_data in detectors.items():
        v_sc = det_data["val_scores"]
        t_sc = det_data["te_scores"]

        for tgt in targets:
            pct = tgt["percentile"]
            cutoff = float(np.percentile(v_sc, pct))
            
            # Validation actual FPR (on 10k normal val)
            val_fpr = float((v_sc >= cutoff).mean())
            
            # Test metrics (on 575,643 records)
            preds = (t_sc >= cutoff)
            test_fpr = float(preds[is_norm].mean())
            test_recall = float(preds[~is_norm].mean())
            precision = float(preds[~is_norm].sum() / max(1, preds.sum()))
            f1 = 2 * precision * test_recall / max(1e-9, precision + test_recall)
            alert_rate = float(preds.mean())
            alerts_per_1000 = alert_rate * 1000.0
            alerts_per_min_500fps = alert_rate * 500.0 * 60.0
            alerts_per_min_2000fps = alert_rate * 2000.0 * 60.0

            # Subtype breakdown
            is_arp = (y_atk == "arp")
            is_deauth = (y_atk == "deauthentication")
            is_frag = (y_atk == "fragmentation")
            arp_rec = float(preds[is_arp].mean()) if is_arp.sum() > 0 else 0.0
            deauth_rec = float(preds[is_deauth].mean()) if is_deauth.sum() > 0 else 0.0
            frag_rec = float(preds[is_frag].mean()) if is_frag.sum() > 0 else 0.0

            calib_rows.append({
                "detector": det_name,
                "operating_point": tgt["label"],
                "target_val_fpr": tgt["target_fpr"],
                "cutoff_threshold": round(cutoff, 6),
                "actual_val_fpr": round(val_fpr, 4),
                "actual_test_fpr": round(test_fpr, 4),
                "attack_recall": round(test_recall, 4),
                "precision": round(precision, 4),
                "f1_score": round(f1, 4),
                "alert_rate": round(alert_rate, 4),
                "alerts_per_1k_packets": round(alerts_per_1000, 2),
                "alerts_per_min_500fps": round(alerts_per_min_500fps, 1),
                "alerts_per_min_2000fps": round(alerts_per_min_2000fps, 1),
                "arp_recall": round(arp_rec, 4),
                "deauth_recall": round(deauth_rec, 4),
                "frag_recall": round(frag_rec, 4)
            })
            print(f"{det_name:25s} [{tgt['label']:5s}]: Val_FPR={val_fpr*100:.2f}%, Test_FPR={test_fpr*100:.2f}%, Recall={test_recall*100:.2f}%, ARP={arp_rec*100:.2f}%, Alerts/1k={alerts_per_1000:.1f}")

    df_calib = pd.DataFrame(calib_rows)
    df_calib.to_csv(RESULTS_DIR / "phase6_threshold_results.csv", index=False)
    print("\n[+] Saved phase6_threshold_results.csv")

    # Compute PR curves
    pr_rows = []
    for det_name, det_data in detectors.items():
        t_sc = det_data["te_scores"]
        precisions, recalls, thresholds = precision_recall_curve(y_bin, t_sc)
        # Sample 100 points for concise CSV persistence
        idx = np.linspace(0, len(thresholds)-1, 100, dtype=int)
        for i in idx:
            pr_rows.append({
                "detector": det_name,
                "threshold": float(thresholds[i]),
                "precision": round(float(precisions[i]), 4),
                "recall": round(float(recalls[i]), 4)
            })
    df_pr = pd.DataFrame(pr_rows)
    df_pr.to_csv(RESULTS_DIR / "phase6_precision_recall_curves.csv", index=False)
    print("[+] Saved phase6_precision_recall_curves.csv")

    # Configuration artifact
    cfg_data = {
        "calibration_dataset": "AWID2 reduced_train rows 40,000:50,000 (10,000 normal frames)",
        "evaluation_dataset": "AWID2 reduced_test (575,643 frames)",
        "targets_evaluated": [t["label"] for t in targets],
        "detectors": list(detectors.keys())
    }
    with open(CONFIGS_DIR / "phase6_threshold_config.json", "w") as f:
        json.dump(cfg_data, f, indent=2)
    print("[+] Saved phase6_threshold_config.json")

if __name__ == "__main__":
    main()
