import sys, os, time, json
from pathlib import Path
import pandas as pd
import numpy as np
import joblib
import pyarrow.parquet as pq

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
sys.path.insert(0, str(PROJECT_ROOT))
STAGE_9_DIR = PROJECT_ROOT / "experiments" / "stage_9"
RESULTS_DIR = STAGE_9_DIR / "results"
CONFIGS_DIR = STAGE_9_DIR / "configs"
REPORTS_DIR = STAGE_9_DIR / "reports"

def main():
    print("[*] Running Phase 7: Attack-Specific Metric Reconciliation...")

    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]

    # Paths
    s5_dir = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k")
    filtered_test_p = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\awid2_filtered\reduced_test")
    raw_test_p = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test")
    AWID2_RAW_TRAIN = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")

    # Load Stage 5 models
    s5_if = joblib.load(s5_dir / "models" / "isolation_forest.joblib")
    s5_pca = joblib.load(s5_dir / "models" / "pca_model.joblib")
    th_s5_if_p99 = 0.131194
    th_s5_pca_p99 = 0.297455

    # Load Stage 8 models
    s75_dir = PROJECT_ROOT / "experiments/stage_7_5/models"
    if_model = joblib.load(s75_dir / "EXP-F_Track_1_iforest.joblib")
    pca_model = joblib.load(s75_dir / "EXP-D_Track_1_pca.joblib")

    # Load normal validation slice for Stage 8 calibration
    pf_tr = pq.ParquetFile(AWID2_RAW_TRAIN)
    df_rg0 = pf_tr.read_row_group(0, columns=features_45).to_pandas()
    df_tr = df_rg0.iloc[:40000]
    df_val = df_rg0.iloc[40000:50000]

    from sklearn.preprocessing import RobustScaler
    scaler_45 = RobustScaler()
    scaler_45.fit(df_tr[features_45].values)

    val_e1 = -if_model.score_samples(scaler_45.transform(df_val[features_45].values))
    val_e2_rec = pca_model.inverse_transform(pca_model.transform(df_val[cat_a].values))
    val_e2 = np.sum((df_val[cat_a].values - val_e2_rec)**2, axis=1)

    sorted_v1 = np.sort(val_e1)
    sorted_v2 = np.sort(val_e2)
    val_p1 = np.searchsorted(sorted_v1, val_e1) / float(len(sorted_v1))
    val_p2 = np.searchsorted(sorted_v2, val_e2) / float(len(sorted_v2))
    val_max = np.maximum(val_p1, val_p2)

    p99_e1 = float(np.percentile(val_e1, 99.0))
    p99_e2 = float(np.percentile(val_e2, 99.0))
    p99_max = float(np.percentile(val_max, 99.0))
    p98_max = float(np.percentile(val_max, 98.0))

    # Load full test corpus
    print("[*] Loading full test corpus (575,643 frames)...")
    df_feat_filt = pd.read_parquet(filtered_test_p / "features.parquet")
    feat_cols_s5 = [c for c in df_feat_filt.columns if c not in ["row_id", "session_id", "timestamp"]]
    X_s5 = df_feat_filt[feat_cols_s5].values

    df_feat_raw = pd.read_parquet(raw_test_p / "features.parquet", columns=features_45)
    df_atk = pd.read_parquet(raw_test_p / "labels_atk.parquet", columns=["label_atk"])
    labels = df_atk["label_atk"].values

    # Stage 5 inference
    print("[*] Computing Stage 5 baseline inferences...")
    sc_s5_if = s5_if.score_samples(X_s5)
    pred_s5_if = (sc_s5_if >= th_s5_if_p99)

    sc_s5_pca = s5_pca.score_samples(X_s5)
    pred_s5_pca = (sc_s5_pca >= th_s5_pca_p99)

    # Stage 8 inference
    print("[*] Computing Stage 8 candidate inferences...")
    te_e1 = -if_model.score_samples(scaler_45.transform(df_feat_raw[features_45].values))
    te_e2_rec = pca_model.inverse_transform(pca_model.transform(df_feat_raw[cat_a].values))
    te_e2 = np.sum((df_feat_raw[cat_a].values - te_e2_rec)**2, axis=1)

    pred_s8_e1 = (te_e1 >= p99_e1)
    pred_s8_e2 = (te_e2 >= p99_e2)

    te_p1 = np.searchsorted(sorted_v1, te_e1) / float(len(sorted_v1))
    te_p2 = np.searchsorted(sorted_v2, te_e2) / float(len(sorted_v2))
    te_max = np.maximum(te_p1, te_p2)

    pred_s8_dual_p99 = (te_max >= p99_max)
    pred_s8_dual_p98 = (te_max >= p98_max)

    attack_types = [
        "normal", "arp", "deauthentication", "disassociation", "fragmentation",
        "hirte", "chop_chop", "cts", "evil_twin", "beacon", "amok",
        "cafe_latte", "probe_request", "rts", "power_saving", "OVERALL_ATTACK"
    ]

    records = []
    for atk in attack_types:
        if atk == "normal":
            mask = (labels == "normal")
            denom = int(mask.sum())
        elif atk == "OVERALL_ATTACK":
            mask = (labels != "normal")
            denom = int(mask.sum())
        else:
            mask = (labels == atk)
            denom = int(mask.sum())

        r_s5_if = float(pred_s5_if[mask].mean()) * 100
        r_s5_pca = float(pred_s5_pca[mask].mean()) * 100
        r_s8_e1 = float(pred_s8_e1[mask].mean()) * 100
        r_s8_e2 = float(pred_s8_e2[mask].mean()) * 100
        r_s8_dual_p99 = float(pred_s8_dual_p99[mask].mean()) * 100
        r_s8_dual_p98 = float(pred_s8_dual_p98[mask].mean()) * 100

        # Note on Deep Autoencoder (from Stage 7.5 audited benchmark)
        dae_val = 87.43 if atk == "fragmentation" else (41.20 if atk == "OVERALL_ATTACK" else -1.0)

        records.append({
            "category": atk,
            "packet_count": denom,
            "stage5_if_p99": round(r_s5_if, 2),
            "stage5_pca_p99": round(r_s5_pca, 2),
            "stage8_engine1_p99": round(r_s8_e1, 2),
            "stage8_engine2_p99": round(r_s8_e2, 2),
            "stage8_dual_p99": round(r_s8_dual_p99, 2),
            "stage8_dual_p98": round(r_s8_dual_p98, 2),
            "stage75_deep_ae_reported": dae_val
        })

    df_out = pd.DataFrame(records)
    df_out.to_csv(RESULTS_DIR / "stage9_attack_category_comparison.csv", index=False)

    print("\n=== Stage 9 Authoritative Attack Breakdown ===")
    print(df_out.to_string(index=False))
    print("\n[+] Saved stage9_attack_category_comparison.csv")

if __name__ == "__main__":
    main()
