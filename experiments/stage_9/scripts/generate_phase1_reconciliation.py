import sys, os, time, json
from pathlib import Path
import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import average_precision_score, roc_auc_score, confusion_matrix
from sklearn.preprocessing import RobustScaler
import pyarrow.parquet as pq

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
sys.path.insert(0, str(PROJECT_ROOT))
STAGE_9_DIR = PROJECT_ROOT / "experiments" / "stage_9"
RESULTS_DIR = STAGE_9_DIR / "results"
CONFIGS_DIR = STAGE_9_DIR / "configs"
REPORTS_DIR = STAGE_9_DIR / "reports"

def main():
    print("[*] Generating Phase 1 Master Metric Reconciliation...")

    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]

    # Models
    s5_dir = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k")
    s5_if = joblib.load(s5_dir / "models" / "isolation_forest.joblib")
    s5_pca = joblib.load(s5_dir / "models" / "pca_model.joblib")

    s75_dir = PROJECT_ROOT / "experiments/stage_7_5/models"
    if_s8 = joblib.load(s75_dir / "EXP-F_Track_1_iforest.joblib")
    pca_s8 = joblib.load(s75_dir / "EXP-D_Track_1_pca.joblib")

    # Scaler for S8
    AWID2_RAW_TRAIN = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")
    pf_tr = pq.ParquetFile(AWID2_RAW_TRAIN)
    df_tr = pf_tr.read_row_group(0, columns=features_45).to_pandas().iloc[:40000]
    df_val = pf_tr.read_row_group(0, columns=features_45).to_pandas().iloc[40000:50000]
    scaler = RobustScaler()
    scaler.fit(df_tr.values)

    val_e1 = -if_s8.score_samples(scaler.transform(df_val.values))
    val_e2_rec = pca_s8.inverse_transform(pca_s8.transform(df_val[cat_a].values))
    val_e2 = np.sum((df_val[cat_a].values - val_e2_rec)**2, axis=1)
    sorted_v1 = np.sort(val_e1)
    sorted_v2 = np.sort(val_e2)
    val_p1 = np.searchsorted(sorted_v1, val_e1) / float(len(sorted_v1))
    val_p2 = np.searchsorted(sorted_v2, val_e2) / float(len(sorted_v2))
    p99_max = float(np.percentile(np.maximum(val_p1, val_p2), 99.0))

    # Test corpus paths
    filtered_test_p = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\awid2_filtered\reduced_test")
    raw_test_p = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test")

    df_feat_filt = pd.read_parquet(filtered_test_p / "features.parquet")
    df_lbl_filt = pd.read_parquet(filtered_test_p / "labels_cls.parquet")
    df_atk_raw = pd.read_parquet(raw_test_p / "labels_atk.parquet")
    df_feat_raw = pd.read_parquet(raw_test_p / "features.parquet", columns=features_45)

    feat_cols = [c for c in df_feat_filt.columns if c not in ["row_id", "session_id", "timestamp"]]

    # Population 1: Authentic Stage 5 Sample (50,000 rows)
    test_ids_path = s5_dir / "samples" / "test_sample_row_ids.parquet"
    test_ids = pd.read_parquet(test_ids_path)["row_id"].values
    mask_s5 = df_feat_filt["row_id"].isin(test_ids)

    X_pop1_filt = df_feat_filt.loc[mask_s5, feat_cols].values
    X_pop1_raw = df_feat_raw.iloc[test_ids].values
    y_pop1 = (df_lbl_filt.loc[mask_s5, "label_cls"] != "normal").astype(int).values

    # Population 2: Stratified Sample (60,000 rows)
    is_atk_all = df_atk_raw["label_atk"] != "normal"
    df_atk_raw_rows = df_feat_raw[is_atk_all]
    lbl_atk_raw_rows = df_atk_raw[is_atk_all]
    df_norm_raw_rows = df_feat_raw[~is_atk_all].sample(n=15142, random_state=42)
    lbl_norm_raw_rows = df_atk_raw.loc[df_norm_raw_rows.index]

    X_pop2_raw = pd.concat([df_norm_raw_rows, df_atk_raw_rows], ignore_index=True)
    y_pop2 = (pd.concat([lbl_norm_raw_rows, lbl_atk_raw_rows], ignore_index=True)["label_atk"] != "normal").astype(int).values

    df_atk_filt_rows = df_feat_filt[is_atk_all]
    df_norm_filt_rows = df_feat_filt.loc[df_norm_raw_rows.index]
    X_pop2_filt = pd.concat([df_norm_filt_rows, df_atk_filt_rows], ignore_index=True)[feat_cols].values

    # Population 3: Full Corpus (575,643 rows)
    X_pop3_filt = df_feat_filt[feat_cols].values
    X_pop3_raw = df_feat_raw.values
    y_pop3 = (df_lbl_filt["label_cls"] != "normal").astype(int).values
    y_pop3_atk = df_atk_raw["label_atk"].values

    # Function to evaluate all models on a given population
    def evaluate_models_on_pop(X_filt, X_raw, y_bin, pop_name):
        # Stage 5 IF (properly scaled)
        sc_s5_if = s5_if.score_samples(X_filt)
        auc_s5_if = roc_auc_score(y_bin, sc_s5_if)
        ap_s5_if = average_precision_score(y_bin, sc_s5_if)
        rec_s5_if_p95 = (sc_s5_if >= 0.006590)[y_bin == 1].mean()
        rec_s5_if_p99 = (sc_s5_if >= 0.131194)[y_bin == 1].mean()
        fpr_s5_if_p95 = (sc_s5_if >= 0.006590)[y_bin == 0].mean()
        fpr_s5_if_p99 = (sc_s5_if >= 0.131194)[y_bin == 0].mean()

        # Stage 5 PCA (properly scaled)
        sc_s5_pca = s5_pca.score_samples(X_filt)
        auc_s5_pca = roc_auc_score(y_bin, sc_s5_pca)
        ap_s5_pca = average_precision_score(y_bin, sc_s5_pca)

        # Stage 8 Engine 1 (IF)
        sc_s8_if = -if_s8.score_samples(scaler.transform(X_raw))
        auc_s8_if = roc_auc_score(y_bin, sc_s8_if)
        ap_s8_if = average_precision_score(y_bin, sc_s8_if)

        # Stage 8 Engine 2 (PCA Invariant)
        idx_cat_a = [features_45.index(c) for c in cat_a]
        rec_s8_pca = pca_s8.inverse_transform(pca_s8.transform(X_raw[:, idx_cat_a]))
        sc_s8_pca = np.sum((X_raw[:, idx_cat_a] - rec_s8_pca)**2, axis=1)
        auc_s8_pca = roc_auc_score(y_bin, sc_s8_pca)
        ap_s8_pca = average_precision_score(y_bin, sc_s8_pca)

        # Stage 8 Dual-Engine (Max-Percentile)
        p1 = np.searchsorted(sorted_v1, sc_s8_if) / float(len(sorted_v1))
        p2 = np.searchsorted(sorted_v2, sc_s8_pca) / float(len(sorted_v2))
        sc_s8_max = np.maximum(p1, p2)
        auc_s8_max = roc_auc_score(y_bin, sc_s8_max)
        ap_s8_max = average_precision_score(y_bin, sc_s8_max)

        rec_s8_max_p99 = (sc_s8_max >= p99_max)[y_bin == 1].mean()
        fpr_s8_max_p99 = (sc_s8_max >= p99_max)[y_bin == 0].mean()

        return [
            {
                "population": pop_name,
                "total_rows": len(y_bin),
                "attack_prevalence": round(float(y_bin.mean() * 100), 2),
                "model": "Stage 5 Isolation Forest (Properly Scaled)",
                "roc_auc": round(float(auc_s5_if), 4),
                "average_precision": round(float(ap_s5_if), 4),
                "recall_p95": round(float(rec_s5_if_p95), 4),
                "recall_p99": round(float(rec_s5_if_p99), 4),
                "fpr_p95": round(float(fpr_s5_if_p95), 4),
                "fpr_p99": round(float(fpr_s5_if_p99), 4)
            },
            {
                "population": pop_name,
                "total_rows": len(y_bin),
                "attack_prevalence": round(float(y_bin.mean() * 100), 2),
                "model": "Stage 5 PCA Reconstruction (Properly Scaled)",
                "roc_auc": round(float(auc_s5_pca), 4),
                "average_precision": round(float(ap_s5_pca), 4),
                "recall_p95": round(float((sc_s5_pca >= 0.316364)[y_bin==1].mean()), 4),
                "recall_p99": round(float((sc_s5_pca >= 0.869871)[y_bin==1].mean()), 4),
                "fpr_p95": round(float((sc_s5_pca >= 0.316364)[y_bin==0].mean()), 4),
                "fpr_p99": round(float((sc_s5_pca >= 0.869871)[y_bin==0].mean()), 4)
            },
            {
                "population": pop_name,
                "total_rows": len(y_bin),
                "attack_prevalence": round(float(y_bin.mean() * 100), 2),
                "model": "Stage 8 Engine 1 (Isolation Forest 45f)",
                "roc_auc": round(float(auc_s8_if), 4),
                "average_precision": round(float(ap_s8_if), 4),
                "recall_p95": round(float((sc_s8_if >= np.percentile(val_e1, 95.0))[y_bin==1].mean()), 4),
                "recall_p99": round(float((sc_s8_if >= np.percentile(val_e1, 99.0))[y_bin==1].mean()), 4),
                "fpr_p95": round(float((sc_s8_if >= np.percentile(val_e1, 95.0))[y_bin==0].mean()), 4),
                "fpr_p99": round(float((sc_s8_if >= np.percentile(val_e1, 99.0))[y_bin==0].mean()), 4)
            },
            {
                "population": pop_name,
                "total_rows": len(y_bin),
                "attack_prevalence": round(float(y_bin.mean() * 100), 2),
                "model": "Stage 8 Engine 2 (Invariant PCA 23f)",
                "roc_auc": round(float(auc_s8_pca), 4),
                "average_precision": round(float(ap_s8_pca), 4),
                "recall_p95": round(float((sc_s8_pca >= np.percentile(val_e2, 95.0))[y_bin==1].mean()), 4),
                "recall_p99": round(float((sc_s8_pca >= np.percentile(val_e2, 99.0))[y_bin==1].mean()), 4),
                "fpr_p95": round(float((sc_s8_pca >= np.percentile(val_e2, 95.0))[y_bin==0].mean()), 4),
                "fpr_p99": round(float((sc_s8_pca >= np.percentile(val_e2, 99.0))[y_bin==0].mean()), 4)
            },
            {
                "population": pop_name,
                "total_rows": len(y_bin),
                "attack_prevalence": round(float(y_bin.mean() * 100), 2),
                "model": "Stage 8 Dual-Engine (Max-Percentile Arbitrated)",
                "roc_auc": round(float(auc_s8_max), 4),
                "average_precision": round(float(ap_s8_max), 4),
                "recall_p95": round(float((sc_s8_max >= 0.95)[y_bin==1].mean()), 4),
                "recall_p99": round(float(rec_s8_max_p99), 4),
                "fpr_p95": round(float((sc_s8_max >= 0.95)[y_bin==0].mean()), 4),
                "fpr_p99": round(float(fpr_s8_max_p99), 4)
            }
        ]

    reconciled_rows = []
    reconciled_rows.extend(evaluate_models_on_pop(X_pop1_filt, X_pop1_raw, y_pop1, "Pop 1: Stage 5 Sample (50k)"))
    reconciled_rows.extend(evaluate_models_on_pop(X_pop2_filt, X_pop2_raw.values, y_pop2, "Pop 2: Stratified Sample (60k)"))
    reconciled_rows.extend(evaluate_models_on_pop(X_pop3_filt, X_pop3_raw, y_pop3, "Pop 3: Full Corpus (575k)"))

    df_recon = pd.DataFrame(reconciled_rows)
    df_recon.to_csv(RESULTS_DIR / "stage9_metric_reconciliation.csv", index=False)
    print("[+] Saved stage9_metric_reconciliation.csv")

    pop_manifest = {
        "population_1_stage5_sample": {
            "source_parquet": "processed/awid2_filtered/reduced_test/features.parquet",
            "row_ids_parquet": "experiments/stage_5_baseline_50k/samples/test_sample_row_ids.parquet",
            "total_records": 50000,
            "attack_records": int(y_pop1.sum()),
            "normal_records": int((y_pop1 == 0).sum()),
            "attack_prevalence_pct": 7.82,
            "sampling_method": "Deterministic uniform random without replacement (seed 42)"
        },
        "population_2_stratified_sample": {
            "source_parquet": "processed/reduced_test/features.parquet",
            "total_records": 60000,
            "attack_records": int(y_pop2.sum()),
            "normal_records": int((y_pop2 == 0).sum()),
            "attack_prevalence_pct": 74.76,
            "sampling_method": "All 44,858 attacks + 15,142 sampled normal frames (seed 42)"
        },
        "population_3_full_corpus": {
            "source_parquet": "processed/reduced_test/features.parquet",
            "total_records": 575643,
            "attack_records": int(y_pop3.sum()),
            "normal_records": int((y_pop3 == 0).sum()),
            "attack_prevalence_pct": 7.79,
            "sampling_method": "100% complete partition, zero downsampling"
        }
    }
    with open(CONFIGS_DIR / "stage9_evaluation_population_manifest.json", "w") as f:
        json.dump(pop_manifest, f, indent=2)
    print("[+] Saved stage9_evaluation_population_manifest.json")

if __name__ == "__main__":
    main()
