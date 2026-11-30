import sys, os, time, json, psutil
from pathlib import Path
import pandas as pd
import numpy as np
import joblib
from scipy import stats
from sklearn.metrics import (
    roc_auc_score, average_precision_score, confusion_matrix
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
    # 1. Load schemas
    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]

    # 2. Paths
    AWID2_RAW_TRAIN = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")
    AWID2_RAW_TEST = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\features.parquet")
    AWID2_TEST_LABELS = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\labels_atk.parquet")

    # 3. Load models
    s75_dir = PROJECT_ROOT / "experiments/stage_7_5/models"
    if_model = joblib.load(s75_dir / "EXP-F_Track_1_iforest.joblib")
    pca_model = joblib.load(s75_dir / "EXP-D_Track_1_pca.joblib")

    # Load validation slice (10,000 normal records from reduced_train rows 40,000:50,000)
    pf_tr = pq.ParquetFile(AWID2_RAW_TRAIN)
    df_rg0 = pf_tr.read_row_group(0, columns=features_45).to_pandas()
    df_tr = df_rg0.iloc[:40000]
    df_val = df_rg0.iloc[40000:50000]

    # Preprocessing for Engine 1 (RobustScaler fit on training slice rows 0:40000)
    scaler_robust = RobustScaler()
    scaler_robust.fit(df_tr[features_45].values)

    val_e1_scaled = scaler_robust.transform(df_val[features_45].values)
    val_e1_scores = -if_model.score_samples(val_e1_scaled)

    val_e2_recon = pca_model.inverse_transform(pca_model.transform(df_val[cat_a].values))
    val_e2_scores = np.sum((df_val[cat_a].values - val_e2_recon)**2, axis=1)

    # Calibrate p99 thresholds on normal validation set
    p99_e1 = float(np.percentile(val_e1_scores, 99.0))
    p99_e2 = float(np.percentile(val_e2_scores, 99.0))
    print(f"Engine 1 (IF) Val p99: {p99_e1:.6f}")
    print(f"Engine 2 (PCA) Val p99: {p99_e2:.6f}")

    # 4. Load full test corpus
    t0 = time.time()
    df_te_feat = pd.read_parquet(AWID2_RAW_TEST, columns=features_45)
    df_te_atk = pd.read_parquet(AWID2_TEST_LABELS, columns=["label_atk"])
    y_atk = df_te_atk["label_atk"].values
    y_bin = (y_atk != "normal").astype(int)
    print(f"Test data loaded in {time.time()-t0:.2f}s: {len(y_bin):,} records, {y_bin.sum():,} attacks ({y_bin.mean()*100:.2f}%)")

    # Score full test corpus
    t_score = time.time()
    te_e1_scaled = scaler_robust.transform(df_te_feat[features_45].values)
    te_e1_raw = -if_model.score_samples(te_e1_scaled)

    te_e2_recon = pca_model.inverse_transform(pca_model.transform(df_te_feat[cat_a].values))
    te_e2_raw = np.sum((df_te_feat[cat_a].values - te_e2_recon)**2, axis=1)
    score_duration = time.time() - t_score
    throughput = len(y_bin) / score_duration
    print(f"Inference completed in {score_duration:.2f}s ({throughput:,.1f} pkts/s)")

    # Quantile mapping via searchsorted on sorted validation scores
    sorted_v1 = np.sort(val_e1_scores)
    sorted_v2 = np.sort(val_e2_scores)
    p_e1 = np.searchsorted(sorted_v1, te_e1_raw) / float(len(sorted_v1))
    p_e2 = np.searchsorted(sorted_v2, te_e2_raw) / float(len(sorted_v2))

    # 5. Define Arbitration Strategies
    strategies = {}

    # Strategy A: Engine 1 only
    strategies["A_Engine1_Only"] = {
        "score": p_e1,
        "pred": te_e1_raw >= p99_e1
    }

    # Strategy B: Engine 2 only
    strategies["B_Engine2_Only"] = {
        "score": p_e2,
        "pred": te_e2_raw >= p99_e2
    }

    # Strategy C: Maximum normalized anomaly score
    p_max = np.maximum(p_e1, p_e2)
    val_max = np.maximum(
        np.searchsorted(sorted_v1, val_e1_scores) / float(len(sorted_v1)),
        np.searchsorted(sorted_v2, val_e2_scores) / float(len(sorted_v2))
    )
    p99_max = float(np.percentile(val_max, 99.0))
    strategies["C_Max_Normalized"] = {
        "score": p_max,
        "pred": p_max >= p99_max
    }

    # Strategy D: Weighted normalized score (0.5 * p1 + 0.5 * p2)
    p_weighted = 0.5 * p_e1 + 0.5 * p_e2
    val_weighted = 0.5 * (np.searchsorted(sorted_v1, val_e1_scores) / float(len(sorted_v1))) + \
                   0.5 * (np.searchsorted(sorted_v2, val_e2_scores) / float(len(sorted_v2)))
    p99_weighted = float(np.percentile(val_weighted, 99.0))
    strategies["D_Weighted_Score"] = {
        "score": p_weighted,
        "pred": p_weighted >= p99_weighted
    }

    # Strategy E: Two-Engine OR Rule
    strategies["E_OR_Rule"] = {
        "score": p_max,
        "pred": (te_e1_raw >= p99_e1) | (te_e2_raw >= p99_e2)
    }

    # Strategy F: Two-Engine AND Rule
    strategies["F_AND_Rule"] = {
        "score": np.minimum(p_e1, p_e2),
        "pred": (te_e1_raw >= p99_e1) & (te_e2_raw >= p99_e2)
    }

    # Strategy G: Two-Stage Routing (Stage 1 Flood Filter + Stage 2 Sequence Specialist)
    pred_g = (te_e1_raw >= p99_e1) | (te_e2_raw >= p99_e2)
    strategies["G_TwoStage_Routing"] = {
        "score": p_max,
        "pred": pred_g
    }

    # 6. Evaluation metrics per strategy
    attack_subtypes = sorted(list(set(y_atk)))

    results_summary = []
    breakdown_results = {}

    for name, strat in strategies.items():
        sc = strat["score"]
        pr = strat["pred"]

        auc = float(roc_auc_score(y_bin, sc))
        ap = float(average_precision_score(y_bin, sc))

        cm = confusion_matrix(y_bin, pr)
        tn, fp, fn, tp = cm.ravel()

        precision = tp / max(1, tp + fp)
        recall = tp / max(1, tp + fn)
        f1 = 2 * precision * recall / max(1e-9, precision + recall)
        fpr = fp / max(1, fp + tn)
        fnr = fn / max(1, fn + tp)
        specificity = tn / max(1, tn + fp)
        alert_rate = (tp + fp) / float(len(y_bin))

        # Per-attack recall breakdown
        sub_recs = {}
        for atk in attack_subtypes:
            mask = (y_atk == atk)
            det = int(pr[mask].sum())
            tot = int(mask.sum())
            sub_recs[atk] = {
                "total": tot,
                "detected": det,
                "recall": round(float(det / tot), 4) if tot > 0 else 0.0
            }

        breakdown_results[name] = sub_recs

        row = {
            "strategy": name,
            "roc_auc": round(auc, 4),
            "average_precision": round(ap, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "specificity": round(specificity, 4),
            "fpr": round(fpr, 4),
            "fnr": round(fnr, 4),
            "alert_rate": round(alert_rate, 4),
            "tp": int(tp),
            "fp": int(fp),
            "tn": int(tn),
            "fn": int(fn),
            "arp_recall": sub_recs.get("arp", {}).get("recall", 0.0),
            "deauth_recall": sub_recs.get("deauthentication", {}).get("recall", 0.0),
            "disas_recall": sub_recs.get("disassociation", {}).get("recall", 0.0),
            "evil_twin_recall": sub_recs.get("evil_twin", {}).get("recall", 0.0),
            "frag_recall": sub_recs.get("fragmentation", {}).get("recall", 0.0),
            "hirte_recall": sub_recs.get("hirte", {}).get("recall", 0.0),
            "chop_chop_recall": sub_recs.get("chop_chop", {}).get("recall", 0.0)
        }
        results_summary.append(row)
        print(f"{name:20s}: AUC={auc:.4f}, Rec={recall*100:.2f}%, ARP={row['arp_recall']*100:.2f}%, Deauth={row['deauth_recall']*100:.2f}%, Frag={row['frag_recall']*100:.2f}%, FPR={fpr*100:.2f}%")

    # Save deliverables
    df_results = pd.DataFrame(results_summary)
    df_results.to_csv(RESULTS_DIR / "phase5_arbitration_results.csv", index=False)
    print(f"\n[+] Saved phase5_arbitration_results.csv")

    with open(RESULTS_DIR / "phase5_model_comparison.json", "w") as f:
        json.dump({"summary": results_summary, "breakdown": breakdown_results}, f, indent=2)
    print(f"[+] Saved phase5_model_comparison.json")

    config_data = {
        "engine1_model": "EXP-F_Track_1_iforest.joblib (Isolation Forest, 45 features, RobustScaler)",
        "engine2_model": "EXP-D_Track_1_pca.joblib (PCA Reconstruction, Category A features)",
        "validation_slice": "reduced_train rows 40000:50000 (10000 normal records)",
        "test_corpus": f"reduced_test ({len(y_bin)} records: {y_bin.sum()} attacks, {(y_bin==0).sum()} normal)",
        "p99_engine1": p99_e1,
        "p99_engine2": p99_e2,
        "p99_max": p99_max,
        "p99_weighted": p99_weighted,
        "inference_throughput_pkts_per_sec": round(throughput, 1)
    }
    with open(CONFIGS_DIR / "phase5_arbitration_config.json", "w") as f:
        json.dump(config_data, f, indent=2)
    print(f"[+] Saved phase5_arbitration_config.json")

if __name__ == "__main__":
    main()
