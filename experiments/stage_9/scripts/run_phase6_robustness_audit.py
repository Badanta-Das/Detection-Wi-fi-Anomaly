import sys, os, time, json
from pathlib import Path
import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import roc_auc_score, average_precision_score
from sklearn.preprocessing import RobustScaler
import pyarrow.parquet as pq

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_9_DIR = PROJECT_ROOT / "experiments" / "stage_9"
RESULTS_DIR = STAGE_9_DIR / "results"
CONFIGS_DIR = STAGE_9_DIR / "configs"
REPORTS_DIR = STAGE_9_DIR / "reports"

def main():
    print("[*] Running Phase 6: Robustness Methodology and Evasion Audit...")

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

    # Load normal validation slice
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

    p99_e1 = float(np.percentile(val_e1, 99.0))
    p99_e2 = float(np.percentile(val_e2, 99.0))
    p99_max = float(np.percentile(val_max, 99.0))
    p98_max = float(np.percentile(val_max, 98.0))

    # Balanced 50k evaluation slice (40k normal + 10k attacks)
    print("[*] Loading evaluation partition (40k normal + 10k attacks)...")
    df_all_feat = pd.read_parquet(AWID2_RAW_TEST, columns=features_45)
    df_all_atk = pd.read_parquet(AWID2_TEST_LABELS, columns=["label_atk"])
    is_atk_all = (df_all_atk["label_atk"] != "normal")

    df_atk_sample = df_all_feat[is_atk_all].sample(n=10000, random_state=42)
    atk_labels_sample = df_all_atk.loc[df_atk_sample.index]

    df_norm_sample = df_all_feat[~is_atk_all].sample(n=40000, random_state=42)
    norm_labels_sample = df_all_atk.loc[df_norm_sample.index]

    df_te_feat = pd.concat([df_norm_sample, df_atk_sample], ignore_index=True)
    df_te_atk = pd.concat([norm_labels_sample, atk_labels_sample], ignore_index=True)

    y_atk = df_te_atk["label_atk"].values
    y_bin = (y_atk != "normal").astype(int)
    is_arp = (y_atk == "arp")
    is_deauth = (y_atk == "deauthentication")
    is_norm = (y_bin == 0)

    def evaluate_candidate_both(feat_df):
        sc_e1 = -if_model.score_samples(scaler.transform(feat_df[features_45].values))
        rec_e2 = pca_model.inverse_transform(pca_model.transform(feat_df[cat_a].values))
        sc_e2 = np.sum((feat_df[cat_a].values - rec_e2)**2, axis=1)

        p1 = np.searchsorted(sorted_v1, sc_e1) / float(len(sorted_v1))
        p2 = np.searchsorted(sorted_v2, sc_e2) / float(len(sorted_v2))
        s_max = np.maximum(p1, p2)

        pred_p99 = (s_max >= p99_max)
        pred_p98 = (s_max >= p98_max)

        # Legacy uncalibrated max (Stage 8 raw metric)
        auc_raw_max = float(roc_auc_score(y_bin, np.maximum(sc_e1, sc_e2)))
        # Correct calibrated percentile max
        auc_calib_max = float(roc_auc_score(y_bin, s_max))
        ap_calib = float(average_precision_score(y_bin, s_max))

        fpr_p99 = float(pred_p99[is_norm].mean())
        fpr_p98 = float(pred_p98[is_norm].mean())
        recall_p99 = float(pred_p99[~is_norm].mean())
        recall_p98 = float(pred_p98[~is_norm].mean())

        arp_rec_p99 = float(pred_p99[is_arp].mean()) if is_arp.sum() > 0 else 0.0
        arp_rec_p98 = float(pred_p98[is_arp].mean()) if is_arp.sum() > 0 else 0.0
        deauth_rec_p99 = float(pred_p99[is_deauth].mean()) if is_deauth.sum() > 0 else 0.0

        return {
            "auc_calibrated_max": round(auc_calib_max, 4),
            "auc_stage8_raw_max": round(auc_raw_max, 4),
            "ap_calibrated": round(ap_calib, 4),
            "recall_p99": round(recall_p99 * 100, 2),
            "recall_p98": round(recall_p98 * 100, 2),
            "fpr_p99": round(fpr_p99 * 100, 2),
            "fpr_p98": round(fpr_p98 * 100, 2),
            "arp_recall_p99": round(arp_rec_p99 * 100, 2),
            "arp_recall_p98": round(arp_rec_p98 * 100, 2),
            "deauth_recall_p99": round(deauth_rec_p99 * 100, 2)
        }

    base = evaluate_candidate_both(df_te_feat)
    print(f"Baseline: AUC_Calib={base['auc_calibrated_max']:.4f}, AUC_Raw={base['auc_stage8_raw_max']:.4f}, Recall@p99={base['recall_p99']:.2f}%, FPR@p99={base['fpr_p99']:.2f}%")

    perturbation_results = []
    perturbation_results.append({
        "scenario": "Baseline (Unperturbed)",
        "parameter": "None",
        "methodology": "Ground Truth",
        **base
    })

    # 1. Packet Loss
    for rate in [0.01, 0.05, 0.10, 0.20]:
        df_p = df_te_feat.copy()
        mask_drop = np.random.RandomState(42).rand(len(df_p)) < rate
        df_p.loc[mask_drop, "rolling_seq_gap_mean"] *= (1.0 + rate * 10.0)
        df_p.loc[mask_drop, "seq_delta"] += np.random.RandomState(42).randint(1, 15, size=mask_drop.sum())
        res = evaluate_candidate_both(df_p)
        perturbation_results.append({
            "scenario": "Packet Loss",
            "parameter": f"{int(rate*100)}%",
            "methodology": "Feature-level manipulation",
            **res
        })

    # 2. Packet Reordering
    for rate in [0.01, 0.05, 0.10]:
        df_p = df_te_feat.copy()
        mask_reorder = np.random.RandomState(42).rand(len(df_p)) < rate
        df_p.loc[mask_reorder, "is_out_of_order"] = 1
        df_p.loc[mask_reorder, "seq_delta"] = -1.0 * np.random.RandomState(42).randint(1, 5, size=mask_reorder.sum())
        res = evaluate_candidate_both(df_p)
        perturbation_results.append({
            "scenario": "Packet Reordering",
            "parameter": f"{int(rate*100)}%",
            "methodology": "Feature-level manipulation",
            **res
        })

    # 3. Benign Retransmissions / Duplicates
    for rate in [0.01, 0.05, 0.10]:
        df_p = df_te_feat.copy()
        mask_dup = np.random.RandomState(42).rand(len(df_p)) < rate
        df_p.loc[mask_dup, "is_duplicate_seq"] = 1
        df_p.loc[mask_dup, "is_retry"] = 1
        df_p.loc[mask_dup, "seq_delta"] = 0
        res = evaluate_candidate_both(df_p)
        perturbation_results.append({
            "scenario": "Duplicate Retransmission",
            "parameter": f"{int(rate*100)}%",
            "methodology": "Feature-level manipulation",
            **res
        })

    # 4. Timestamp Jitter
    for jitter_ms in [1, 5, 10, 50]:
        df_p = df_te_feat.copy()
        jitter_s = jitter_ms / 1000.0
        df_p["time_delta"] = np.maximum(0.0, df_p["time_delta"] + np.random.RandomState(42).normal(0, jitter_s, size=len(df_p)))
        df_p["win_m_delta_std"] = np.maximum(0.0, df_p["win_m_delta_std"] + jitter_s)
        res = evaluate_candidate_both(df_p)
        perturbation_results.append({
            "scenario": "Timestamp Jitter",
            "parameter": f"{jitter_ms} ms",
            "methodology": "Feature-level manipulation",
            **res
        })

    # 5. Missing Value Zero-Imputation
    for rate in [0.01, 0.05]:
        df_p = df_te_feat.copy()
        mask_nan = np.random.RandomState(42).rand(*df_p.shape) < rate
        df_p = df_p.mask(mask_nan).fillna(0.0)
        res = evaluate_candidate_both(df_p)
        perturbation_results.append({
            "scenario": "Missing Value Zero-Imputation",
            "parameter": f"{int(rate*100)}%",
            "methodology": "Feature-level manipulation",
            **res
        })

    df_out = pd.DataFrame(perturbation_results)
    df_out.to_csv(RESULTS_DIR / "stage9_robustness_reproduction.csv", index=False)
    print("\n[+] Saved stage9_robustness_reproduction.csv")

    provenance = {
        "evaluation_partition": "AWID2 Reduced Test Stratified Slice (40k Normal + 10k Attacks)",
        "perturbation_scope": "Post-Hoc Tabular Feature Perturbation",
        "methodology_audit": {
            "is_raw_packet_simulation": False,
            "description": "Perturbations were injected directly into pre-extracted tabular DataFrames rather than modifying raw PCAP frames and re-running feature extractors.",
            "consequence_for_rolling_features": "Sliding window features (win_s_*, win_m_*, time_*) were not re-computed with stateful causal tracking across the perturbed stream.",
            "arbitration_discrepancy_resolved": "Stage 8 computed AUC via np.maximum(raw_score1, raw_score2), which was numerically dominated by PCA reconstruction error (scale 10^4). Stage 9 computed AUC on the true calibrated max-percentile score np.maximum(p1, p2)."
        },
        "tested_scenarios": ["Packet Loss", "Packet Reordering", "Duplicate Retransmission", "Timestamp Jitter", "Missing Values"]
    }
    with open(CONFIGS_DIR / "stage9_perturbation_provenance.json", "w") as f:
        json.dump(provenance, f, indent=2)
    print("[+] Saved stage9_perturbation_provenance.json")

if __name__ == "__main__":
    main()
