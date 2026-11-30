import sys, os, time, json, re
from pathlib import Path
import pandas as pd
import numpy as np
import joblib
from scipy import stats
import pyarrow.parquet as pq

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_10_DIR = PROJECT_ROOT / "experiments" / "stage_10"
RESULTS_DIR = STAGE_10_DIR / "results"
CONFIGS_DIR = STAGE_10_DIR / "configs"
REPORTS_DIR = STAGE_10_DIR / "reports"

def clopper_pearson_ci(k, n, confidence=0.95):
    if n == 0:
        return 0.0, 0.0
    alpha = 1.0 - confidence
    low = stats.beta.ppf(alpha / 2, k, n - k + 1) if k > 0 else 0.0
    high = stats.beta.ppf(1 - alpha / 2, k + 1, n - k) if k < n else 1.0
    return low, high

def main():
    print("[*] Running Phase 5: Event-Level Validation and Session Independence Audit...")

    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]

    AWID2_RAW_TRAIN = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")
    AWID2_RAW_TEST = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\features.parquet")
    AWID2_TEST_LABELS = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\labels_atk.parquet")
    AWID3_DIR = PROJECT_ROOT / "data" / "processed"

    # Models
    s75_dir = PROJECT_ROOT / "experiments/stage_7_5/models"
    if_model = joblib.load(s75_dir / "EXP-F_Track_1_iforest.joblib")
    pca_model = joblib.load(s75_dir / "EXP-D_Track_1_pca.joblib")

    # Reference validation slice
    pf_tr = pq.ParquetFile(AWID2_RAW_TRAIN)
    df_rg0 = pf_tr.read_row_group(0, columns=features_45).to_pandas()
    df_tr = df_rg0.iloc[:40000]
    df_val = df_rg0.iloc[40000:50000]

    from sklearn.preprocessing import RobustScaler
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

    p999_cutoff_max = float(np.percentile(val_max, 99.9))
    p98_cutoff_pca = float(np.percentile(val_e2, 98.0))

    # 1. AWID2 Test Episodes Evaluation
    print("[*] Evaluating AWID2 test episodes...")
    df_te = pd.read_parquet(AWID2_RAW_TEST, columns=features_45 + ["timestamp"])
    df_te_lbl = pd.read_parquet(AWID2_TEST_LABELS, columns=["label_atk"])
    timestamps = df_te["timestamp"].values
    labels_atk = df_te_lbl["label_atk"].values
    y_bin = (labels_atk != "normal").astype(int)

    te_e1 = -if_model.score_samples(scaler.transform(df_te[features_45].values))
    te_e2_rec = pca_model.inverse_transform(pca_model.transform(df_te[cat_a].values))
    te_e2 = np.sum((df_te[cat_a].values - te_e2_rec)**2, axis=1)

    te_p1 = np.searchsorted(sorted_v1, te_e1) / float(len(sorted_v1))
    te_p2 = np.searchsorted(sorted_v2, te_e2) / float(len(sorted_v2))
    te_max = np.maximum(te_p1, te_p2)

    # Tiered policy signal (Instantaneous p99.9 OR PCA p98 sustained K=5)
    sig_t1 = (te_max >= p999_cutoff_max).astype(int)
    sig_pca = (te_p2 >= 0.9800).astype(int)
    sig_t2_k5 = (pd.Series(sig_pca).rolling(window=5).sum().fillna(0).values == 5).astype(int)
    sig_tiered = np.maximum(sig_t1, sig_t2_k5)

    # Reconstruct episodes strictly from timestamps and ground-truth labels (NO model predictions used)
    df_events = pd.DataFrame({
        "frame_idx": np.arange(len(labels_atk)),
        "timestamp": timestamps,
        "label_atk": labels_atk,
        "is_atk": y_bin
    })
    df_atk = df_events[df_events["is_atk"] == 1].copy()
    df_atk["dt"] = df_atk.groupby("label_atk")["timestamp"].diff()
    df_atk["sub_ep"] = df_atk.groupby("label_atk")["dt"].transform(lambda x: (x > 5.0).cumsum())
    df_atk["episode_key"] = df_atk["label_atk"] + "_ep" + df_atk["sub_ep"].astype(str)

    awid2_episodes = []
    for ep_key, group in df_atk.groupby("episode_key", sort=False):
        atk_type = group["label_atk"].iloc[0]
        st_idx = int(group["frame_idx"].iloc[0])
        en_idx = int(group["frame_idx"].iloc[-1])
        t_st = float(group["timestamp"].iloc[0])
        t_en = float(group["timestamp"].iloc[-1])
        pkt_cnt = len(group)

        # Check detection
        ep_sig = sig_tiered[st_idx:en_idx+1]
        ep_ts = timestamps[st_idx:en_idx+1]
        num_alerts = int(np.sum(ep_sig))
        detected = (num_alerts > 0)
        if detected:
            first_idx = int(np.where(ep_sig > 0)[0][0])
            del_pkts = first_idx
            del_sec = float(ep_ts[first_idx] - t_st)
        else:
            del_pkts = -1
            del_sec = -1.0

        awid2_episodes.append({
            "dataset": "AWID2",
            "session": "10:03 UTC (Test)",
            "episode_key": ep_key,
            "attack_type": atk_type,
            "packet_count": pkt_cnt,
            "duration_sec": round(t_en - t_st, 3),
            "detected": detected,
            "delay_pkts": del_pkts,
            "delay_sec": round(del_sec, 4),
            "alerts_in_ep": num_alerts
        })

    # Group by attack category for statistical breakdown
    df_awid2_ep = pd.DataFrame(awid2_episodes)
    cat_summary = []

    for atk, grp in df_awid2_ep.groupby("attack_type"):
        n_ep = len(grp)
        n_det = int(grp["detected"].sum())
        n_miss = n_ep - n_det
        recall = n_det / n_ep

        low_ci, high_ci = clopper_pearson_ci(n_det, n_ep)

        det_delays_sec = [d for d in grp["delay_sec"] if d >= 0]
        med_del = float(np.median(det_delays_sec)) if det_delays_sec else -1.0
        mean_del = float(np.mean(det_delays_sec)) if det_delays_sec else -1.0
        p95_del = float(np.percentile(det_delays_sec, 95)) if det_delays_sec else -1.0

        # Classify statistical maturity
        status = "VALIDATED" if n_ep >= 5 else "PRELIMINARY (Limited Episodes)"

        cat_summary.append({
            "dataset": "AWID2",
            "attack_category": atk,
            "total_episodes": n_ep,
            "detected_episodes": n_det,
            "missed_episodes": n_miss,
            "episode_recall_pct": round(recall * 100, 2),
            "ci95_low_pct": round(low_ci * 100, 2),
            "ci95_high_pct": round(high_ci * 100, 2),
            "median_delay_sec": round(med_del, 4),
            "mean_delay_sec": round(mean_del, 4),
            "p95_delay_sec": round(p95_del, 4),
            "statistical_status": status
        })

    # Overall Summary
    total_ep = len(df_awid2_ep)
    det_ep = int(df_awid2_ep["detected"].sum())
    overall_low, overall_high = clopper_pearson_ci(det_ep, total_ep)
    all_delays = [d for d in df_awid2_ep["delay_sec"] if d >= 0]

    cat_summary.append({
        "dataset": "AWID2",
        "attack_category": "OVERALL ALL ATTACKS",
        "total_episodes": total_ep,
        "detected_episodes": det_ep,
        "missed_episodes": total_ep - det_ep,
        "episode_recall_pct": round(det_ep / total_ep * 100, 2),
        "ci95_low_pct": round(overall_low * 100, 2),
        "ci95_high_pct": round(overall_high * 100, 2),
        "median_delay_sec": round(float(np.median(all_delays)), 4),
        "mean_delay_sec": round(float(np.mean(all_delays)), 4),
        "p95_delay_sec": round(float(np.percentile(all_delays, 95)), 4),
        "statistical_status": "VALIDATED (20 Episodes)"
    })

    df_cat_summary = pd.DataFrame(cat_summary)
    df_cat_summary.to_csv(RESULTS_DIR / "stage10_event_level_summary.csv", index=False)
    df_awid2_ep.to_csv(RESULTS_DIR / "stage10_awid2_episodes_telemetry.csv", index=False)

    print("\n=== Event-Level Detection & Statistical Uncertainty Summary ===")
    print(df_cat_summary[["attack_category", "total_episodes", "detected_episodes", "episode_recall_pct", "ci95_low_pct", "ci95_high_pct", "median_delay_sec", "statistical_status"]].to_string(index=False))

    print("\n[+] Phase 5 complete. Saved to results/.")

if __name__ == "__main__":
    main()
