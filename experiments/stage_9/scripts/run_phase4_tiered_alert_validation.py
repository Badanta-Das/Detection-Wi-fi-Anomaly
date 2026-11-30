import sys, os, time, json
from pathlib import Path
import pandas as pd
import numpy as np
import joblib
import pyarrow.parquet as pq

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_9_DIR = PROJECT_ROOT / "experiments" / "stage_9"
RESULTS_DIR = STAGE_9_DIR / "results"
CONFIGS_DIR = STAGE_9_DIR / "configs"
REPORTS_DIR = STAGE_9_DIR / "reports"

def main():
    print("[*] Running Phase 4: Tiered Alert Policy and Event-Level Validation...")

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

    # Thresholds calibrated on validation normal
    p999_cutoff_max = float(np.percentile(val_max, 99.9))
    p98_cutoff_pca = float(np.percentile(val_e2, 98.0))
    p99_cutoff_pca = float(np.percentile(val_e2, 99.0))

    print(f"[+] Calibrated Thresholds: Tier 1 Max p99.9 = {p999_cutoff_max:.4f}, Tier 2 PCA p98 = {p98_cutoff_pca:.4f}")

    # Load full test corpus with timestamps and labels
    print("[*] Loading full test corpus (575,643 frames)...")
    df_te_feat = pd.read_parquet(AWID2_RAW_TEST, columns=features_45 + ["timestamp"])
    df_te_lbl = pd.read_parquet(AWID2_TEST_LABELS, columns=["label_atk"])
    timestamps = df_te_feat["timestamp"].values
    labels_atk = df_te_lbl["label_atk"].values
    y_bin = (labels_atk != "normal").astype(int)

    # Compute scores
    print("[*] Computing model inference scores...")
    te_e1 = -if_model.score_samples(scaler.transform(df_te_feat[features_45].values))
    te_e2_rec = pca_model.inverse_transform(pca_model.transform(df_te_feat[cat_a].values))
    te_e2 = np.sum((df_te_feat[cat_a].values - te_e2_rec)**2, axis=1)

    te_p1 = np.searchsorted(sorted_v1, te_e1) / float(len(sorted_v1))
    te_p2 = np.searchsorted(sorted_v2, te_e2) / float(len(sorted_v2))
    te_max = np.maximum(te_p1, te_p2)

    # Define Attack Episodes per attack type
    df_events = pd.DataFrame({
        "frame_idx": np.arange(len(labels_atk)),
        "timestamp": timestamps,
        "label_atk": labels_atk,
        "is_atk": y_bin
    })
    df_atk_only = df_events[df_events["is_atk"] == 1].copy()
    df_atk_only["dt"] = df_atk_only.groupby("label_atk")["timestamp"].diff()
    df_atk_only["sub_ep"] = df_atk_only.groupby("label_atk")["dt"].transform(lambda x: (x > 5.0).cumsum())
    df_atk_only["episode_key"] = df_atk_only["label_atk"] + "_ep" + df_atk_only["sub_ep"].astype(str)

    # Aggregate attack episodes
    episodes = []
    for ep_key, group in df_atk_only.groupby("episode_key", sort=False):
        atk_type = group["label_atk"].iloc[0]
        start_idx = group["frame_idx"].iloc[0]
        end_idx = group["frame_idx"].iloc[-1]
        t_start = group["timestamp"].iloc[0]
        t_end = group["timestamp"].iloc[-1]
        pkt_cnt = len(group)
        episodes.append({
            "episode_id": ep_key,
            "attack_type": atk_type,
            "start_frame_idx": int(start_idx),
            "end_frame_idx": int(end_idx),
            "start_timestamp": float(t_start),
            "end_timestamp": float(t_end),
            "duration_seconds": float(t_end - t_start),
            "packet_count": int(pkt_cnt)
        })

    episodes_df = pd.DataFrame(episodes)
    print(f"[+] Total attack episodes identified: {len(episodes_df)}")

    # Tiered Alert Signals
    # Tier 1 signal: instantaneous frame score >= p99.9 cutoff (0.9990)
    sig_tier1 = (te_max >= p999_cutoff_max).astype(int)

    # Tier 2 base signal: PCA reconstruction error >= p98.0 cutoff (0.9800)
    sig_tier2_raw = (te_p2 >= 0.9800).astype(int)

    # Sustained signals across K frames
    # A sustained alert fires when K consecutive frames meet the condition
    def compute_sustained_signal(raw_signal, K):
        if K == 1:
            return raw_signal
        # Convolution/rolling sum of length K == K
        roll_sum = pd.Series(raw_signal).rolling(window=K).sum().fillna(0).values
        return (roll_sum == K).astype(int)

    sig_tier2_k = {
        1: sig_tier2_raw,
        3: compute_sustained_signal(sig_tier2_raw, 3),
        5: compute_sustained_signal(sig_tier2_raw, 5),
        10: compute_sustained_signal(sig_tier2_raw, 10),
    }

    # Combined Policies: Tier 1 OR Tier 2 (K)
    policies = {
        "Tier1_Only (p99.9)": sig_tier1,
        "Tier2_Only_K1 (PCA p98)": sig_tier2_k[1],
        "Tier2_Only_K3 (PCA p98 sustained 3)": sig_tier2_k[3],
        "Tier2_Only_K5 (PCA p98 sustained 5)": sig_tier2_k[5],
        "Tier2_Only_K10 (PCA p98 sustained 10)": sig_tier2_k[10],
        "Combined_Tiered_K1": np.maximum(sig_tier1, sig_tier2_k[1]),
        "Combined_Tiered_K3": np.maximum(sig_tier1, sig_tier2_k[3]),
        "Combined_Tiered_K5": np.maximum(sig_tier1, sig_tier2_k[5]),
        "Combined_Tiered_K10": np.maximum(sig_tier1, sig_tier2_k[10]),
    }

    # Evaluate Each Policy on Episodes and Normal Background
    total_duration_hours = (timestamps[-1] - timestamps[0]) / 3600.0
    normal_mask = (y_bin == 0)

    policy_summary = []
    episode_results = []

    for pol_name, sig in policies.items():
        # Evaluate on each episode
        detected_episodes = 0
        delays_pkts = []
        delays_sec = []
        alerts_per_ep = []

        for _, ep in episodes_df.iterrows():
            st_idx = ep["start_frame_idx"]
            en_idx = ep["end_frame_idx"]
            t_st = ep["start_timestamp"]

            # Look within the episode window
            ep_sig = sig[st_idx:en_idx+1]
            ep_ts = timestamps[st_idx:en_idx+1]
            ep_atk_type = ep["attack_type"]

            num_alerts = int(np.sum(ep_sig))
            is_detected = (num_alerts > 0)
            if is_detected:
                detected_episodes += 1
                first_alert_local_idx = np.where(ep_sig > 0)[0][0]
                delay_pkts = int(first_alert_local_idx)
                delay_sec = float(ep_ts[first_alert_local_idx] - t_st)
            else:
                delay_pkts = -1
                delay_sec = -1.0

            if pol_name == "Combined_Tiered_K5":
                episode_results.append({
                    "episode_id": ep["episode_id"],
                    "attack_type": ep_atk_type,
                    "packet_count": ep["packet_count"],
                    "duration_seconds": ep["duration_seconds"],
                    "detected": is_detected,
                    "first_alert_delay_pkts": delay_pkts,
                    "first_alert_delay_sec": round(delay_sec, 4),
                    "total_alerts_in_episode": num_alerts
                })

            if is_detected:
                delays_pkts.append(delay_pkts)
                delays_sec.append(delay_sec)
            alerts_per_ep.append(num_alerts)

        # Normal background false alerts
        normal_alerts = int(np.sum(sig[normal_mask]))
        normal_fpr = float(normal_alerts) / float(np.sum(normal_mask))
        # Count false alert clusters/events in normal (consecutive alerts grouped)
        norm_series = pd.Series(sig[normal_mask])
        norm_events = int((norm_series > 0).astype(int).diff().fillna(0).gt(0).sum())
        false_events_per_hour = norm_events / total_duration_hours

        ep_recall = detected_episodes / len(episodes_df)
        med_delay_sec = float(np.median(delays_sec)) if delays_sec else -1.0
        med_delay_pkts = float(np.median(delays_pkts)) if delays_pkts else -1.0

        policy_summary.append({
            "policy_name": pol_name,
            "episode_recall": round(ep_recall * 100, 2),
            "detected_episodes": detected_episodes,
            "total_episodes": len(episodes_df),
            "median_delay_sec": round(med_delay_sec, 4),
            "median_delay_pkts": round(med_delay_pkts, 1),
            "normal_packet_fpr": round(normal_fpr * 100, 2),
            "normal_false_alert_events": norm_events,
            "false_events_per_hour": round(false_events_per_hour, 1)
        })

    pol_summary_df = pd.DataFrame(policy_summary)
    ep_results_df = pd.DataFrame(episode_results)

    pol_summary_df.to_csv(RESULTS_DIR / "stage9_alert_policy_results.csv", index=False)
    ep_results_df.to_csv(RESULTS_DIR / "stage9_event_detection_results.csv", index=False)

    print("\n=== Tiered Alert Policy Performance Summary ===")
    print(pol_summary_df.to_string(index=False))

    # Save alert policy config
    config = {
        "tier1_threshold": p999_cutoff_max,
        "tier1_rule": "Instantaneous combined score >= 0.9990 (Flood / High-volume anomaly)",
        "tier2_threshold": 0.9800,
        "tier2_rule": "Invariant PCA reconstruction error >= p98.0 sustained over K frames (Stealth injection)",
        "recommended_K": 5,
        "capture_duration_seconds": float(timestamps[-1] - timestamps[0]),
        "total_attack_episodes": len(episodes_df)
    }
    with open(CONFIGS_DIR / "stage9_alert_policy_config.json", "w") as f:
        json.dump(config, f, indent=2)

    print("\n[+] Phase 4 complete. Artifacts saved to results/ and configs/.")

if __name__ == "__main__":
    main()
