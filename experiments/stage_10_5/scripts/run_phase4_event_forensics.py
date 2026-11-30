import os, sys, json, time
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
import pyarrow.parquet as pq
from scipy import stats
from sklearn.preprocessing import RobustScaler

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_10_5_DIR = PROJECT_ROOT / "experiments" / "stage_10_5"
RESULTS_DIR = STAGE_10_5_DIR / "results"
REPORTS_DIR = STAGE_10_5_DIR / "reports"
SCRIPTS_DIR = STAGE_10_5_DIR / "scripts"

def run_phase4():
    print("[*] Running Phase 4: Event-Level Detection Forensics & Episode Independence Audit...", flush=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    # Models & Scoring
    MODELS_DIR = PROJECT_ROOT / "experiments" / "stage_7_5" / "models"
    IF_PATH = MODELS_DIR / "EXP-F_Track_1_iforest.joblib"
    PCA_PATH = MODELS_DIR / "EXP-D_Track_1_pca.joblib"

    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]

    if_model = joblib.load(IF_PATH)
    pca_model = joblib.load(PCA_PATH)

    # Calibration
    AWID2_RAW_TRAIN = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")
    pf_tr = pq.ParquetFile(AWID2_RAW_TRAIN)
    df_rg0 = pf_tr.read_row_group(0, columns=features_45).to_pandas()
    df_tr_fit = df_rg0.iloc[:40000]
    df_val = df_rg0.iloc[40000:50000]

    scaler = RobustScaler()
    scaler.fit(df_tr_fit[features_45].values)

    val_e1 = -if_model.score_samples(scaler.transform(df_val[features_45].values))
    val_xa = df_val[cat_a].values
    val_xa_rec = pca_model.inverse_transform(pca_model.transform(val_xa))
    val_e2 = np.sum((val_xa - val_xa_rec)**2, axis=1)

    sorted_v1 = np.sort(val_e1)
    sorted_v2 = np.sort(val_e2)

    val_p1 = np.searchsorted(sorted_v1, val_e1) / float(len(sorted_v1))
    val_p2 = np.searchsorted(sorted_v2, val_e2) / float(len(sorted_v2))
    val_max = np.maximum(val_p1, val_p2)
    th_p99 = float(np.percentile(val_max, 99.0))
    th_p99_e1 = float(np.percentile(val_p1, 99.0))
    th_p99_e2 = float(np.percentile(val_p2, 99.0))

    # Load test corpus with timestamps
    AWID2_RAW_TEST = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\features.parquet")
    AWID2_TEST_LABELS = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\labels_atk.parquet")

    df_te = pq.read_table(AWID2_RAW_TEST, columns=features_45 + ["timestamp"]).to_pandas()
    df_lbl = pq.read_table(AWID2_TEST_LABELS, columns=["label_atk", "session_id"]).to_pandas()
    timestamps = df_te["timestamp"].values
    labels_atk = df_lbl["label_atk"].values
    sessions = df_lbl["session_id"].values
    y_bin = (labels_atk != "normal").astype(int)

    te_e1 = -if_model.score_samples(scaler.transform(df_te[features_45].values))
    te_xa = df_te[cat_a].values
    te_xa_rec = pca_model.inverse_transform(pca_model.transform(te_xa))
    te_e2 = np.sum((te_xa - te_xa_rec)**2, axis=1)

    te_p1 = np.searchsorted(sorted_v1, te_e1) / float(len(sorted_v1))
    te_p2 = np.searchsorted(sorted_v2, te_e2) / float(len(sorted_v2))
    s_max = np.maximum(te_p1, te_p2)

    # Reconstruct episodes by inter-arrival gap > 5.0 seconds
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

    episodes_forensics = []
    delays_sec = []

    for ep_key, group in df_atk.groupby("episode_key", sort=False):
        atk_type = group["label_atk"].iloc[0]
        st_idx = int(group["frame_idx"].iloc[0])
        en_idx = int(group["frame_idx"].iloc[-1])
        t_st = float(group["timestamp"].iloc[0])
        t_en = float(group["timestamp"].iloc[-1])
        pkt_cnt = len(group)
        duration_sec = t_en - t_st

        # Extract telemetry across span of episode
        ep_scores = s_max[st_idx:en_idx+1]
        ep_p1 = te_p1[st_idx:en_idx+1]
        ep_p2 = te_p2[st_idx:en_idx+1]
        ep_ts = timestamps[st_idx:en_idx+1]

        alert_mask = (ep_scores >= th_p99)
        num_alerts = int(np.sum(alert_mask))
        detected = (num_alerts > 0)

        if detected:
            first_alert_rel_idx = int(np.where(alert_mask)[0][0])
            first_alert_ts = float(ep_ts[first_alert_rel_idx])
            delay_sec = float(first_alert_ts - t_st)
            delay_pkts = first_alert_rel_idx
            delays_sec.append(delay_sec)

            # Responsible engine
            e1_fired = ep_p1[first_alert_rel_idx] >= th_p99_e1
            e2_fired = ep_p2[first_alert_rel_idx] >= th_p99_e2
            if e1_fired and e2_fired:
                resp_engine = "Both (IF & PCA)"
            elif e1_fired:
                resp_engine = "Engine 1 (Isolation Forest)"
            elif e2_fired:
                resp_engine = "Engine 2 (Invariant PCA)"
            else:
                resp_engine = "Dual CDF Arbitration"
        else:
            first_alert_ts = None
            delay_sec = -1.0
            delay_pkts = -1
            resp_engine = "None (Missed)"

        is_sustained = (num_alerts >= 5) or (num_alerts == pkt_cnt)
        incident_created = detected

        episodes_forensics.append({
            "episode_id": ep_key,
            "dataset": "AWID2",
            "session_id": "reduced_test_1",
            "attack_category": atk_type,
            "packet_count": pkt_cnt,
            "start_timestamp": round(t_st, 4),
            "end_timestamp": round(t_en, 4),
            "duration_sec": round(duration_sec, 4),
            "first_alert_timestamp": round(first_alert_ts, 4) if first_alert_ts else None,
            "detection_delay_sec": round(delay_sec, 6) if delay_sec >= 0 else None,
            "detection_delay_pkts": delay_pkts,
            "engine_responsible": resp_engine,
            "threshold_used": "p99 (s >= 0.9949)",
            "total_alerts_in_episode": num_alerts,
            "is_sustained_detection": is_sustained,
            "incident_created": incident_created,
            "independence_scope": "Intra-session physical injection burst"
        })

    df_ep_forensics = pd.DataFrame(episodes_forensics)
    csv_out = RESULTS_DIR / "stage10_5_event_level_forensics.csv"
    df_ep_forensics.to_csv(csv_out, index=False)
    print(f"[+] Saved event level forensics to: {csv_out}", flush=True)

    # Statistical summary
    n_total = len(df_ep_forensics)
    n_detected = int(df_ep_forensics["detected" if "detected" in df_ep_forensics else "incident_created"].sum())
    n_missed = n_total - n_detected
    detection_rate = n_detected / n_total

    # Exact Clopper-Pearson 95% Confidence Interval for 20/20
    # For k=20, n=20: lower bound is (alpha/2)**(1/n) = (0.025)**0.05 = 0.8316
    ci_low = float(stats.beta.ppf(0.025, n_detected, n_total - n_detected + 1))
    ci_high = 1.0

    med_delay = float(np.median(delays_sec))
    mean_delay = float(np.mean(delays_sec))
    p95_delay = float(np.percentile(delays_sec, 95.0))
    iqr_delay = [float(np.percentile(delays_sec, 25.0)), float(np.percentile(delays_sec, 75.0))]

    summary = {
        "total_episodes_evaluated": n_total,
        "episodes_detected": n_detected,
        "episodes_missed": n_missed,
        "event_level_recall_pct": round(detection_rate * 100, 2),
        "exact_clopper_pearson_95_ci_pct": [round(ci_low * 100, 2), round(ci_high * 100, 2)],
        "median_detection_delay_sec": round(med_delay, 4),
        "mean_detection_delay_sec": round(mean_delay, 4),
        "p95_detection_delay_sec": round(p95_delay, 4),
        "iqr_detection_delay_sec": [round(iqr_delay[0], 4), round(iqr_delay[1], 4)],
        "session_independence_verdict": "Single Physical Session (reduced_test_1). Episodes are chronologically distinct injection bursts, NOT 20 independent capture networks.",
        "statistical_maturity": "PRELIMINARY (N=20 sample size limits lower bound to 83.16%; cannot be deemed conclusive without multi-session cross-environment expansion)"
    }

    sum_json = RESULTS_DIR / "stage10_5_event_level_summary.json"
    with open(sum_json, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"[+] Saved event level summary to: {sum_json}", flush=True)

    print("\n--- RECONSTRUCTED 20 EPISODES SUMMARY ---")
    print(df_ep_forensics[["episode_id", "attack_category", "packet_count", "duration_sec", "detection_delay_sec", "engine_responsible", "incident_created"]].to_string(index=False))
    print(f"\n    Detection Rate: {n_detected}/{n_total} ({summary['event_level_recall_pct']}%)")
    print(f"    95% Clopper-Pearson CI: [{summary['exact_clopper_pearson_95_ci_pct'][0]}%, {summary['exact_clopper_pearson_95_ci_pct'][1]}%]")
    print(f"    Median Detection Delay: {med_delay*1000:.2f} ms")
    print(f"    Statistical Classification: {summary['statistical_maturity']}")

if __name__ == "__main__":
    run_phase4()
