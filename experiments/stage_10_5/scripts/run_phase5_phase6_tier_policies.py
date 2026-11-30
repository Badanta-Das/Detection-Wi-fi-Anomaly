import os, sys, json, time
from pathlib import Path
from collections import defaultdict, deque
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

def run_phase5_6():
    print("[*] Running Phase 5 & 6: Two-Tier Alert Policy Reproduction & Ablation Study...", flush=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Models & Schemas
    MODELS_DIR = PROJECT_ROOT / "experiments" / "stage_7_5" / "models"
    IF_PATH = MODELS_DIR / "EXP-F_Track_1_iforest.joblib"
    PCA_PATH = MODELS_DIR / "EXP-D_Track_1_pca.joblib"

    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]

    if_model = joblib.load(IF_PATH)
    pca_model = joblib.load(PCA_PATH)

    # 2. Calibration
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

    th_p999 = float(np.percentile(val_max, 99.9))
    th_p99 = float(np.percentile(val_max, 99.0))
    th_p98 = float(np.percentile(val_max, 98.0))
    th_p98_pca = float(np.percentile(val_p2, 98.0))

    print(f"    Thresholds: p99.9={th_p999:.6f}, p99={th_p99:.6f}, p98={th_p98:.6f}, p98_pca={th_p98_pca:.6f}")

    # 3. Load full test corpus
    AWID2_RAW_TEST = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\features.parquet")
    AWID2_TEST_LABELS = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\labels_atk.parquet")

    # Extra columns for identity grouping
    extra_cols = ["timestamp", "is_mgmt", "is_ctrl", "is_data"]
    read_cols = list(dict.fromkeys(features_45 + extra_cols))
    df_te = pq.read_table(AWID2_RAW_TEST, columns=read_cols).to_pandas()
    df_lbl = pq.read_table(AWID2_TEST_LABELS, columns=["label_atk", "session_id"]).to_pandas()

    timestamps = df_te["timestamp"].values
    labels_atk = df_lbl["label_atk"].values
    y_bin = (labels_atk != "normal").astype(int)
    total_records = len(df_te)

    # Total test observation duration
    t_start = timestamps[0]
    t_end = timestamps[-1]
    total_duration_sec = t_end - t_start
    total_duration_hr = total_duration_sec / 3600.0
    print(f"    Test corpus duration: {total_duration_sec:.2f} s ({total_duration_hr:.4f} hours)")

    # Identify continuous normal observation slice
    # Find longest continuous normal slice
    is_norm = (y_bin == 0)
    norm_runs = []
    current_start = None
    for i, norm in enumerate(is_norm):
        if norm and current_start is None:
            current_start = i
        elif not norm and current_start is not None:
            norm_runs.append((current_start, i - 1))
            current_start = None
    if current_start is not None:
        norm_runs.append((current_start, len(is_norm) - 1))

    # Longest normal slice
    longest_norm = max(norm_runs, key=lambda r: timestamps[r[1]] - timestamps[r[0]])
    norm_slice_st, norm_slice_en = longest_norm
    norm_slice_dur_sec = timestamps[norm_slice_en] - timestamps[norm_slice_st]
    norm_slice_dur_hr = norm_slice_dur_sec / 3600.0
    print(f"    Longest continuous normal slice: {norm_slice_st} to {norm_slice_en} ({norm_slice_dur_sec:.2f}s / {norm_slice_dur_hr:.4f} hr, {norm_slice_en - norm_slice_st + 1} frames)")

    # Scoring
    print("[*] Scoring full corpus...", flush=True)
    te_e1 = -if_model.score_samples(scaler.transform(df_te[features_45].values))
    te_xa = df_te[cat_a].values
    te_xa_rec = pca_model.inverse_transform(pca_model.transform(te_xa))
    te_e2 = np.sum((te_xa - te_xa_rec)**2, axis=1)

    te_p1 = np.searchsorted(sorted_v1, te_e1) / float(len(sorted_v1))
    te_p2 = np.searchsorted(sorted_v2, te_e2) / float(len(sorted_v2))
    s_max = np.maximum(te_p1, te_p2)

    # Ground-truth episodes
    df_events = pd.DataFrame({"idx": np.arange(total_records), "timestamp": timestamps, "label_atk": labels_atk, "is_atk": y_bin})
    df_atk = df_events[df_events["is_atk"] == 1].copy()
    df_atk["dt"] = df_atk.groupby("label_atk")["timestamp"].diff()
    df_atk["sub_ep"] = df_atk.groupby("label_atk")["dt"].transform(lambda x: (x > 5.0).cumsum())
    df_atk["episode_key"] = df_atk["label_atk"] + "_ep" + df_atk["sub_ep"].astype(str)
    episodes = []
    for ep_key, grp in df_atk.groupby("episode_key", sort=False):
        episodes.append({
            "key": ep_key,
            "type": grp["label_atk"].iloc[0],
            "st_idx": int(grp["idx"].iloc[0]),
            "en_idx": int(grp["idx"].iloc[-1]),
            "st_ts": float(grp["timestamp"].iloc[0]),
            "en_ts": float(grp["timestamp"].iloc[-1])
        })
    print(f"    Reconstructed {len(episodes)} attack episodes.")

    # Approximate transmitter MAC / stream identity using frame type & sequence deltas
    # Since raw MAC columns are not in Parquet, use frame type + sequence modulo as physical stream proxy
    stream_keys = []
    is_m = df_te["is_mgmt"].values
    is_c = df_te["is_ctrl"].values
    is_d = df_te["is_data"].values
    for i in range(total_records):
        ft = 0 if is_m[i] == 1 else (1 if is_c[i] == 1 else 2)
        stream_keys.append(f"stream_ft{ft}")

    # 4. Implement Policy Signal Evaluators
    # Base binary signals
    sig_p999 = (s_max >= th_p999).astype(int)
    sig_p98 = (s_max >= th_p98).astype(int)
    sig_p99 = (s_max >= th_p99).astype(int)

    # Interpretation A: Exactly 5 consecutive packets in original capture order (rolling 5 == 5)
    roll_5_global = pd.Series(sig_p98).rolling(window=5).sum().fillna(0).values
    sig_tier2_A = (roll_5_global == 5).astype(int)

    # Interpretation B: 5 anomalous packets strictly among the next 5 observed packets from same stream
    # Grouped by stream_key
    sig_tier2_B = np.zeros(total_records, dtype=int)
    stream_deques_B = defaultdict(lambda: deque(maxlen=5))
    for i in range(total_records):
        k = stream_keys[i]
        stream_deques_B[k].append(sig_p98[i])
        if len(stream_deques_B[k]) == 5 and sum(stream_deques_B[k]) == 5:
            sig_tier2_B[i] = 1

    # Interpretation C: 5 anomalous packets within 1.0 second, allowing normal packets between them
    sig_tier2_C = np.zeros(total_records, dtype=int)
    stream_windows_C = defaultdict(deque) # stores timestamps of anomalies
    for i in range(total_records):
        k = stream_keys[i]
        t = timestamps[i]
        # Prune older than 1.0s
        win = stream_windows_C[k]
        while win and (t - win[0]) > 1.0:
            win.popleft()
        if sig_p98[i] == 1:
            win.append(t)
        if len(win) >= 5:
            sig_tier2_C[i] = 1

    # Tier 1 OR Tier 2 combinations
    sig_comb_A = np.maximum(sig_p999, sig_tier2_A)
    sig_comb_B = np.maximum(sig_p999, sig_tier2_B)
    sig_comb_C = np.maximum(sig_p999, sig_tier2_C)

    # Tier 1 AND Tier 2 (Requires BOTH p99.9 spike AND Tier 2 burst confirmation)
    sig_and_B = np.minimum(sig_p999, sig_tier2_B)

    policies = {
        "1. Tier 1 Only (p99.9, s >= 0.9994)": sig_p999,
        "2. Tier 2 Only (Interp A: Global 5-Consecutive p98)": sig_tier2_A,
        "3. Tier 2 Only (Interp B: Per-Stream 5-Consecutive p98)": sig_tier2_B,
        "4. Tier 2 Only (Interp C: 5-Anomalies in 1.0s Window)": sig_tier2_C,
        "5. Tier 1 OR Tier 2 (Interp B Combined)": sig_comb_B,
        "6. Tier 1 OR Tier 2 (Interp C Combined)": sig_comb_C,
        "7. Tier 1 AND Tier 2 (Interp B Strict Both)": sig_and_B,
        "8. Baseline Dual-Engine p99 (No Incident Filter)": sig_p99
    }

    # Incident Deduplication Function
    def evaluate_incidents(signal, lease_sec=5.0):
        # Evaluated on full corpus and on contiguous normal slice
        incidents = []
        last_incident_expire = -1.0
        
        # We simulate a 5.0s lease deduplication cache
        for i in np.where(signal == 1)[0]:
            t = timestamps[i]
            if t > last_incident_expire:
                incidents.append((i, t, y_bin[i]))
                last_incident_expire = t + lease_sec

        # Count false incidents in normal slice
        false_inc_norm_slice = 0
        last_norm_expire = -1.0
        for i in range(norm_slice_st, norm_slice_en + 1):
            if signal[i] == 1:
                t = timestamps[i]
                if t > last_norm_expire:
                    false_inc_norm_slice += 1
                    last_norm_expire = t + lease_sec

        return incidents, false_inc_norm_slice

    # 5. Benchmark each policy
    eval_results = []
    for pol_name, sig in policies.items():
        tp = int(np.sum((sig == 1) & (y_bin == 1)))
        fp = int(np.sum((sig == 1) & (y_bin == 0)))
        tn = int(np.sum((sig == 0) & (y_bin == 0)))
        fn = int(np.sum((sig == 0) & (y_bin == 1)))
        tot_alerts = tp + fp

        prec = tp / tot_alerts if tot_alerts > 0 else 0.0
        rec = tp / 44858
        fpr = fp / 530785

        # Incident deduplication
        all_incidents, false_inc_slice = evaluate_incidents(sig, lease_sec=5.0)
        tot_incidents = len(all_incidents)
        false_inc_full = sum(1 for inc in all_incidents if inc[2] == 0)
        true_inc_full = sum(1 for inc in all_incidents if inc[2] == 1)

        # False incident rate on contiguous normal slice (0.264 hr)
        rate_slice_per_hr = false_inc_slice / norm_slice_dur_hr if norm_slice_dur_hr > 0 else 0.0
        # Poisson 95% CI for false incidents
        if false_inc_slice == 0:
            ci_low_rate = 0.0
            ci_high_rate = 3.6889 / norm_slice_dur_hr # 0 count upper 95% bound
        else:
            ci_low_rate = float(stats.chi2.ppf(0.025, 2 * false_inc_slice) / (2 * norm_slice_dur_hr))
            ci_high_rate = float(stats.chi2.ppf(0.975, 2 * (false_inc_slice + 1)) / (2 * norm_slice_dur_hr))

        # Episode detection
        ep_delays = []
        ep_detected = 0
        for ep in episodes:
            ep_sig = sig[ep["st_idx"]:ep["en_idx"]+1]
            if np.sum(ep_sig) > 0:
                ep_detected += 1
                first_alert_rel = int(np.where(ep_sig == 1)[0][0])
                first_ts = timestamps[ep["st_idx"] + first_alert_rel]
                ep_delays.append(first_ts - ep["st_ts"])

        ep_recall = ep_detected / len(episodes)
        ep_missed = len(episodes) - ep_detected
        med_del = float(np.median(ep_delays)) if ep_delays else -1.0
        p95_del = float(np.percentile(ep_delays, 95.0)) if ep_delays else -1.0

        eval_results.append({
            "policy_name": pol_name,
            "packet_precision_pct": round(prec * 100, 2),
            "packet_recall_pct": round(rec * 100, 2),
            "packet_fpr_pct": round(fpr * 100, 2),
            "episode_recall_pct": round(ep_recall * 100, 2),
            "episodes_detected": ep_detected,
            "episodes_missed": ep_missed,
            "total_packet_alerts": tot_alerts,
            "total_dedup_incidents": tot_incidents,
            "false_incidents_norm_slice": false_inc_slice,
            "false_incidents_per_hr": round(rate_slice_per_hr, 2),
            "rate_ci_95_low": round(ci_low_rate, 2),
            "rate_ci_95_high": round(ci_high_rate, 2),
            "median_delay_sec": round(med_del, 4),
            "p95_delay_sec": round(p95_del, 4),
            "target_less_than_1_inc_hr": "MET" if rate_slice_per_hr < 1.0 else "UNMET"
        })

    df_policies = pd.DataFrame(eval_results)
    csv_pol_path = RESULTS_DIR / "stage10_5_tiered_policy_ablation.csv"
    df_policies.to_csv(csv_pol_path, index=False)
    print(f"[+] Saved tiered policy ablation results to: {csv_pol_path}", flush=True)

    print("\n--- TWO-TIER POLICY & ABLATION COMPARISON TABLE ---")
    print(df_policies[["policy_name", "packet_recall_pct", "packet_fpr_pct", "episode_recall_pct", "episodes_missed", "false_incidents_per_hr", "target_less_than_1_inc_hr", "median_delay_sec"]].to_string(index=False))

if __name__ == "__main__":
    run_phase5_6()
