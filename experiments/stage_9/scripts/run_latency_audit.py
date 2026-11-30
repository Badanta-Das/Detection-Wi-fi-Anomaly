import sys, os, time, json, platform, psutil
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
from sklearn.preprocessing import RobustScaler

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_9_DIR = PROJECT_ROOT / "experiments" / "stage_9"
RESULTS_DIR = STAGE_9_DIR / "results"
CONFIGS_DIR = STAGE_9_DIR / "configs"
REPORTS_DIR = STAGE_9_DIR / "reports"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
CONFIGS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

def main():
    print("[*] Running Phase 3: Comprehensive Latency and Throughput Audit...")

    # Load schemas
    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]
    cat_a_indices = [features_45.index(c) for c in cat_a]

    # Load models
    s75_dir = PROJECT_ROOT / "experiments/stage_7_5/models"
    if_model = joblib.load(s75_dir / "EXP-F_Track_1_iforest.joblib")
    pca_model = joblib.load(s75_dir / "EXP-D_Track_1_pca.joblib")

    # Fit scaler on 40k normal training records
    AWID2_RAW_TRAIN = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")
    import pyarrow.parquet as pq
    pf_tr = pq.ParquetFile(AWID2_RAW_TRAIN)
    df_tr = pf_tr.read_row_group(0, columns=features_45).to_pandas().iloc[:40000]
    scaler = RobustScaler()
    scaler.fit(df_tr.values)

    # Reference validation scores for calibration quantile mapping
    df_val = pf_tr.read_row_group(0, columns=features_45).to_pandas().iloc[40000:50000]
    val_e1 = -if_model.score_samples(scaler.transform(df_val.values))
    val_e2_rec = pca_model.inverse_transform(pca_model.transform(df_val[cat_a].values))
    val_e2 = np.sum((df_val[cat_a].values - val_e2_rec)**2, axis=1)
    sorted_v1 = np.sort(val_e1)
    sorted_v2 = np.sort(val_e2)

    # Prepare single-packet synthetic record
    sample_vec_45 = np.ones((1, 45), dtype=np.float32)
    sample_vec_cat_a = sample_vec_45[:, cat_a_indices]
    sample_dict = {col: 1.0 for col in features_45}

    # Warm-up (500 iterations)
    for _ in range(500):
        _ = scaler.transform(sample_vec_45)
        _ = if_model.score_samples(sample_vec_45)
        _ = pca_model.transform(sample_vec_cat_a)

    N_REPS = 5000
    latency_records = []

    def benchmark_task(task_name, func, n_reps=N_REPS):
        times = []
        for _ in range(n_reps):
            t0 = time.perf_counter_ns()
            func()
            t1 = time.perf_counter_ns()
            times.append((t1 - t0) / 1000.0)  # microseconds
        times = np.array(times)
        res = {
            "task_name": task_name,
            "repetitions": n_reps,
            "mean_us": round(float(np.mean(times)), 2),
            "std_us": round(float(np.std(times)), 2),
            "median_us": round(float(np.median(times)), 2),
            "p95_us": round(float(np.percentile(times, 95.0)), 2),
            "p99_us": round(float(np.percentile(times, 99.0)), 2),
            "equivalent_pkts_per_sec": round(float(1e6 / np.median(times)), 1)
        }
        latency_records.append(res)
        print(f"{task_name:35s}: Median={res['median_us']:6.2f} us | p95={res['p95_us']:6.2f} us | Throughput={res['equivalent_pkts_per_sec']:,.1f} pkts/s")
        return res

    print("\n--- Microsecond Latency Breakdown (Single-Packet Serial Inference) ---")

    # 1. Feature Extraction (from Python dict to NumPy array)
    def task_feat_extract():
        arr = np.array([sample_dict[c] for c in features_45], dtype=np.float32).reshape(1, -1)
        _ = arr[:, cat_a_indices]
    benchmark_task("1. Feature Extraction (Dict to Array)", task_feat_extract)

    # 2. Preprocessing Latency (RobustScaler on 1x45)
    def task_preprocess():
        _ = scaler.transform(sample_vec_45)
    benchmark_task("2. Preprocessing (RobustScaler)", task_preprocess)

    # 3. Model 1 Only (Isolation Forest on 1x45)
    def task_e1():
        _ = if_model.score_samples(sample_vec_45)
    benchmark_task("3. Model 1 Only (Isolation Forest)", task_e1)

    # 4. Model 2 Only (PCA Reconstruction on 1x23)
    def task_e2():
        rec = pca_model.inverse_transform(pca_model.transform(sample_vec_cat_a))
        _ = np.sum((sample_vec_cat_a - rec)**2, axis=1)
    benchmark_task("4. Model 2 Only (Invariant PCA)", task_e2)

    # 5. Arbitration Latency (Quantile Mapping + Max)
    dummy_s1 = np.array([0.5])
    dummy_s2 = np.array([50000.0])
    def task_arbitrate():
        p1 = np.searchsorted(sorted_v1, dummy_s1) / float(len(sorted_v1))
        p2 = np.searchsorted(sorted_v2, dummy_s2) / float(len(sorted_v2))
        _ = max(p1[0], p2[0])
    benchmark_task("5. Arbitration (Quantile + Max)", task_arbitrate)

    # 6. Full End-to-End Single-Packet Pipeline
    def task_full_e2e():
        arr = np.array([sample_dict[c] for c in features_45], dtype=np.float32).reshape(1, -1)
        arr_cat_a = arr[:, cat_a_indices]
        sc_arr = scaler.transform(arr)
        s1 = -if_model.score_samples(sc_arr)
        rec = pca_model.inverse_transform(pca_model.transform(arr_cat_a))
        s2 = np.sum((arr_cat_a - rec)**2, axis=1)
        p1 = np.searchsorted(sorted_v1, s1) / float(len(sorted_v1))
        p2 = np.searchsorted(sorted_v2, s2) / float(len(sorted_v2))
        _ = max(p1[0], p2[0])
    benchmark_task("6. Full End-to-End Serial Pipeline", task_full_e2e)

    # 7. Batch Inference Throughput Scaling
    print("\n--- Vectorized Batch Inference Throughput ---")
    batch_results = []
    batch_sizes = [1, 10, 100, 1000, 10000, 50000, 100000]

    for bs in batch_sizes:
        batch_mat = np.ones((bs, 45), dtype=np.float32)
        batch_cat_a = batch_mat[:, cat_a_indices]

        # Warm-up
        _ = scaler.transform(batch_mat)
        _ = if_model.score_samples(batch_mat)

        t_start = time.perf_counter_ns()
        N_RUNS = max(1, 1000 // bs) if bs > 100 else 100
        for _ in range(N_RUNS):
            sc_mat = scaler.transform(batch_mat)
            s1 = -if_model.score_samples(sc_mat)
            rec = pca_model.inverse_transform(pca_model.transform(batch_cat_a))
            s2 = np.sum((batch_cat_a - rec)**2, axis=1)
            p1 = np.searchsorted(sorted_v1, s1) / float(len(sorted_v1))
            p2 = np.searchsorted(sorted_v2, s2) / float(len(sorted_v2))
            _ = np.maximum(p1, p2)
        total_time_ns = time.perf_counter_ns() - t_start

        avg_latency_per_pkt_us = (total_time_ns / (bs * N_RUNS)) / 1000.0
        fps = 1e6 / avg_latency_per_pkt_us

        batch_results.append({
            "batch_size": bs,
            "avg_latency_per_pkt_us": round(avg_latency_per_pkt_us, 2),
            "throughput_pkts_per_sec": round(fps, 1)
        })
        print(f"Batch Size {bs:7d}: Latency / pkt = {avg_latency_per_pkt_us:6.2f} us | Throughput = {fps:11,.1f} pkts/s")

    # Save deliverables
    df_lat = pd.DataFrame(latency_records)
    df_lat.to_csv(RESULTS_DIR / "stage9_latency_results.csv", index=False)
    print(f"\n[+] Saved stage9_latency_results.csv")

    env_data = {
        "hardware": {
            "platform": platform.platform(),
            "processor": platform.processor(),
            "cpu_cores_physical": psutil.cpu_count(logical=False),
            "cpu_cores_logical": psutil.cpu_count(logical=True),
            "ram_total_gb": round(psutil.virtual_memory().total / (1024**3), 2)
        },
        "software": {
            "python_version": sys.version,
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "scikit_learn": joblib.__version__
        },
        "batch_scaling": batch_results
    }
    with open(CONFIGS_DIR / "stage9_benchmark_environment.json", "w") as f:
        json.dump(env_data, f, indent=2)
    print(f"[+] Saved stage9_benchmark_environment.json")

if __name__ == "__main__":
    main()
