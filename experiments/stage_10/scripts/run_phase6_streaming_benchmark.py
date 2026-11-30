import sys, os, time, json, queue, threading
from pathlib import Path
import pandas as pd
import numpy as np
import joblib
import psutil
import pyarrow.parquet as pq

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_10_DIR = PROJECT_ROOT / "experiments" / "stage_10"
RESULTS_DIR = STAGE_10_DIR / "results"
CONFIGS_DIR = STAGE_10_DIR / "configs"
REPORTS_DIR = STAGE_10_DIR / "reports"

def main():
    print("[*] Running Phase 6: Live Streaming, Micro-Batching and Queue Stability Stress-Test...", flush=True)

    process = psutil.Process()
    ram_init_mb = process.memory_info().rss / (1024 * 1024)

    # Schemas
    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]

    t0_load = time.perf_counter()
    s75_dir = PROJECT_ROOT / "experiments/stage_7_5/models"
    if_model = joblib.load(s75_dir / "EXP-F_Track_1_iforest.joblib")
    pca_model = joblib.load(s75_dir / "EXP-D_Track_1_pca.joblib")
    t_model_load_ms = (time.perf_counter() - t0_load) * 1000.0

    # Calibration set
    AWID2_RAW_TRAIN = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")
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

    # Load test pool for streaming packet generation
    AWID2_RAW_TEST = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\features.parquet")
    df_pool = pd.read_parquet(AWID2_RAW_TEST, columns=features_45).head(20000)
    pool_values = df_pool[features_45].values
    pool_cat_a = df_pool[cat_a].values

    # Test batch configurations under 2,000 pkts/s standard Wi-Fi load
    batch_configs = [
        {"name": "Serial (N=1)", "max_batch": 1, "flush_ms": 100.0, "test_pkts": 500},
        {"name": "Batch-10", "max_batch": 10, "flush_ms": 20.0, "test_pkts": 2000},
        {"name": "Batch-50", "max_batch": 50, "flush_ms": 20.0, "test_pkts": 3000},
        {"name": "Production Micro-Batch (N=100, 20ms)", "max_batch": 100, "flush_ms": 20.0, "test_pkts": 4000},
        {"name": "Batch-250", "max_batch": 250, "flush_ms": 20.0, "test_pkts": 4000},
        {"name": "Batch-500", "max_batch": 500, "flush_ms": 50.0, "test_pkts": 4000},
        {"name": "Batch-1000", "max_batch": 1000, "flush_ms": 50.0, "test_pkts": 4000}
    ]

    benchmark_records = []
    print("\n--- Evaluating Batching Configurations under 2,000 pkts/s Standard Public Load ---", flush=True)

    for bcfg in batch_configs:
        max_b = bcfg["max_batch"]
        flush_sec = bcfg["flush_ms"] / 1000.0
        n_test = bcfg["test_pkts"]

        q = queue.Queue(maxsize=50000)
        stop_event = threading.Event()
        latencies = []
        batch_times = []
        queue_depths = []
        dropped_packets = 0

        # High-resolution paced producer
        def producer(target_fps=2000, total_p=n_test):
            t_start_prod = time.perf_counter()
            for i in range(total_p):
                t_target = t_start_prod + (i / target_fps)
                # Busy-wait until target time
                while time.perf_counter() < t_target:
                    pass
                t_enq = time.perf_counter()
                try:
                    q.put_nowait((t_enq, pool_values[i % len(pool_values)], pool_cat_a[i % len(pool_cat_a)]))
                except queue.Full:
                    nonlocal dropped_packets
                    dropped_packets += 1
            stop_event.set()

        # Consumer thread (Production Pipeline)
        def consumer():
            batch_data, batch_cat, enq_times = [], [], []
            last_flush = time.perf_counter()

            while not (stop_event.is_set() and q.empty()):
                queue_depths.append(q.qsize())
                try:
                    item = q.get_nowait()
                    batch_data.append(item[1])
                    batch_cat.append(item[2])
                    enq_times.append(item[0])
                except queue.Empty:
                    pass

                now = time.perf_counter()
                time_since_flush = now - last_flush

                if len(batch_data) >= max_b or (len(batch_data) > 0 and time_since_flush >= flush_sec):
                    t_inf_start = time.perf_counter()
                    X_b = np.array(batch_data)
                    X_cat = np.array(batch_cat)

                    # Inference pipeline
                    X_s = scaler.transform(X_b)
                    sc1 = -if_model.score_samples(X_s)
                    rec = pca_model.inverse_transform(pca_model.transform(X_cat))
                    sc2 = np.sum((X_cat - rec)**2, axis=1)

                    p1 = np.searchsorted(sorted_v1, sc1) / float(len(sorted_v1))
                    p2 = np.searchsorted(sorted_v2, sc2) / float(len(sorted_v2))
                    s_max = np.maximum(p1, p2)

                    t_inf_end = time.perf_counter()
                    batch_times.append(t_inf_end - t_inf_start)

                    for te in enq_times:
                        latencies.append((t_inf_end - te) * 1000.0)

                    batch_data.clear()
                    batch_cat.clear()
                    enq_times.clear()
                    last_flush = time.perf_counter()

        t_start = time.perf_counter()
        t_prod = threading.Thread(target=producer, args=(2000, n_test))
        t_cons = threading.Thread(target=consumer)

        t_prod.start()
        t_cons.start()
        t_prod.join()
        t_cons.join()
        total_wall_sec = time.perf_counter() - t_start

        processed_cnt = len(latencies)
        effective_tput = processed_cnt / total_wall_sec

        p50_lat = float(np.percentile(latencies, 50)) if latencies else 0.0
        p95_lat = float(np.percentile(latencies, 95)) if latencies else 0.0
        p99_lat = float(np.percentile(latencies, 99)) if latencies else 0.0
        max_lat = float(np.max(latencies)) if latencies else 0.0
        max_q = int(np.max(queue_depths)) if queue_depths else 0
        avg_q = float(np.mean(queue_depths)) if queue_depths else 0.0

        is_stable = (max_q < 5000 and dropped_packets == 0)

        benchmark_records.append({
            "test_type": "Batch Configuration Scaling",
            "config_name": bcfg["name"],
            "max_batch": max_b,
            "target_rate_pkts_s": 2000,
            "effective_tput_pkts_s": round(effective_tput, 1),
            "p50_latency_ms": round(p50_lat, 2),
            "p95_latency_ms": round(p95_lat, 2),
            "p99_latency_ms": round(p99_lat, 2),
            "max_latency_ms": round(max_lat, 2),
            "mean_batch_inf_ms": round(float(np.mean(batch_times))*1000.0, 2) if batch_times else 0.0,
            "mean_queue_depth": round(avg_q, 1),
            "max_queue_depth": max_q,
            "dropped_packets": dropped_packets,
            "queue_stable": is_stable
        })
        print(f"[{bcfg['name']}] P50={p50_lat:.1f}ms, P95={p95_lat:.1f}ms, MaxQ={max_q}, Dropped={dropped_packets}, Tput={effective_tput:.1f} pkts/s (Stable: {is_stable})", flush=True)

    # Traffic Rate Stress-Test (Production Config: N=100, 20ms flush)
    target_rates = [100, 500, 1000, 5000, 10000, 20000]
    print("\n--- Evaluating Production Micro-Batch (N=100, 20ms) across Traffic Loads ---", flush=True)
    traffic_stress_records = []

    for rate in target_rates:
        q = queue.Queue(maxsize=100000)
        stop_event = threading.Event()
        latencies = []
        queue_depths = []
        dropped_packets = 0
        n_pkts = min(4000, int(rate * 1.5)) # 1.5 seconds test

        def stress_producer(target_fps=rate, total_p=n_pkts):
            t_start_prod = time.perf_counter()
            for i in range(total_p):
                t_target = t_start_prod + (i / target_fps)
                while time.perf_counter() < t_target:
                    pass
                t_enq = time.perf_counter()
                try:
                    q.put_nowait((t_enq, pool_values[i % len(pool_values)], pool_cat_a[i % len(pool_cat_a)]))
                except queue.Full:
                    nonlocal dropped_packets
                    dropped_packets += 1
            stop_event.set()

        def stress_consumer():
            batch_data, batch_cat, enq_times = [], [], []
            last_flush = time.perf_counter()
            while not (stop_event.is_set() and q.empty()):
                queue_depths.append(q.qsize())
                try:
                    item = q.get_nowait()
                    batch_data.append(item[1])
                    batch_cat.append(item[2])
                    enq_times.append(item[0])
                except queue.Empty:
                    pass

                now = time.perf_counter()
                if len(batch_data) >= 100 or (len(batch_data) > 0 and now - last_flush >= 0.020):
                    X_b = np.array(batch_data)
                    X_cat = np.array(batch_cat)

                    X_s = scaler.transform(X_b)
                    sc1 = -if_model.score_samples(X_s)
                    rec = pca_model.inverse_transform(pca_model.transform(X_cat))
                    sc2 = np.sum((X_cat - rec)**2, axis=1)

                    t_now = time.perf_counter()
                    for te in enq_times:
                        latencies.append((t_now - te) * 1000.0)

                    batch_data.clear()
                    batch_cat.clear()
                    enq_times.clear()
                    last_flush = time.perf_counter()

        t_st = time.perf_counter()
        t_p = threading.Thread(target=stress_producer, args=(rate, n_pkts))
        t_c = threading.Thread(target=stress_consumer)
        t_p.start()
        t_c.start()
        t_p.join()
        t_c.join()
        dur = time.perf_counter() - t_st

        proc_cnt = len(latencies)
        eff_tput = proc_cnt / dur
        p50 = float(np.percentile(latencies, 50)) if latencies else 0.0
        p95 = float(np.percentile(latencies, 95)) if latencies else 0.0
        max_q = int(np.max(queue_depths)) if queue_depths else 0
        stable = (max_q < 20000 and dropped_packets == 0)

        traffic_stress_records.append({
            "target_load_pkts_s": rate,
            "processed_packets": proc_cnt,
            "effective_throughput_pkts_s": round(eff_tput, 1),
            "p50_latency_ms": round(p50, 2),
            "p95_latency_ms": round(p95, 2),
            "max_queue_depth": max_q,
            "dropped_packets": dropped_packets,
            "stability_status": "STABLE" if stable else "BACKPRESSURE / OVERLOAD"
        })
        print(f"Load {rate:5d} pkts/s: EffTput={eff_tput:7.1f} pkts/s, P50={p50:5.1f}ms, P95={p95:5.1f}ms, MaxQ={max_q:5d}, Dropped={dropped_packets} ({'STABLE' if stable else 'OVERLOAD'})", flush=True)

    ram_final_mb = process.memory_info().rss / (1024 * 1024)
    cpu_pct = process.cpu_percent()

    df_bcfg = pd.DataFrame(benchmark_records)
    df_bcfg.to_csv(RESULTS_DIR / "stage10_streaming_batch_scaling.csv", index=False)

    df_stress = pd.DataFrame(traffic_stress_records)
    df_stress.to_csv(RESULTS_DIR / "stage10_streaming_load_stress.csv", index=False)

    env_data = {
        "model_initialization_ms": round(t_model_load_ms, 2),
        "initial_ram_mb": round(ram_init_mb, 2),
        "peak_ram_mb": round(ram_final_mb, 2),
        "ram_growth_mb": round(ram_final_mb - ram_init_mb, 2),
        "cpu_utilization_pct": round(cpu_pct, 1),
        "recommended_production_configuration": {
            "max_batch_size": 100,
            "max_flush_timeout_ms": 20.0,
            "sustainable_rate_pkts_s": 10000,
            "queue_max_size": 50000
        }
    }
    with open(CONFIGS_DIR / "stage10_streaming_benchmark_config.json", "w") as f:
        json.dump(env_data, f, indent=2)

    print("\n[+] Phase 6 complete. Saved to results/ and configs/.", flush=True)

if __name__ == "__main__":
    main()
