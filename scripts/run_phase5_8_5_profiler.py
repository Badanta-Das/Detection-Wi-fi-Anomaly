"""
Phase 5.8.5 Profiler: Comprehensive Component Breakdown and Bottleneck Identification
=====================================================================================
Instruments every stage of the packet processing pipeline independently:
1. Feature extraction
2. Production Level A & Level B scoring
3. Production arbitration & logging
4. Shadow feature extraction & projection
5. Shadow DataFrame construction
6. Shadow scaling (RobustScaler)
7. Shadow inference (IsolationForest decision_function)
8. Shadow divergence check & telemetry
9. Queue depth, worker latency, and memory allocations
"""

import os
import sys
import time
import json
import psutil
import tracemalloc
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.capture.packet_capture import PacketRecord
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.inference.model_runner import ModelRunner
from src.inference.event_arbitrator import ContextualArbitrator
from src.storage.event_logger import EventLogger
from src.inference.experimental_model_runner import EXP04ModelRunner
from src.features.exp04_schema import EXP04SchemaValidator, EXP04_36_FEATURES
from src.data.dataset_loader import AWID3DatasetLoader

PROFILING_OUT = os.path.abspath("reports/phase5/profiling_results_phase5_8_5.json")


def generate_synthetic_packets(n=1000):
    loader = AWID3DatasetLoader("data/processed")
    df_raw, _ = loader.load_single_split("1.Deauth", "Deauth_30", nrows=n)
    packets = []
    base_t = time.time()
    for i in range(n):
        row = df_raw.iloc[i % len(df_raw)]
        pkt = PacketRecord(
            timestamp=base_t + i * 0.0005,
            frame_len=int(row.get("frame_len", 128)),
            fc_type=int(row.get("fc_type", 2)),
            fc_subtype=int(row.get("fc_subtype", 0)),
            seq=float(i % 4096),
            ta="00:11:22:33:44:55",
            da="aa:bb:cc:dd:ee:ff"
        )
        packets.append(pkt)
    return packets


def profile_isolated_components(packets):
    print("=" * 80)
    print("PHASE 5.8.5: ISOLATED STAGE PROFILING & BOTTLENECK IDENTIFICATION")
    print("=" * 80)

    # Initialize engines
    sfe = StreamingFeatureEngine()
    prod_runner = ModelRunner()
    prod_runner.initialize()
    arbitrator = ContextualArbitrator()

    exp04_runner = EXP04ModelRunner()
    exp04_runner.initialize()

    dummy_log_dir = "experiments/phase5_8/profiler_dummy_logs"
    os.makedirs(dummy_log_dir, exist_ok=True)
    ev_logger = EventLogger(output_dir=dummy_log_dir, buffer_size=1000)
    ev_logger.open()

    n = len(packets)

    # Profiling arrays (microseconds)
    durations = {
        "feature_extraction_us": [],
        "prod_level_a_prep_us": [],
        "prod_level_a_infer_us": [],
        "prod_level_b_prep_us": [],
        "prod_level_b_infer_us": [],
        "prod_arbitration_us": [],
        "prod_logging_us": [],
        # Shadow unoptimized path
        "shadow_dict_extraction_us": [],
        "shadow_dataframe_creation_us": [],
        "shadow_scaling_us": [],
        "shadow_inference_us": [],
        "shadow_divergence_logic_us": []
    }

    # Extract scalers and models for sub-component micro-profiling
    prep_42 = prod_runner.level_a_prep
    mod_42 = prod_runner.level_a_model
    prep_7 = prod_runner.level_b_prep
    mod_7 = prod_runner.level_b_model

    scaler_36 = exp04_runner.scaler
    mod_36 = exp04_runner.model

    tracemalloc.start()
    rss_start = psutil.Process().memory_info().rss / (1024 * 1024)

    for i, pkt in enumerate(packets):
        # 1. Feature extraction
        t0 = time.perf_counter()
        f42, f7, fdict = sfe.process_packet(pkt)
        durations["feature_extraction_us"].append((time.perf_counter() - t0) * 1e6)

        # 2. Production Level A prep
        t0 = time.perf_counter()
        X_42_raw = f42.reshape(1, -1)
        X_42_sc = prep_42.transform(X_42_raw)
        durations["prod_level_a_prep_us"].append((time.perf_counter() - t0) * 1e6)

        # Production Level A infer
        t0 = time.perf_counter()
        score_a = float(mod_42.score_samples(X_42_sc)[0])
        is_level_a_anom = bool(score_a >= prod_runner.level_a_threshold)
        durations["prod_level_a_infer_us"].append((time.perf_counter() - t0) * 1e6)

        # 3. Production Level B prep
        t0 = time.perf_counter()
        X_7_raw = f7.reshape(1, -1)
        X_7_df = pd.DataFrame(X_7_raw, columns=sfe.level_b_columns)
        X_7_sc = prep_7.transform(X_7_df)
        durations["prod_level_b_prep_us"].append((time.perf_counter() - t0) * 1e6)

        # Production Level B infer
        t0 = time.perf_counter()
        chan_states = mod_7.detect_channel_state(X_7_sc, raw_channel_df=X_7_df)
        chan_info = chan_states[0]
        durations["prod_level_b_infer_us"].append((time.perf_counter() - t0) * 1e6)

        in_out = {
            "score_a": score_a,
            "is_level_a_anom": is_level_a_anom,
            "threshold_a": prod_runner.level_a_threshold,
            "score_b": float(chan_info["channel_score"]),
            "is_channel_disrupted": bool(chan_info["is_channel_disrupted"]),
            "channel_state": str(chan_info["channel_state"]),
            "threshold_b": prod_runner.level_b_threshold,
            "channel_evidence": chan_info.get("evidence", {})
        }

        # 4. Arbitration
        t0 = time.perf_counter()
        arb_ev, raw_ev = arbitrator.arbitrate(i + 1, pkt, fdict, in_out)
        durations["prod_arbitration_us"].append((time.perf_counter() - t0) * 1e6)

        # 5. Logging
        t0 = time.perf_counter()
        ev_logger.log_arbitrated_event(arb_ev)
        durations["prod_logging_us"].append((time.perf_counter() - t0) * 1e6)

        # 6. Shadow Unoptimized Path: Dict extraction
        t0 = time.perf_counter()
        raw_vec_36 = EXP04SchemaValidator.extract_from_streaming_dict(fdict)
        arr_36 = raw_vec_36.reshape(1, -1)
        durations["shadow_dict_extraction_us"].append((time.perf_counter() - t0) * 1e6)

        # 7. Shadow DataFrame creation
        t0 = time.perf_counter()
        df_input_36 = pd.DataFrame(arr_36, columns=EXP04_36_FEATURES)
        durations["shadow_dataframe_creation_us"].append((time.perf_counter() - t0) * 1e6)

        # 8. Shadow scaling
        t0 = time.perf_counter()
        scaled_X_36 = scaler_36.transform(df_input_36)
        durations["shadow_scaling_us"].append((time.perf_counter() - t0) * 1e6)

        # 9. Shadow inference
        t0 = time.perf_counter()
        raw_score_36 = float(-mod_36.decision_function(scaled_X_36)[0])
        is_anom_36 = bool(raw_score_36 >= exp04_runner.threshold)
        durations["shadow_inference_us"].append((time.perf_counter() - t0) * 1e6)

        # 10. Shadow divergence logic
        t0 = time.perf_counter()
        is_divergent = bool(is_level_a_anom != is_anom_36)
        div_type = "PROD_ONLY" if (is_level_a_anom and not is_anom_36) else ("EXP04_ONLY" if is_anom_36 else "AGREEMENT")
        durations["shadow_divergence_logic_us"].append((time.perf_counter() - t0) * 1e6)

    current_mem, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss_end = psutil.Process().memory_info().rss / (1024 * 1024)
    ev_logger.close()

    # Calculate statistics
    stats = {}
    print("\n--- INDEPENDENT COMPONENT LATENCY BREAKDOWN (N=1,000 Packets) ---")
    print(f"{'Component':<35} | {'Mean (µs)':>10} | {'Median (µs)':>11} | {'P95 (µs)':>10} | {'P99 (µs)':>10} | {'% of Total':>10}")
    print("-" * 96)

    total_mean = sum(float(np.mean(v)) for v in durations.values())
    prod_mean = sum(float(np.mean(durations[k])) for k in [
        "feature_extraction_us", "prod_level_a_prep_us", "prod_level_a_infer_us",
        "prod_level_b_prep_us", "prod_level_b_infer_us", "prod_arbitration_us", "prod_logging_us"
    ])
    shadow_mean = sum(float(np.mean(durations[k])) for k in [
        "shadow_dict_extraction_us", "shadow_dataframe_creation_us", "shadow_scaling_us",
        "shadow_inference_us", "shadow_divergence_logic_us"
    ])

    for k, v in durations.items():
        arr = np.array(v)
        mean_val = float(np.mean(arr))
        med_val = float(np.median(arr))
        p95_val = float(np.percentile(arr, 95))
        p99_val = float(np.percentile(arr, 99))
        pct = (mean_val / total_mean) * 100.0

        stats[k] = {
            "mean_us": round(mean_val, 2),
            "median_us": round(med_val, 2),
            "p95_us": round(p95_val, 2),
            "p99_us": round(p99_val, 2),
            "pct_of_total": round(pct, 2)
        }
        print(f"{k:<35} | {mean_val:10.2f} | {med_val:11.2f} | {p95_val:10.2f} | {p99_val:10.2f} | {pct:9.2f}%")

    print("-" * 96)
    print(f"{'TOTAL PRODUCTION BASELINE':<35} | {prod_mean:10.2f} µs | ({1e6/prod_mean:7.1f} pps capacity)")
    print(f"{'TOTAL SHADOW PATH (UNOPTIMIZED)':<35} | {shadow_mean:10.2f} µs | ({shadow_mean/prod_mean*100:6.1f}% of production)")
    print(f"{'TOTAL COMBINED (SERIAL)':<35} | {total_mean:10.2f} µs | ({1e6/total_mean:7.1f} pps combined)")
    print("=" * 96)

    # Save results
    report_data = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "packet_count": n,
        "production_mean_us": round(prod_mean, 2),
        "production_capacity_pps": round(1e6 / prod_mean, 1),
        "shadow_mean_us": round(shadow_mean, 2),
        "shadow_overhead_pct": round((shadow_mean / prod_mean) * 100.0, 2),
        "total_combined_mean_us": round(total_mean, 2),
        "combined_pps": round(1e6 / total_mean, 1),
        "memory": {
            "rss_start_mb": round(rss_start, 2),
            "rss_end_mb": round(rss_end, 2),
            "rss_delta_mb": round(rss_end - rss_start, 2),
            "tracemalloc_peak_mb": round(peak_mem / (1024 * 1024), 2)
        },
        "components": stats
    }

    with open(PROFILING_OUT, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2)

    print(f"\n[✓] Profiling analysis saved to: {PROFILING_OUT}")

    # Clean up dummy logs
    if os.path.exists(dummy_log_dir):
        import shutil
        shutil.rmtree(dummy_log_dir)


if __name__ == "__main__":
    pkts = generate_synthetic_packets(1000)
    profile_isolated_components(pkts)
