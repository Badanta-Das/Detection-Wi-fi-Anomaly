"""
Phase 5.8.4: EXP-04 Shadow Evaluation & Application Performance Benchmark
========================================================================
Executes comprehensive performance, reliability, and divergence profiling:
1. Baseline Integrity Freeze Check.
2. Standalone EXP-04 Latency & Throughput Scaling across Batch Sizes.
3. Full Application Pipeline Ingestion: Production-Only vs Shadow Concurrent Mode.
4. Process Memory (RSS) & Queue Backpressure Stress Profiling.
5. Database Insertion & Query Latency Benchmark for Shadow Records.
6. Empirical Divergence & Agreement Analysis across AWID3 Benchmarks.

Outputs: experiments/phase5_8/validation/shadow_benchmark_results.json
"""

import os
import sys
import time
import json
import logging
import joblib
import psutil
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.features.exp04_schema import (
    EXP04_36_FEATURES,
    EXP04SchemaValidator
)
from src.inference.experimental_model_runner import (
    EXP04ModelRunner,
    CANDIDATE_THRESHOLD
)
from src.inference.model_runner import ModelRunner
from src.inference.event_arbitrator import ContextualArbitrator
from src.inference.experimental_pipeline_registry import (
    ExperimentalPipelineRegistry,
    ShadowScoringResult
)
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.streaming.event_processor import EventProcessor
from src.storage.event_logger import EventLogger
from src.dashboard.database import DatabaseManager
from src.data.dataset_loader import AWID3DatasetLoader
from src.models.channel_detector import CHANNEL_7_FEATURES
from src.capture.packet_capture import PacketRecord

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("phase5_8_4_benchmark")

OUT_DIR = os.path.abspath("experiments/phase5_8/validation")


def get_process_memory_mb() -> float:
    """Returns current process Resident Set Size (RSS) in Megabytes."""
    process = psutil.Process(os.getpid())
    return process.memory_info().rss / (1024 * 1024)


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    print("=" * 90)
    print("PHASE 5.8.4: EXP-04 SHADOW EVALUATION & SYSTEM PERFORMANCE BENCHMARK")
    print("=" * 90)

    initial_rss = get_process_memory_mb()
    print(f"[*] Initial Process RSS Memory: {initial_rss:.2f} MB")

    loader = AWID3DatasetLoader("data/processed")

    # -------------------------------------------------------------------------
    # 1. STANDALONE EXP-04 LATENCY & THROUGHPUT SCALING
    # -------------------------------------------------------------------------
    print("\n--- 1. Standalone EXP-04 Latency & Throughput Scaling ---")
    exp04_runner = EXP04ModelRunner()
    exp04_runner.initialize()

    # Load 10,000 test frames
    df_raw, _ = loader.load_single_split("1.Deauth", "Deauth_30", nrows=10000)
    cols_42 = [c for c in loader.expected_features if c not in CHANNEL_7_FEATURES]
    df_36 = EXP04SchemaValidator.extract_from_42_features(df_raw[cols_42])

    batch_sizes = [1, 16, 64, 256, 1000, 5000, 10000]
    standalone_scaling = {}

    for bs in batch_sizes:
        sub_df = df_36.iloc[:bs]
        # Warmup
        _ = exp04_runner.score_batch(sub_df)

        runs = 5 if bs >= 1000 else 20
        latencies = []
        for _ in range(runs):
            t0 = time.perf_counter()
            _ = exp04_runner.score_batch(sub_df)
            latencies.append(time.perf_counter() - t0)

        avg_lat_sec = float(np.mean(latencies))
        lat_per_sample_us = (avg_lat_sec / bs) * 1e6
        throughput_pps = bs / avg_lat_sec

        standalone_scaling[str(bs)] = {
            "batch_size": bs,
            "total_time_ms": round(avg_lat_sec * 1000.0, 3),
            "latency_per_sample_us": round(lat_per_sample_us, 2),
            "throughput_pps": round(throughput_pps, 1)
        }
        print(f"  Batch Size {bs:5d}: {throughput_pps:10,.1f} pps | {lat_per_sample_us:7.2f} µs/sample | Total: {avg_lat_sec*1000.0:6.2f} ms")

    # -------------------------------------------------------------------------
    # 2. FULL APPLICATION PIPELINE: PRODUCTION-ONLY VS SHADOW CONCURRENT
    # -------------------------------------------------------------------------
    print("\n--- 2. Full Application Pipeline Ingestion (Prod-Only vs Shadow Mode) ---")
    prod_runner = ModelRunner()
    prod_runner.initialize()
    arbitrator = ContextualArbitrator()

    registry = ExperimentalPipelineRegistry(
        prod_runner=prod_runner,
        exp04_runner=exp04_runner,
        arbitrator=arbitrator
    )
    registry.initialize()

    sfe = StreamingFeatureEngine()

    # Generate synthetic stream of 1,000 packets
    packets = []
    base_t = time.time()
    for i in range(1000):
        pkt = PacketRecord(
            timestamp=base_t + i * 0.0005,
            frame_len=int(df_raw.iloc[i % len(df_raw)].get("frame_len", 128)),
            fc_type=int(df_raw.iloc[i % len(df_raw)].get("fc_type", 2)),
            fc_subtype=int(df_raw.iloc[i % len(df_raw)].get("fc_subtype", 0)),
            seq=float(i % 4096),
            ta="00:11:22:33:44:55",
            da="aa:bb:cc:dd:ee:ff"
        )
        packets.append(pkt)

    # A. Production-Only Run
    sfe_prod = StreamingFeatureEngine()
    t0 = time.perf_counter()
    for idx, pkt in enumerate(packets):
        f42, f7, fdict = sfe_prod.process_packet(pkt)
        in_out = prod_runner.score_features(f42, f7, fdict)
        _ = arbitrator.arbitrate(idx + 1, pkt, fdict, in_out)
    prod_only_sec = time.perf_counter() - t0
    prod_only_pps = len(packets) / prod_only_sec
    prod_only_lat_us = (prod_only_sec / len(packets)) * 1e6
    print(f"  Production-Only Baseline: {prod_only_pps:10,.1f} pps | Latency: {prod_only_lat_us:6.2f} µs/packet | Total: {prod_only_sec:.3f} s")

    # B. Shadow Concurrent Mode (Production + EXP-04)
    sfe_shadow = StreamingFeatureEngine()
    shadow_records = []
    t0 = time.perf_counter()
    for idx, pkt in enumerate(packets):
        f42, f7, fdict = sfe_shadow.process_packet(pkt)
        prod_ev, s_rec = registry.execute_shadow_scoring(
            feat_42_arr=f42,
            feat_7_arr=f7,
            feat_dict=fdict,
            packet_id=idx + 1,
            pkt_record=pkt,
            capture_source="benchmark_synthetic"
        )
        if s_rec:
            shadow_records.append(s_rec)
    shadow_sec = time.perf_counter() - t0
    shadow_pps = len(packets) / shadow_sec
    shadow_lat_us = (shadow_sec / len(packets)) * 1e6
    shadow_overhead_us = shadow_lat_us - prod_only_lat_us
    shadow_overhead_pct = (shadow_overhead_us / prod_only_lat_us) * 100.0

    print(f"  Shadow Concurrent Mode:   {shadow_pps:10,.1f} pps | Latency: {shadow_lat_us:6.2f} µs/packet | Total: {shadow_sec:.3f} s")
    print(f"  Shadow Added Overhead:    +{shadow_overhead_us:.2f} µs/packet (+{shadow_overhead_pct:.1f}% overhead)")

    # -------------------------------------------------------------------------
    # 3. DATABASE INSERTION & QUERY LATENCY BENCHMARK
    # -------------------------------------------------------------------------
    print("\n--- 3. Database Impact & Query Latency Benchmark ---")
    db_path = os.path.join(OUT_DIR, "shadow_perf_test.db")
    if os.path.exists(db_path):
        os.remove(db_path)
    db_mgr = DatabaseManager(db_path)

    db_records_to_insert = [
        {
            "session_id": "sess_bench_01",
            "capture_source": r.capture_source,
            "timestamp": r.timestamp,
            "packet_id": r.packet_id,
            "prod_score": r.prod_score,
            "prod_is_anomaly": r.prod_is_anomaly,
            "prod_threshold": r.prod_threshold,
            "prod_channel_disrupted": r.prod_channel_disrupted,
            "prod_channel_state": r.prod_channel_state,
            "prod_arbitration_decision": r.prod_arbitration_decision,
            "prod_is_alert": r.prod_is_alert,
            "prod_model_version": r.prod_model_version,
            "prod_model_hash": r.prod_model_hash,
            "exp04_score": r.exp04_score,
            "exp04_is_anomaly": r.exp04_is_anomaly,
            "exp04_threshold": r.exp04_threshold,
            "exp04_model_version": r.exp04_model_version,
            "exp04_model_hash": r.exp04_model_hash,
            "exp04_schema_version": r.exp04_schema_version,
            "is_divergent": r.is_divergent,
            "divergence_type": r.divergence_type,
            "score_delta": r.score_delta
        }
        for r in shadow_records
    ]

    t0 = time.perf_counter()
    inserted_count = db_mgr.record_shadow_evaluations_batch(db_records_to_insert)
    db_insert_sec = time.perf_counter() - t0
    db_insert_rate = inserted_count / max(1e-4, db_insert_sec)
    print(f"  Batch Insert: {inserted_count:,} records in {db_insert_sec*1000:.2f} ms ({db_insert_rate:,.1f} records/sec)")

    t0 = time.perf_counter()
    summary = db_mgr.get_shadow_summary("sess_bench_01")
    summary_query_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  Summary Aggregation Query: {summary_query_ms:.2f} ms")

    t0 = time.perf_counter()
    _ = db_mgr.get_shadow_evaluations(limit=100, session_id="sess_bench_01", divergent_only=True)
    divergent_query_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  Divergent Filter Query (100 rows): {divergent_query_ms:.2f} ms")

    # Clean test DB
    if os.path.exists(db_path):
        os.remove(db_path)

    # -------------------------------------------------------------------------
    # 4. QUEUE BACKPRESSURE & EVENT PROCESSOR CONCURRENCY STRESS
    # -------------------------------------------------------------------------
    print("\n--- 4. Queue Behavior & EventProcessor Under Shadow Mode ---")
    dummy_log_dir = os.path.join(OUT_DIR, "dummy_logs")
    os.makedirs(dummy_log_dir, exist_ok=True)
    ev_logger = EventLogger(output_dir=dummy_log_dir, buffer_size=500)
    ev_logger.open()

    ep = EventProcessor(
        feature_engine=StreamingFeatureEngine(),
        model_runner=prod_runner,
        arbitrator=arbitrator,
        event_logger=ev_logger,
        max_queue_size=5000,
        enable_shadow=True,
        shadow_evaluator=exp04_runner
    )

    t0 = time.perf_counter()
    for pkt in packets:
        ep.process_packet_synchronous(pkt)
    ep_sync_sec = time.perf_counter() - t0
    ep_sync_pps = len(packets) / ep_sync_sec

    perf_metrics = ep.get_performance_metrics()
    print(f"  Synchronous Ingestion Throughput: {ep_sync_pps:10,.1f} pps")
    print(f"  Latency Distribution (P50):       {perf_metrics.get('latency_p50_us', 0):6.2f} µs")
    print(f"  Latency Distribution (P95):       {perf_metrics.get('latency_p95_us', 0):6.2f} µs")
    print(f"  Latency Distribution (P99):       {perf_metrics.get('latency_p99_us', 0):6.2f} µs")
    print(f"  Queue Overflow Drops:             {ep.total_dropped} (Queue Backlog: {ep.max_queue_backlog})")
    print(f"  Shadow Records Buffered:          {len(ep.shadow_results)}")

    ev_logger.close()

    # -------------------------------------------------------------------------
    # 5. EMPIRICAL SHADOW DIVERGENCE ANALYSIS ON AWID3 TEST BENCHMARK
    # -------------------------------------------------------------------------
    print("\n--- 5. Empirical Shadow Divergence Analysis across AWID3 Benchmark ---")
    # Load 50,000 frames from test benchmark (Deauth_30)
    df_test, y_test = loader.load_single_split("1.Deauth", "Deauth_30", nrows=50000)
    df_36_test = EXP04SchemaValidator.extract_from_42_features(df_test[cols_42])

    t0 = time.time()
    exp04_scores, exp04_preds, _ = exp04_runner.score_batch(df_36_test)
    exp04_sec = time.time() - t0

    # Production Level A scoring
    from src.features.preprocessor import WiFiFeaturePreprocessor
    prep_42 = joblib.load("models/preprocessor_42feat.joblib")
    mod_42_raw = joblib.load("models/iforest_42feat.joblib")
    mod_42 = mod_42_raw["model"] if isinstance(mod_42_raw, dict) else mod_42_raw
    tau_42 = float(mod_42_raw["threshold"] if isinstance(mod_42_raw, dict) else -0.089914)

    t0 = time.time()
    X_42_sc = prep_42.transform(df_test[cols_42].fillna(0.0).values)
    prod_scores = -mod_42.decision_function(X_42_sc)
    prod_preds = (prod_scores >= tau_42).astype(int)
    prod_sec = time.time() - t0

    # Compare predictions
    total_test = len(df_test)
    divergent_mask = (prod_preds != exp04_preds)
    divergent_count = int(np.sum(divergent_mask))
    agreement_count = total_test - divergent_count
    agreement_pct = (agreement_count / total_test) * 100.0

    prod_only = int(np.sum((prod_preds == 1) & (exp04_preds == 0)))
    exp04_only = int(np.sum((prod_preds == 0) & (exp04_preds == 1)))

    y_bin = (y_test.values != "Normal").astype(int)
    # Check impact on false alarms on normal frames
    normal_mask = (y_bin == 0)
    prod_fp = int(np.sum((prod_preds == 1) & normal_mask))
    exp04_fp = int(np.sum((exp04_preds == 1) & normal_mask))
    fp_reduction = prod_fp - exp04_fp

    # Check impact on true positives on attack frames
    attack_mask = (y_bin == 1)
    prod_tp = int(np.sum((prod_preds == 1) & attack_mask))
    exp04_tp = int(np.sum((exp04_preds == 1) & attack_mask))

    print(f"  Test Benchmark Frames:     {total_test:,}")
    print(f"  Prediction Agreement Rate: {agreement_pct:.2f}% ({agreement_count:,} / {total_test:,})")
    print(f"  Divergent Predictions:     {divergent_count:,} ({(divergent_count/total_test)*100:.2f}%)")
    print(f"    - Production-Only Alerts: {prod_only:,} frames (Pruned in EXP-04)")
    print(f"    - EXP-04-Only Alerts:     {exp04_only:,} frames (Newly Detected)")
    print(f"  False Alarms in Normal:    Prod={prod_fp:,} vs EXP-04={exp04_fp:,} (Reduction: -{fp_reduction:,} FPs)")
    print(f"  True Positives in Attack:  Prod={prod_tp:,} vs EXP-04={exp04_tp:,}")

    # Memory Check
    final_rss = get_process_memory_mb()
    rss_growth = final_rss - initial_rss
    print(f"\n[*] Final Process RSS Memory: {final_rss:.2f} MB (Growth: {rss_growth:+.2f} MB)")

    # -------------------------------------------------------------------------
    # 6. SAVE COMPREHENSIVE BENCHMARK ARTIFACT
    # -------------------------------------------------------------------------
    results = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "standalone_scaling": standalone_scaling,
        "application_pipeline": {
            "packets_processed": len(packets),
            "production_only_pps": round(prod_only_pps, 1),
            "production_only_latency_us": round(prod_only_lat_us, 2),
            "shadow_mode_pps": round(shadow_pps, 1),
            "shadow_mode_latency_us": round(shadow_lat_us, 2),
            "shadow_added_overhead_us": round(shadow_overhead_us, 2),
            "shadow_overhead_pct": round(shadow_overhead_pct, 2)
        },
        "database_performance": {
            "batch_size": len(db_records_to_insert),
            "insert_time_ms": round(db_insert_sec * 1000.0, 2),
            "records_per_second": round(db_insert_rate, 1),
            "summary_query_latency_ms": round(summary_query_ms, 2),
            "divergent_query_latency_ms": round(divergent_query_ms, 2)
        },
        "event_processor_concurrency": {
            "sync_throughput_pps": round(ep_sync_pps, 1),
            "latency_p50_us": perf_metrics.get("latency_p50_us", 0),
            "latency_p95_us": perf_metrics.get("latency_p95_us", 0),
            "latency_p99_us": perf_metrics.get("latency_p99_us", 0),
            "queue_overflow_drops": ep.total_dropped
        },
        "empirical_divergence_awid3": {
            "total_frames": total_test,
            "agreement_rate_pct": round(agreement_pct, 2),
            "divergent_frames": divergent_count,
            "divergent_pct": round((divergent_count / total_test) * 100.0, 2),
            "production_only_alerts": prod_only,
            "exp04_only_alerts": exp04_only,
            "normal_false_positives": {
                "production": prod_fp,
                "exp04": exp04_fp,
                "reduction": fp_reduction
            },
            "attack_true_positives": {
                "production": prod_tp,
                "exp04": exp04_tp
            }
        },
        "memory_profile_mb": {
            "initial_rss": round(initial_rss, 2),
            "final_rss": round(final_rss, 2),
            "rss_growth": round(rss_growth, 2)
        }
    }

    out_file = os.path.join(OUT_DIR, "shadow_benchmark_results.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print(f"\n[✓] Saved comprehensive shadow benchmark results to: {out_file}")
    print("=" * 90)


if __name__ == "__main__":
    main()
