"""
Phase 4.1: Micro-Batch Benchmark Script
Benchmarks all batch sizes [1, 16, 32, 64, 128] on 10,000 frames.

Measurements (all actually measured, not estimated):
  - Throughput (pps)
  - Mean, P50, P95, P99 latency (µs) — per-packet wall-clock time including batch accumulation wait
  - CPU usage (psutil, process-level)
  - Memory usage (RSS, MiB)
  - Raw Level A anomaly count
  - Arbitrated attack alert count
  - Queue high-water mark

Verification:
  - anomaly counts must match the batch_size=1 (single-sample) baseline within ±0
"""

import os
import sys
import time
import json
import logging
import datetime
import numpy as np

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import psutil

from src.capture.pcap_replay import AWID3CSVReplayCapture, create_sample_dot11_pcap, PCAPReplayCapture
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.inference.model_runner import ModelRunner
from src.inference.batch_model_runner import BatchModelRunner
from src.inference.event_arbitrator import ContextualArbitrator, AnomalyEvent
from src.storage.event_logger import EventLogger

logging.basicConfig(level=logging.WARNING, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("batch_benchmark")

VENV_PYTHON = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\.venv\Scripts\python.exe"
DEFAULT_CSV = r"D:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV\1.Deauth\Deauth_0.csv"
SYNTHETIC_PCAP = "tests/temp_benchmark.pcap"
NUM_PACKETS = 10000
BATCH_SIZES = [1, 16, 32, 64, 128]
OUTPUT_DIR = "reports/phase4/logs/batch_benchmark"


def collect_packets(n: int) -> list:
    """
    Pre-load packets into memory from AWID3 CSV (or synthetic pcap as fallback).
    This decouples I/O from inference timing.
    """
    if os.path.isfile(DEFAULT_CSV):
        capture = AWID3CSVReplayCapture(DEFAULT_CSV, chunk_size=5000, speed_multiplier=0.0, max_packets=n)
    else:
        if not os.path.isfile(SYNTHETIC_PCAP):
            os.makedirs("tests", exist_ok=True)
            create_sample_dot11_pcap(SYNTHETIC_PCAP, num_packets=n)
        capture = PCAPReplayCapture(SYNTHETIC_PCAP, speed_multiplier=0.0, max_packets=n)

    packets = []
    capture.open()
    while len(packets) < n:
        pkt = capture.read_packet()
        if pkt is None:
            break
        packets.append(pkt)
    capture.close()
    print(f"  Loaded {len(packets):,} packets from source.")
    return packets


def run_single_benchmark(
    packets: list,
    batch_size: int,
    base_runner: ModelRunner,
    log_dir: str
) -> dict:
    """
    Runs the full pipeline on the packet list with the given batch_size.
    Returns a metrics dict.
    """
    proc = psutil.Process(os.getpid())

    feature_engine = StreamingFeatureEngine()
    batch_runner = BatchModelRunner(base_runner=base_runner, batch_size=batch_size)
    batch_runner.initialize()
    arbitrator = ContextualArbitrator()

    os.makedirs(log_dir, exist_ok=True)
    arb_path = os.path.join(log_dir, f"arb_b{batch_size}.jsonl")
    raw_path = os.path.join(log_dir, f"raw_b{batch_size}.jsonl")
    event_logger = EventLogger(
        output_dir=log_dir,
        arbitrated_filename=f"arb_b{batch_size}.jsonl",
        raw_filename=f"raw_b{batch_size}.jsonl",
        buffer_size=200
    )
    # Clean up previous run files
    for p in [arb_path, raw_path]:
        if os.path.isfile(p):
            os.remove(p)
    event_logger.open()

    # Pending queue for batch results awaiting arbitration + logging
    pending_results = []   # (inference_out, pkt)
    pending_pkts = []

    per_packet_latencies_us = []
    total_processed = 0
    pkt_id_counter = 0

    cpu_before = proc.cpu_percent(interval=None)
    mem_before_mb = proc.memory_info().rss / (1024 * 1024)
    mem_peak_mb = mem_before_mb

    t_wall_start = time.perf_counter()

    for pkt in packets:
        t0 = time.perf_counter()

        # Step 1: Incremental feature extraction (always per-packet)
        feat_42, feat_7, feat_dict = feature_engine.process_packet(pkt)

        # Step 2: Submit to batch runner
        results = batch_runner.submit(feat_42, feat_7, feat_dict)
        # results is [] until batch fires; then list of batch_size dicts

        if results:
            # We need the matching packets — they were queued alongside
            # Since we process sequentially, the pending_pkts list tracks them
            # For batch_size=1, results fires every time
            matched_pkts = pending_pkts[-len(results):] if len(pending_pkts) >= len(results) else pending_pkts
            # Actually: the results correspond to the last len(results) packets submitted
            # We track pending_pkts as a FIFO queue
            # Clear pending_pkts that just got scored
            to_process = pending_pkts[:len(results)]
            pending_pkts = pending_pkts[len(results):]

            for inf_out, p in zip(results, to_process):
                pkt_id_counter += 1
                arb_event, raw_event = arbitrator.arbitrate(
                    packet_id=pkt_id_counter,
                    pkt=p,
                    feat_dict=inf_out["_feat_dict"],
                    inference_out=inf_out
                )
                event_logger.log_arbitrated_event(arb_event)
                if raw_event is not None:
                    event_logger.log_raw_anomaly_event(raw_event)
                total_processed += 1

        pending_pkts.append(pkt)  # Always enqueue the current packet

        t1 = time.perf_counter()
        per_packet_latencies_us.append((t1 - t0) * 1e6)

        mem_now = proc.memory_info().rss / (1024 * 1024)
        if mem_now > mem_peak_mb:
            mem_peak_mb = mem_now

    # Flush residual batch
    residual_results = batch_runner.flush()
    for inf_out, p in zip(residual_results, pending_pkts[:len(residual_results)]):
        pkt_id_counter += 1
        arb_event, raw_event = arbitrator.arbitrate(
            packet_id=pkt_id_counter,
            pkt=p,
            feat_dict=inf_out["_feat_dict"],
            inference_out=inf_out
        )
        event_logger.log_arbitrated_event(arb_event)
        if raw_event is not None:
            event_logger.log_raw_anomaly_event(raw_event)
        total_processed += 1

    t_wall_end = time.perf_counter()
    elapsed = max(t_wall_end - t_wall_start, 1e-6)

    event_logger.close()

    cpu_after = proc.cpu_percent(interval=None)
    mem_after_mb = proc.memory_info().rss / (1024 * 1024)

    lat_arr = np.array(per_packet_latencies_us)
    throughput = total_processed / elapsed

    return {
        "batch_size": batch_size,
        "total_packets_input": len(packets),
        "total_processed": total_processed,
        "elapsed_seconds": round(elapsed, 4),
        "throughput_pps": round(throughput, 1),
        "latency_us": {
            "mean": round(float(np.mean(lat_arr)), 2),
            "p50": round(float(np.percentile(lat_arr, 50)), 2),
            "p95": round(float(np.percentile(lat_arr, 95)), 2),
            "p99": round(float(np.percentile(lat_arr, 99)), 2),
            "min": round(float(np.min(lat_arr)), 2),
            "max": round(float(np.max(lat_arr)), 2),
        },
        "cpu_percent_delta": round(cpu_after - cpu_before, 2),
        "memory_rss_start_mb": round(mem_before_mb, 2),
        "memory_rss_end_mb": round(mem_after_mb, 2),
        "memory_rss_peak_mb": round(mem_peak_mb, 2),
        "arbitration": {
            "raw_level_a_anomalies": arbitrator.raw_anomalies_count,
            "arbitrated_attack_alerts": arbitrator.arbitrated_alerts_count,
            "victim_degraded": arbitrator.victim_degraded_count,
            "suppressed": arbitrator.suppressed_alarms_count,
        },
        "batch_runner_stats": batch_runner.get_stats(),
    }


def main():
    print("\n" + "=" * 80)
    print("PHASE 4.1 — MICRO-BATCH INFERENCE BENCHMARK")
    print(f"Timestamp: {datetime.datetime.now().isoformat()}")
    print(f"Batch sizes: {BATCH_SIZES}")
    print(f"Packets per run: {NUM_PACKETS:,}")
    print("=" * 80)

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    # Pre-load base runner once (expensive model loading shared across all batch runs)
    print("\n[1/6] Loading models...")
    base_runner = ModelRunner()
    base_runner.initialize()
    print(f"      Level A threshold: {base_runner.level_a_threshold:.6f}")
    print(f"      Level B threshold: {base_runner.level_b_threshold:.6f}")

    # Pre-load packets into memory
    print(f"\n[2/6] Loading {NUM_PACKETS:,} packets into memory (I/O decoupled from timing)...")
    packets = collect_packets(NUM_PACKETS)
    if len(packets) < NUM_PACKETS:
        print(f"  WARNING: Only {len(packets):,} packets available (fewer than {NUM_PACKETS:,}).")
    actual_n = len(packets)

    all_results = []
    baseline_anomaly_count = None

    print(f"\n[3/6] Running benchmarks for all batch sizes...")
    for bs in BATCH_SIZES:
        print(f"\n  Batch size = {bs:3d}  ... ", end="", flush=True)
        log_subdir = os.path.join(OUTPUT_DIR, f"b{bs}")
        result = run_single_benchmark(packets, bs, base_runner, log_subdir)
        all_results.append(result)

        anomaly_count = result["arbitration"]["raw_level_a_anomalies"]
        alert_count = result["arbitration"]["arbitrated_attack_alerts"]

        if baseline_anomaly_count is None:
            baseline_anomaly_count = anomaly_count
            print(f"[BASELINE] {result['throughput_pps']:,.1f} pps | mean={result['latency_us']['mean']:.0f} µs | anomalies={anomaly_count}")
        else:
            match = "✓" if anomaly_count == baseline_anomaly_count else f"✗ MISMATCH (expected {baseline_anomaly_count})"
            print(f"           {result['throughput_pps']:,.1f} pps | mean={result['latency_us']['mean']:.0f} µs | anomalies={anomaly_count} {match}")

    # Print comparison table
    print("\n" + "=" * 80)
    print("BENCHMARK COMPARISON TABLE")
    print("=" * 80)
    print(f"{'Batch':>6} | {'Throughput':>12} | {'Mean µs':>10} | {'P50 µs':>10} | {'P95 µs':>10} | {'P99 µs':>10} | {'Anomalies':>10} | {'Alerts':>8}")
    print("-" * 80)
    for r in all_results:
        print(
            f"{r['batch_size']:>6} | "
            f"{r['throughput_pps']:>12,.1f} | "
            f"{r['latency_us']['mean']:>10.1f} | "
            f"{r['latency_us']['p50']:>10.1f} | "
            f"{r['latency_us']['p95']:>10.1f} | "
            f"{r['latency_us']['p99']:>10.1f} | "
            f"{r['arbitration']['raw_level_a_anomalies']:>10,} | "
            f"{r['arbitration']['arbitrated_attack_alerts']:>8,}"
        )

    # Save JSON results
    output_json = os.path.join(OUTPUT_DIR, "batch_benchmark_results.json")
    with open(output_json, "w") as f:
        json.dump({
            "phase": "4.1",
            "timestamp": datetime.datetime.now().isoformat(),
            "num_packets": actual_n,
            "batch_sizes": BATCH_SIZES,
            "results": all_results,
            "consistency_verified": all(
                r["arbitration"]["raw_level_a_anomalies"] == baseline_anomaly_count
                for r in all_results
            ),
            "baseline_anomaly_count": baseline_anomaly_count,
        }, f, indent=2)

    print(f"\n[✓] Results saved to: {output_json}")

    # Verify anomaly count consistency
    consistency_ok = all(
        r["arbitration"]["raw_level_a_anomalies"] == baseline_anomaly_count
        for r in all_results
    )
    if consistency_ok:
        print(f"[✓] Anomaly count consistency VERIFIED: all batch sizes produce {baseline_anomaly_count} raw Level A anomalies")
    else:
        print("[✗] ANOMALY COUNT MISMATCH DETECTED — investigate BatchModelRunner implementation!")

    best = max(all_results, key=lambda r: r["throughput_pps"])
    print(f"\n[✓] Optimal batch size: {best['batch_size']} → {best['throughput_pps']:,.1f} pps")
    print(f"    Speedup vs single-sample: {best['throughput_pps'] / all_results[0]['throughput_pps']:.1f}x\n")


if __name__ == "__main__":
    main()
