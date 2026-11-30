"""
Phase 5.8.5: Controlled Sustained Performance Benchmark
======================================================
Executes comparative sustained streaming replay workloads across three configurations:
  Configuration A: Production-Only Baseline
  Configuration B: Production + EXP-04 Shadow (Unoptimized Serial Execution)
  Configuration C: Production + EXP-04 Shadow (Optimized Asynchronous Micro-Batched Execution)

Workload: Controlled IEEE 802.11 PCAP streaming replay (data/datasets/sustained_stability_repertoire.pcap).
Monitors per checkpoint (every 10 seconds):
- Wall-clock elapsed time (s)
- Frames enqueued and processed
- Queue depth, high-water mark, and overflow drops
- Process RSS memory (MB) and net growth
- CPU utilization (%)
- Per-packet latency distribution (Mean, Median, P95, P99)
- Effective throughput (pps)
- Shadow evaluations, divergences, and drop telemetry

Outputs: reports/phase5/sustained_benchmark_results_phase5_8_5.json
"""

import os
import sys
import time
import json
import queue
import logging
import argparse
import threading
import psutil
import numpy as np
from typing import Dict, Any, List, Optional

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.capture.pcap_replay import PCAPReplayCapture
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.inference.model_runner import ModelRunner
from src.inference.event_arbitrator import ContextualArbitrator
from src.storage.event_logger import EventLogger
from src.inference.experimental_model_runner import EXP04ModelRunner
from src.streaming.event_processor import EventProcessor

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("phase5_8_5_sustained")

PCAP_PATH = os.path.abspath("data/datasets/sustained_stability_repertoire.pcap")
OUT_JSON = os.path.abspath("reports/phase5/sustained_benchmark_results_phase5_8_5.json")
LOG_BASE = os.path.abspath("experiments/phase5_8/sustained_test_logs")


class SustainedBenchmarkRunner:
    def __init__(
        self,
        mode: str,
        duration_seconds: int = 300,
        interval_seconds: int = 10,
        target_pps: float = 60.0,
        queue_capacity: int = 5000
    ):
        self.mode = mode
        self.duration_seconds = duration_seconds
        self.interval_seconds = interval_seconds
        self.target_pps = target_pps
        self.queue_capacity = queue_capacity

        self.log_dir = os.path.join(LOG_BASE, f"logs_{mode}")
        os.makedirs(self.log_dir, exist_ok=True)
        self.ev_logger = EventLogger(output_dir=self.log_dir, buffer_size=1000)
        self.ev_logger.open()

        self.prod_runner = ModelRunner()
        self.prod_runner.initialize()
        self.arbitrator = ContextualArbitrator()

        self.exp04_runner = None
        enable_shadow = False
        async_shadow = True

        if mode == "prod":
            enable_shadow = False
            async_shadow = False
        elif mode == "unoptimized":
            self.exp04_runner = EXP04ModelRunner()
            self.exp04_runner.initialize()
            enable_shadow = True
            async_shadow = False   # Serial synchronous execution (Phase 5.8.4 behavior)
        elif mode == "optimized":
            self.exp04_runner = EXP04ModelRunner()
            self.exp04_runner.initialize()
            enable_shadow = True
            async_shadow = True    # Asynchronous micro-batched worker (Phase 5.8.5 optimized)
        else:
            raise ValueError(f"Unknown mode: {mode}")

        self.ep = EventProcessor(
            feature_engine=StreamingFeatureEngine(),
            model_runner=self.prod_runner,
            arbitrator=self.arbitrator,
            event_logger=self.ev_logger,
            max_queue_size=queue_capacity,
            enable_shadow=enable_shadow,
            shadow_evaluator=self.exp04_runner,
            async_shadow=async_shadow,
            max_shadow_queue_size=10000,
            shadow_batch_size=64
        )

        self.stop_event = threading.Event()
        self.producer_thread = None
        self.total_enqueued = 0
        self.total_dropped_producer = 0

    def _producer_loop(self):
        """Continuously reads from PCAP and feeds EventProcessor bounded queue at target_pps."""
        sleep_sec = 1.0 / self.target_pps if self.target_pps > 0 else 0.001
        while not self.stop_event.is_set():
            cap = PCAPReplayCapture(PCAP_PATH, speed_multiplier=0.0)
            try:
                cap.open()
            except Exception as e:
                logger.error(f"Error opening PCAP: {e}")
                time.sleep(0.5)
                continue

            try:
                while not self.stop_event.is_set():
                    pkt = cap.read_packet()
                    if pkt is None:
                        break   # Loop back to beginning of PCAP
                    submitted = self.ep.submit_packet(pkt)
                    self.total_enqueued += 1
                    if not submitted:
                        self.total_dropped_producer += 1
                    if sleep_sec > 0:
                        time.sleep(sleep_sec)
            except Exception as e:
                logger.error(f"Producer exception: {e}")
            finally:
                cap.close()

    def run(self) -> Dict[str, Any]:
        logger.info(f"=== STARTING RUN: Configuration '{self.mode}' (Target Duration: {self.duration_seconds}s) ===")
        self.ep.start()

        process = psutil.Process()
        initial_rss = process.memory_info().rss / (1024 * 1024)

        self.producer_thread = threading.Thread(target=self._producer_loop, daemon=True)
        self.producer_thread.start()

        start_time = time.time()
        checkpoints = []
        last_check = start_time

        while time.time() - start_time < self.duration_seconds:
            time.sleep(1.0)
            now = time.time()
            if now - last_check >= self.interval_seconds:
                last_check = now
                elapsed = now - start_time
                current_rss = process.memory_info().rss / (1024 * 1024)
                cpu_pct = process.cpu_percent(interval=None)
                q_depth = self.ep._queue.qsize()

                ckpt = {
                    "elapsed_s": round(elapsed, 1),
                    "enqueued": self.ep.total_enqueued,
                    "processed": self.ep.total_processed,
                    "dropped": self.ep.total_dropped,
                    "queue_depth": q_depth,
                    "rss_mb": round(current_rss, 2),
                    "cpu_pct": round(cpu_pct, 1)
                }
                checkpoints.append(ckpt)
                logger.info(
                    f"[{self.mode.upper():<11}] T={elapsed:5.1f}s | Processed: {self.ep.total_processed:6d} | "
                    f"Q: {q_depth:4d} | Drops: {self.ep.total_dropped:3d} | RSS: {current_rss:6.2f} MB | CPU: {cpu_pct:4.1f}%"
                )

        # Stop producer and drain queue
        self.stop_event.set()
        if self.producer_thread:
            self.producer_thread.join(timeout=2.0)

        logger.info(f"Draining remaining queue items for '{self.mode}'...")
        self.ep.stop(wait_drain=True)
        self.ev_logger.close()

        actual_duration = time.time() - start_time
        final_rss = process.memory_info().rss / (1024 * 1024)
        perf = self.ep.get_performance_metrics()
        shadow_perf = self.ep.get_shadow_metrics() if self.ep.enable_shadow else None
        overflow = self.ep.get_overflow_report()

        logger.info(f"=== COMPLETED RUN: Configuration '{self.mode}' in {actual_duration:.2f}s ===")

        # Clean temporary logs
        if os.path.exists(self.log_dir):
            import shutil
            shutil.rmtree(self.log_dir)

        return {
            "mode": self.mode,
            "target_duration_s": self.duration_seconds,
            "actual_duration_s": round(actual_duration, 2),
            "initial_rss_mb": round(initial_rss, 2),
            "final_rss_mb": round(final_rss, 2),
            "rss_growth_mb": round(final_rss - initial_rss, 2),
            "performance": perf,
            "shadow_performance": shadow_perf,
            "overflow_report": overflow,
            "checkpoints_count": len(checkpoints),
            "checkpoints": checkpoints
        }


def main():
    parser = argparse.ArgumentParser(description="Phase 5.8.5 Sustained Benchmark Harness")
    parser.add_argument("--mode", choices=["all", "prod", "unoptimized", "optimized"], default="all")
    parser.add_argument("--duration", type=int, default=180, help="Duration in seconds per configuration (default 180s)")
    args = parser.parse_args()

    print("=" * 90)
    print("PHASE 5.8.5: COMPARATIVE SUSTAINED PERFORMANCE BENCHMARK")
    print(f"Configurations to test: {args.mode.upper()}")
    print(f"Workload Source: {PCAP_PATH}")
    print(f"Duration per test: {args.duration} seconds ({args.duration/60:.1f} minutes)")
    print("=" * 90)

    modes_to_run = ["prod", "unoptimized", "optimized"] if args.mode == "all" else [args.mode]
    results = {}

    for m in modes_to_run:
        print(f"\n>>> Running Sustained Configuration: {m.upper()} <<<\n")
        runner = SustainedBenchmarkRunner(
            mode=m,
            duration_seconds=args.duration,
            interval_seconds=15,
            target_pps=55.0,
            queue_capacity=5000
        )
        res = runner.run()
        results[m] = res
        time.sleep(2.0)  # Inter-run cool-off

    # Comparison summary
    if len(results) >= 2:
        print("\n" + "=" * 90)
        print("SUSTAINED BENCHMARK COMPARATIVE SUMMARY")
        print("=" * 90)
        print(f"{'Metric':<32} | {'A: Prod-Only':>16} | {'B: Unoptimized':>16} | {'C: Optimized':>16}")
        print("-" * 90)

        r_a = results.get("prod", {})
        r_b = results.get("unoptimized", {})
        r_c = results.get("optimized", {})

        p_a = r_a.get("performance", {})
        p_b = r_b.get("performance", {})
        p_c = r_c.get("performance", {})

        lat_a = p_a.get("latency_microseconds", {})
        lat_b = p_b.get("latency_microseconds", {})
        lat_c = p_c.get("latency_microseconds", {})

        print(f"{'Total Processed Packets':<32} | {p_a.get('total_processed', 0):16,d} | {p_b.get('total_processed', 0):16,d} | {p_c.get('total_processed', 0):16,d}")
        print(f"{'Dropped Packets':<32} | {p_a.get('total_dropped', 0):16,d} | {p_b.get('total_dropped', 0):16,d} | {p_c.get('total_dropped', 0):16,d}")
        print(f"{'Effective Throughput (pps)':<32} | {p_a.get('throughput_packets_per_second', 0):16.1f} | {p_b.get('throughput_packets_per_second', 0):16.1f} | {p_c.get('throughput_packets_per_second', 0):16.1f}")
        print(f"{'Mean Latency (µs)':<32} | {lat_a.get('mean', 0):16.2f} | {lat_b.get('mean', 0):16.2f} | {lat_c.get('mean', 0):16.2f}")
        print(f"{'P95 Latency (µs)':<32} | {lat_a.get('p95', 0):16.2f} | {lat_b.get('p95', 0):16.2f} | {lat_c.get('p95', 0):16.2f}")
        print(f"{'P99 Latency (µs)':<32} | {lat_a.get('p99', 0):16.2f} | {lat_b.get('p99', 0):16.2f} | {lat_c.get('p99', 0):16.2f}")
        print(f"{'Peak Queue Backlog':<32} | {p_a.get('max_queue_backlog', 0):16d} | {p_b.get('max_queue_backlog', 0):16d} | {p_c.get('max_queue_backlog', 0):16d}")
        print(f"{'Net RSS Memory Delta (MB)':<32} | {r_a.get('rss_growth_mb', 0):+16.2f} | {r_b.get('rss_growth_mb', 0):+16.2f} | {r_c.get('rss_growth_mb', 0):+16.2f}")

        # Target checks
        t_prod = p_a.get('throughput_packets_per_second', 1.0)
        t_opt = p_c.get('throughput_packets_per_second', 0.0)
        ratio = (t_opt / t_prod) * 100.0 if t_prod > 0 else 0.0

        p95_prod = lat_a.get('p95', 1.0)
        p95_opt = lat_c.get('p95', 0.0)
        lat_overhead = ((p95_opt - p95_prod) / p95_prod) * 100.0 if p95_prod > 0 else 0.0

        print("-" * 90)
        print(f"Target 4 (Throughput >= 90% of Prod):  {ratio:.1f}% -> {'PASS' if ratio >= 90.0 else 'FAIL'}")
        print(f"Target 5 (P95 Latency <= +15% of Prod): {lat_overhead:+.2f}% -> {'PASS' if lat_overhead <= 15.0 else 'FAIL'}")
        print("=" * 90)

    # Save output
    final_output = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "test_workload": "data/datasets/sustained_stability_repertoire.pcap",
        "configurations_tested": list(results.keys()),
        "target_duration_seconds_per_config": args.duration,
        "results": results
    }

    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(final_output, f, indent=2)

    print(f"\n[✓] Saved complete sustained benchmark results to: {OUT_JSON}")


if __name__ == "__main__":
    main()
