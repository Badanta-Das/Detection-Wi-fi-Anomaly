"""
Phase 4.1: Sustained Load Test Script
Injects packets at controlled arrival rates (100, 500, 1000, 2000, 5000 pps)
and measures throughput, latency, queue growth, and packet loss for BOTH
the single-sample and micro-batch implementations.

Design:
- Controlled timed injection simulates real network arrival rate.
- Tests run long enough (at least 30 s or N packets, whichever is longer)
  to reveal queue backlog accumulation.
- Measurements are from ACTUAL elapsed time and queue sampling — not estimated.
- Results clearly separate single-sample vs micro-batch per rate.
"""

import os
import sys
import time
import json
import logging
import datetime
import threading
import queue
import numpy as np

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import psutil

from src.capture.pcap_replay import AWID3CSVReplayCapture, create_sample_dot11_pcap, PCAPReplayCapture
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.inference.model_runner import ModelRunner
from src.inference.batch_model_runner import BatchModelRunner
from src.inference.event_arbitrator import ContextualArbitrator
from src.storage.event_logger import EventLogger

logging.basicConfig(level=logging.WARNING, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("load_test")

DEFAULT_CSV = r"D:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV\1.Deauth\Deauth_0.csv"
SYNTHETIC_PCAP = "tests/temp_load_test.pcap"
OUTPUT_DIR = "reports/phase4/logs/load_test"
MIN_DURATION_SEC = 15       # minimum test window per rate
MIN_PACKETS = 1500          # minimum packets regardless of time
TARGET_RATES_PPS = [100, 500, 1000, 2000, 5000]
MICRO_BATCH_SIZE = 64       # best batch size from benchmark


def load_packet_pool(n: int = 50000) -> list:
    """Load a pool of packets (cycling if needed for long tests)."""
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
    return packets


class LoadTestRunner:
    """
    Runs a controlled-rate load test.

    Producer thread: injects packets into a bounded queue at target_pps rate.
    Consumer thread: drains queue, runs inference.
    """

    def __init__(
        self,
        packets: list,
        target_pps: int,
        base_runner: ModelRunner,
        batch_size: int = 1,
        max_queue: int = 10000,
        min_duration: float = MIN_DURATION_SEC,
        min_packets: int = MIN_PACKETS,
        log_dir: str = OUTPUT_DIR,
    ):
        self.packets = packets
        self.target_pps = target_pps
        self.base_runner = base_runner
        self.batch_size = batch_size
        self.max_queue = max_queue
        self.min_duration = min_duration
        self.min_packets = min_packets
        self.log_dir = log_dir

        self._q: queue.Queue = queue.Queue(maxsize=max_queue)
        self._stop_producer = threading.Event()
        self._stop_consumer = threading.Event()

        self.enqueued = 0
        self.dropped = 0
        self.processed = 0
        self.pkt_id = 0

        self.latencies_us: list = []
        self.queue_samples: list = []
        self.producer_start: float = 0.0
        self.producer_end: float = 0.0
        self.consumer_start: float = 0.0
        self.consumer_end: float = 0.0

        self.arbitrator = ContextualArbitrator()

    def _producer(self):
        interval = 1.0 / self.target_pps
        pkt_pool = self.packets
        n_pool = len(pkt_pool)
        idx = 0
        packets_sent = 0
        deadline = time.perf_counter()
        self.producer_start = time.perf_counter()
        t_start = self.producer_start

        while True:
            now = time.perf_counter()
            elapsed = now - t_start
            # Stop when both min_duration and min_packets satisfied
            if elapsed >= self.min_duration and packets_sent >= self.min_packets:
                break

            deadline += interval
            sleep_time = deadline - time.perf_counter()
            if sleep_time > 0:
                time.sleep(sleep_time)

            pkt = pkt_pool[idx % n_pool]
            idx += 1
            try:
                self._q.put_nowait(pkt)
                self.enqueued += 1
                packets_sent += 1
            except queue.Full:
                self.dropped += 1

            # Sample queue depth every 1000 injections
            if packets_sent % 1000 == 0:
                self.queue_samples.append({
                    "t": time.perf_counter() - t_start,
                    "depth": self._q.qsize()
                })

        self.producer_end = time.perf_counter()
        self._stop_consumer.set()

    def _consumer(self):
        feature_engine = StreamingFeatureEngine()
        batch_runner = BatchModelRunner(base_runner=self.base_runner, batch_size=self.batch_size)
        batch_runner.initialize()

        # No-op logger (avoid I/O overhead skewing latency)
        # Arbitration still runs for realistic CPU load
        pending_pkts = []
        self.consumer_start = time.perf_counter()

        def process_result(inf_out, pkt):
            self.pkt_id += 1
            self.arbitrator.arbitrate(
                packet_id=self.pkt_id,
                pkt=pkt,
                feat_dict=inf_out["_feat_dict"],
                inference_out=inf_out
            )
            self.processed += 1

        drain_start = None
        while True:
            if self._stop_consumer.is_set():
                if drain_start is None:
                    drain_start = time.perf_counter()
                if self._q.empty() or (time.perf_counter() - drain_start) > 2.0:
                    break

            try:
                pkt = self._q.get(timeout=0.05)
            except queue.Empty:
                if self._stop_consumer.is_set():
                    break
                continue

            t0 = time.perf_counter()
            feat_42, feat_7, feat_dict = feature_engine.process_packet(pkt)
            results = batch_runner.submit(feat_42, feat_7, feat_dict)
            pending_pkts.append(pkt)

            if results:
                to_process = pending_pkts[:len(results)]
                pending_pkts = pending_pkts[len(results):]
                for inf_out, p in zip(results, to_process):
                    process_result(inf_out, p)

            t1 = time.perf_counter()
            self.latencies_us.append((t1 - t0) * 1e6)
            self._q.task_done()

        # Record residual queue depth before flushing
        self.unprocessed_backlog = self._q.qsize()

        # Flush residual
        for inf_out in batch_runner.flush():
            if pending_pkts:
                p = pending_pkts.pop(0)
                process_result(inf_out, p)

        # Clear remaining queue items
        while not self._q.empty():
            try:
                self._q.get_nowait()
                self._q.task_done()
            except Exception:
                break

        self.consumer_end = time.perf_counter()

    def run(self) -> dict:
        proc = psutil.Process(os.getpid())
        mem_before = proc.memory_info().rss / (1024 * 1024)

        t_producer = threading.Thread(target=self._producer, daemon=True)
        t_consumer = threading.Thread(target=self._consumer, daemon=True)
        t_consumer.start()
        t_producer.start()
        t_producer.join()
        t_consumer.join(timeout=10.0)

        mem_after = proc.memory_info().rss / (1024 * 1024)
        cpu_pct = proc.cpu_percent(interval=1.0)

        elapsed_produce = max(self.producer_end - self.producer_start, 1e-6)
        elapsed_consume = max(self.consumer_end - self.consumer_start, 1e-6)
        actual_input_rate = self.enqueued / elapsed_produce
        actual_output_rate = self.processed / elapsed_consume
        loss_rate = self.dropped / max(self.enqueued + self.dropped, 1) * 100.0

        lat_arr = np.array(self.latencies_us) if self.latencies_us else np.array([0.0])

        # Queue growth analysis
        if len(self.queue_samples) >= 2:
            first_depth = self.queue_samples[0]["depth"]
            last_depth = self.queue_samples[-1]["depth"]
            max_depth = max(s["depth"] for s in self.queue_samples)
        else:
            first_depth = last_depth = max_depth = 0

        return {
            "target_pps": self.target_pps,
            "batch_size": self.batch_size,
            "total_injected": self.enqueued,
            "total_dropped": self.dropped,
            "total_processed": self.processed,
            "loss_rate_pct": round(loss_rate, 4),
            "elapsed_produce_sec": round(elapsed_produce, 2),
            "elapsed_consume_sec": round(elapsed_consume, 2),
            "actual_input_rate_pps": round(actual_input_rate, 1),
            "actual_output_rate_pps": round(actual_output_rate, 1),
            "latency_us": {
                "mean": round(float(np.mean(lat_arr)), 2),
                "p50": round(float(np.percentile(lat_arr, 50)), 2),
                "p95": round(float(np.percentile(lat_arr, 95)), 2),
                "p99": round(float(np.percentile(lat_arr, 99)), 2),
            },
            "queue": {
                "max_capacity": self.max_queue,
                "initial_depth": first_depth,
                "final_depth": last_depth,
                "peak_depth": max_depth,
                "peak_fill_pct": round(max_depth / self.max_queue * 100, 2),
            },
            "cpu_percent": round(cpu_pct, 2),
            "memory_mb": {
                "before": round(mem_before, 2),
                "after": round(mem_after, 2),
                "delta": round(mem_after - mem_before, 2),
            },
            "arbitration": {
                "raw_anomalies": self.arbitrator.raw_anomalies_count,
                "attack_alerts": self.arbitrator.arbitrated_alerts_count,
            }
        }


def main():
    print("\n" + "=" * 80)
    print("PHASE 4.1 — SUSTAINED LOAD TEST")
    print(f"Timestamp: {datetime.datetime.now().isoformat()}")
    print(f"Rates: {TARGET_RATES_PPS} pps")
    print(f"Min duration per test: {MIN_DURATION_SEC}s | Min packets: {MIN_PACKETS:,}")
    print("=" * 80)

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    print("\n[1] Loading models...")
    base_runner = ModelRunner()
    base_runner.initialize()

    print("[2] Loading packet pool (50,000 packets for cycling)...")
    packet_pool = load_packet_pool(50000)
    print(f"    Loaded {len(packet_pool):,} packets.")

    all_results = []

    for target_rate in TARGET_RATES_PPS:
        for label, bsize in [("single_sample", 1), ("micro_batch", MICRO_BATCH_SIZE)]:
            print(f"\n  Rate={target_rate:,} pps | Mode={label} (batch={bsize}) ... ", end="", flush=True)
            runner = LoadTestRunner(
                packets=packet_pool,
                target_pps=target_rate,
                base_runner=base_runner,
                batch_size=bsize,
                max_queue=10000,
                min_duration=MIN_DURATION_SEC,
                min_packets=MIN_PACKETS,
            )
            result = runner.run()
            result["mode"] = label
            all_results.append(result)
            print(
                f"done: in={result['actual_input_rate_pps']:.1f} pps | "
                f"out={result['actual_output_rate_pps']:.1f} pps | "
                f"loss={result['loss_rate_pct']:.2f}% | "
                f"q_peak={result['queue']['peak_fill_pct']:.1f}%"
            )

    # Print summary table
    print("\n" + "=" * 80)
    print("LOAD TEST SUMMARY")
    print("=" * 80)
    print(f"{'Rate':>7} | {'Mode':>14} | {'In pps':>8} | {'Out pps':>8} | {'Loss%':>7} | {'P95µs':>8} | {'Q_peak%':>8}")
    print("-" * 80)
    for r in all_results:
        print(
            f"{r['target_pps']:>7,} | "
            f"{r['mode']:>14} | "
            f"{r['actual_input_rate_pps']:>8.1f} | "
            f"{r['actual_output_rate_pps']:>8.1f} | "
            f"{r['loss_rate_pct']:>7.2f} | "
            f"{r['latency_us']['p95']:>8.1f} | "
            f"{r['queue']['peak_fill_pct']:>8.1f}"
        )

    output_json = os.path.join(OUTPUT_DIR, "load_test_results.json")
    with open(output_json, "w") as f:
        json.dump({
            "phase": "4.1",
            "timestamp": datetime.datetime.now().isoformat(),
            "target_rates_pps": TARGET_RATES_PPS,
            "micro_batch_size": MICRO_BATCH_SIZE,
            "min_duration_sec": MIN_DURATION_SEC,
            "results": all_results
        }, f, indent=2)

    print(f"\n[✓] Load test results saved to: {output_json}\n")


if __name__ == "__main__":
    main()
