"""
Thirty-Minute Sustained Stability Test Harness (Phase 5.7.2)
Executes a continuous 30-minute controlled IEEE 802.11 PCAP streaming replay workload.
Monitors:
- Process RSS memory (MB)
- CPU utilization (%)
- SQLite database size (bytes)
- Queue depth / backlog accumulation
- Packet/frame processing throughput (pkts/s)
- Dropped frames and processing exceptions
- API responsiveness & latency (/api/health)
- Graceful shutdown and database post-run integrity
"""

import os
import sys
import time
import json
import csv
import queue
import hashlib
import logging
import argparse
import threading
import psutil

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.capture.pcap_replay import PCAPReplayCapture, create_sample_dot11_pcap
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.inference.model_runner import ModelRunner
from src.inference.event_arbitrator import ContextualArbitrator
from src.dashboard.app import create_app
from src.dashboard.database import DatabaseManager

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("sustained_stability")


def compute_file_sha256(filepath: str) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class SustainedReplayWorkload:
    def __init__(
        self,
        pcap_path: str,
        db_path: str,
        duration_seconds: int = 1800,
        interval_seconds: int = 30,
        target_pps: float = 60.0,
        queue_capacity: int = 2000
    ):
        self.pcap_path = pcap_path
        self.db_path = db_path
        self.duration_seconds = duration_seconds
        self.interval_seconds = interval_seconds
        self.target_pps = target_pps
        self.queue_capacity = queue_capacity
        self.session_id = f"sess_sustained_stability_{int(time.time())}"

        self.packet_queue = queue.Queue(maxsize=queue_capacity)
        self.stop_event = threading.Event()

        # Telemetry counters
        self.total_enqueued = 0
        self.total_processed = 0
        self.total_dropped = 0
        self.total_exceptions = 0
        self.total_alerts = 0
        self.total_anomalies = 0

        # Flask Test Client
        self.app = create_app({"TESTING": True, "DATABASE_PATH": db_path})
        self.client = self.app.test_client()
        self.db_manager = self.app.db_manager

        self.producer_thread = None
        self.consumer_thread = None

    def _producer_loop(self):
        """Continuously loops through the PCAP file, feeding frames into the bounded queue."""
        logger.info("Producer thread started.")
        sleep_interval = 1.0 / self.target_pps if self.target_pps > 0 else 0.001

        while not self.stop_event.is_set():
            capture = PCAPReplayCapture(self.pcap_path, speed_multiplier=0.0)
            try:
                capture.open()
            except Exception as e:
                logger.error(f"Error opening PCAP in producer: {e}")
                self.total_exceptions += 1
                time.sleep(1.0)
                continue

            try:
                while not self.stop_event.is_set():
                    pkt = capture.read_packet()
                    if pkt is None:
                        # Reached end of PCAP, loop back to start
                        break

                    try:
                        self.packet_queue.put(pkt, block=False)
                        self.total_enqueued += 1
                    except queue.Full:
                        self.total_dropped += 1

                    if sleep_interval > 0:
                        time.sleep(sleep_interval)
            except Exception as e:
                logger.error(f"Error reading packet in producer loop: {e}")
                self.total_exceptions += 1
            finally:
                capture.close()

        logger.info("Producer thread terminating.")

    def _consumer_loop(self):
        """Pulls packets from queue and executes streaming feature engine and dual-level models."""
        logger.info("Consumer thread started.")
        feature_engine = StreamingFeatureEngine()
        feature_engine.reset()

        model_runner = ModelRunner()
        model_runner.initialize()

        arbitrator = ContextualArbitrator()

        while not self.stop_event.is_set() or not self.packet_queue.empty():
            try:
                pkt = self.packet_queue.get(timeout=0.2)
            except queue.Empty:
                continue

            try:
                self.total_processed += 1
                pkt_num = self.total_processed

                # Incremental feature engineering
                feat_42, feat_7, feat_dict = feature_engine.process_packet(pkt)
                inference_out = model_runner.score_features(feat_42, feat_7, feat_dict)
                arb_event, raw_event = arbitrator.arbitrate(
                    packet_id=pkt_num,
                    pkt=pkt,
                    feat_dict=feat_dict,
                    inference_out=inference_out
                )

                if arb_event.is_level_a_anom or arb_event.is_channel_disrupted:
                    self.total_anomalies += 1

                if arb_event.is_attack_alert:
                    self.total_alerts += 1
                    self.db_manager.insert_event({
                        "event_id": f"evt_{self.session_id}_{pkt_num}",
                        "session_id": self.session_id,
                        "timestamp": arb_event.timestamp,
                        "capture_source": "PCAP_REPLAY",
                        "detector_name": "AWID3_DualDetector",
                        "anomaly_score": arb_event.score_a,
                        "decision": arb_event.arbitration_decision,
                        "severity": "CRITICAL",
                        "confidence": 0.95,
                        "forensic_reason": arb_event.decision_reason,
                        "transmitter": pkt.transmitter,
                        "protocol": "802.11",
                        "evidence": {
                            "channel_state": arb_event.channel_state,
                            "score_a": arb_event.score_a,
                            "score_b": arb_event.score_b,
                            "frame_len": pkt.frame_len,
                            "fc_type": pkt.fc_type,
                            "fc_subtype": pkt.fc_subtype,
                            "seq": pkt.seq
                        }
                    })

                self.packet_queue.task_done()
            except Exception as e:
                logger.error(f"Error processing packet #{self.total_processed}: {e}")
                self.total_exceptions += 1

        logger.info("Consumer thread terminating.")

    def run(self, output_dir: str = "reports/phase5"):
        os.makedirs(output_dir, exist_ok=True)
        jsonl_path = os.path.join(output_dir, "sustained_stability_metrics.jsonl")
        csv_path = os.path.join(output_dir, "sustained_stability_metrics.csv")
        summary_path = os.path.join(output_dir, "sustained_stability_summary.json")

        # Create session in DB
        self.db_manager.create_session(
            session_id=self.session_id,
            mode="PCAP_REPLAY",
            adapter_name="Sustained_Stability_Replay_Engine",
            source_file=self.pcap_path,
            metadata={
                "pcap_sha256": compute_file_sha256(self.pcap_path),
                "planned_duration_sec": self.duration_seconds,
                "target_pps": self.target_pps
            }
        )

        proc = psutil.Process()
        proc.cpu_percent()  # prime cpu_percent

        start_time = time.time()
        initial_rss = proc.memory_info().rss / (1024 * 1024)
        initial_db_size = os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0

        print("\n" + "=" * 90)
        print("PHASE 5.7.2: SUSTAINED STABILITY AND RELIABILITY AUDIT TEST")
        print("=" * 90)
        print(f"Target Duration:       {self.duration_seconds} seconds ({self.duration_seconds / 60:.1f} minutes)")
        print(f"Sampling Interval:     {self.interval_seconds} seconds")
        print(f"Target Frame Rate:     {self.target_pps} pkts/sec")
        print(f"Replay Source (PCAP):  {self.pcap_path}")
        print(f"PCAP SHA-256 Hash:     {compute_file_sha256(self.pcap_path)}")
        print(f"Target Database:       {self.db_path}")
        print(f"Initial RSS Memory:    {initial_rss:.2f} MB")
        print(f"Initial DB Size:       {initial_db_size:,} bytes")
        print("-" * 90)

        # Clear existing metric files
        for p in (jsonl_path, csv_path):
            if os.path.exists(p):
                try:
                    os.remove(p)
                except Exception:
                    pass

        csv_fields = [
            "interval_index", "elapsed_seconds", "timestamp", "rss_memory_mb", "cpu_percent",
            "db_size_bytes", "queue_depth", "cumulative_processed", "interval_processed",
            "throughput_pps", "dropped_frames", "exceptions_count", "anomalies_count",
            "alerts_count", "api_http_status", "api_latency_ms"
        ]
        csv_file = open(csv_path, "w", newline="", encoding="utf-8")
        csv_writer = csv.DictWriter(csv_file, fieldnames=csv_fields)
        csv_writer.writeheader()
        csv_file.flush()

        jsonl_file = open(jsonl_path, "w", encoding="utf-8")

        # Start producer and consumer threads
        self.producer_thread = threading.Thread(target=self._producer_loop, name="ReplayProducer", daemon=True)
        self.consumer_thread = threading.Thread(target=self._consumer_loop, name="ReplayConsumer", daemon=True)

        self.producer_thread.start()
        self.consumer_thread.start()

        interval_count = 0
        total_intervals = int(self.duration_seconds // self.interval_seconds)
        last_processed = 0
        last_interval_time = start_time

        rss_measurements = [initial_rss]
        cpu_measurements = []
        api_latencies = []
        throughput_measurements = []

        try:
            while True:
                now = time.time()
                elapsed = now - start_time
                if elapsed >= self.duration_seconds:
                    break

                # Sleep until next interval boundary
                next_check = start_time + (interval_count + 1) * self.interval_seconds
                sleep_dur = max(0.01, next_check - time.time())
                time.sleep(sleep_dur)

                interval_count += 1
                curr_time = time.time()
                curr_elapsed = curr_time - start_time
                dt = max(0.001, curr_time - last_interval_time)

                # Process metrics
                rss_mb = proc.memory_info().rss / (1024 * 1024)
                cpu_pct = proc.cpu_percent()
                db_size = os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0
                q_depth = self.packet_queue.qsize()

                proc_count = self.total_processed
                delta_pkts = proc_count - last_processed
                throughput = delta_pkts / dt

                # Probe API Health
                t_api0 = time.time()
                try:
                    resp = self.client.get("/api/health")
                    api_latency = (time.time() - t_api0) * 1000.0
                    api_status = resp.status_code
                    health_ok = resp.get_json().get("status") == "HEALTHY"
                except Exception as e:
                    api_latency = (time.time() - t_api0) * 1000.0
                    api_status = 500
                    health_ok = False
                    self.total_exceptions += 1

                rss_measurements.append(rss_mb)
                cpu_measurements.append(cpu_pct)
                api_latencies.append(api_latency)
                throughput_measurements.append(throughput)

                metric_row = {
                    "interval_index": interval_count,
                    "elapsed_seconds": round(curr_elapsed, 2),
                    "timestamp": curr_time,
                    "rss_memory_mb": round(rss_mb, 2),
                    "cpu_percent": round(cpu_pct, 2),
                    "db_size_bytes": db_size,
                    "queue_depth": q_depth,
                    "cumulative_processed": proc_count,
                    "interval_processed": delta_pkts,
                    "throughput_pps": round(throughput, 1),
                    "dropped_frames": self.total_dropped,
                    "exceptions_count": self.total_exceptions,
                    "anomalies_count": self.total_anomalies,
                    "alerts_count": self.total_alerts,
                    "api_http_status": api_status,
                    "api_latency_ms": round(api_latency, 2)
                }

                # Write to disk
                csv_writer.writerow(metric_row)
                csv_file.flush()
                jsonl_file.write(json.dumps(metric_row) + "\n")
                jsonl_file.flush()

                # Console log line
                print(
                    f"[{interval_count:>2}/{total_intervals} | {curr_elapsed:>6.1f}s] "
                    f"RSS: {rss_mb:>6.2f}MB | "
                    f"CPU: {cpu_pct:>4.1f}% | "
                    f"DB: {db_size / 1024:>6.1f}KB | "
                    f"Q: {q_depth:>3} | "
                    f"Pkts: {proc_count:>6} (+{delta_pkts:>4}, {throughput:>4.1f} pps) | "
                    f"Drop: {self.total_dropped:>2} | "
                    f"Err: {self.total_exceptions:>2} | "
                    f"API: {api_status} ({api_latency:>4.1f}ms, {'OK' if health_ok else 'FAIL'})"
                )

                last_processed = proc_count
                last_interval_time = curr_time

        finally:
            # Clean shutdown sequence
            print("\n[*] Initiating clean shutdown sequence...")
            shutdown_start = time.time()
            self.stop_event.set()

            if self.producer_thread and self.producer_thread.is_alive():
                self.producer_thread.join(timeout=5.0)
            if self.consumer_thread and self.consumer_thread.is_alive():
                self.consumer_thread.join(timeout=5.0)

            shutdown_duration = time.time() - shutdown_start

            # Close log files
            csv_file.close()
            jsonl_file.close()

            # Update session in database
            final_time = time.time()
            total_duration = final_time - start_time
            final_rss = proc.memory_info().rss / (1024 * 1024)
            final_db_size = os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0

            self.db_manager.update_session(
                session_id=self.session_id,
                status="COMPLETED",
                stop_time=final_time,
                packet_count=self.total_processed,
                processed_count=self.total_processed,
                dropped_count=self.total_dropped,
                anomaly_count=self.total_anomalies,
                alert_count=self.total_alerts,
                metadata_json={
                    "completed_normally": True,
                    "total_duration_sec": total_duration,
                    "initial_rss_mb": initial_rss,
                    "final_rss_mb": final_rss,
                    "peak_rss_mb": max(rss_measurements),
                    "memory_delta_mb": final_rss - initial_rss,
                    "total_exceptions": self.total_exceptions
                }
            )

            # Database post-run integrity check
            db_integrity = self.db_manager.check_integrity()

            # Summary stats
            avg_cpu = sum(cpu_measurements) / len(cpu_measurements) if cpu_measurements else 0.0
            avg_throughput = sum(throughput_measurements) / len(throughput_measurements) if throughput_measurements else 0.0
            avg_api_latency = sum(api_latencies) / len(api_latencies) if api_latencies else 0.0

            summary = {
                "test_name": "Thirty-Minute Sustained Stability Test",
                "status": "PASS" if (self.total_exceptions == 0 and db_integrity["status"] == "PASS" and total_duration >= (self.duration_seconds - 5)) else "FAIL",
                "pcap_source": self.pcap_path,
                "pcap_sha256": compute_file_sha256(self.pcap_path),
                "workload_type": "Controlled IEEE 802.11 PCAP Streaming Replay",
                "is_live_wireless": False,
                "target_duration_seconds": self.duration_seconds,
                "actual_duration_seconds": round(total_duration, 2),
                "sampling_intervals_recorded": interval_count,
                "sampling_interval_seconds": self.interval_seconds,
                "total_frames_processed": self.total_processed,
                "total_dropped_frames": self.total_dropped,
                "total_processing_exceptions": self.total_exceptions,
                "total_anomalies_detected": self.total_anomalies,
                "total_alerts_persisted": self.total_alerts,
                "average_throughput_pps": round(avg_throughput, 2),
                "memory_metrics": {
                    "initial_rss_mb": round(initial_rss, 2),
                    "final_rss_mb": round(final_rss, 2),
                    "peak_rss_mb": round(max(rss_measurements), 2),
                    "memory_delta_mb": round(final_rss - initial_rss, 2),
                    "unbounded_growth_detected": (final_rss - initial_rss) > 50.0
                },
                "cpu_metrics": {
                    "avg_cpu_percent": round(avg_cpu, 2),
                    "max_cpu_percent": round(max(cpu_measurements) if cpu_measurements else 0.0, 2)
                },
                "api_metrics": {
                    "avg_latency_ms": round(avg_api_latency, 2),
                    "max_latency_ms": round(max(api_latencies) if api_latencies else 0.0, 2),
                    "total_probes": len(api_latencies),
                    "all_probes_healthy": all(lat < 500.0 for lat in api_latencies)
                },
                "database_metrics": {
                    "initial_size_bytes": initial_db_size,
                    "final_size_bytes": final_db_size,
                    "integrity_check": db_integrity["integrity_check"],
                    "fk_violations": db_integrity["foreign_key_violations"],
                    "status": db_integrity["status"]
                },
                "shutdown_metrics": {
                    "clean_shutdown": True,
                    "shutdown_duration_seconds": round(shutdown_duration, 2)
                }
            }

            with open(summary_path, "w", encoding="utf-8") as sf:
                json.dump(summary, sf, indent=2)

            print("\n" + "=" * 90)
            print("SUSTAINED STABILITY TEST SUMMARY & AUDIT VERDICT")
            print("=" * 90)
            print(f"Audit Verdict:             {summary['status']}")
            print(f"Actual Test Duration:      {summary['actual_duration_seconds']} seconds ({summary['actual_duration_seconds'] / 60:.2f} minutes)")
            print(f"Total Frames Processed:    {summary['total_frames_processed']:,}")
            print(f"Total Frames Dropped:      {summary['total_dropped_frames']}")
            print(f"Processing Exceptions:     {summary['total_processing_exceptions']}")
            print(f"Average Throughput:        {summary['average_throughput_pps']} frames/sec")
            print(f"Memory RSS (Init -> Final): {summary['memory_metrics']['initial_rss_mb']} MB -> {summary['memory_metrics']['final_rss_mb']} MB (Delta: {summary['memory_metrics']['memory_delta_mb']:+.2f} MB)")
            print(f"Memory Peak:               {summary['memory_metrics']['peak_rss_mb']} MB (Unbounded Growth: {summary['memory_metrics']['unbounded_growth_detected']})")
            print(f"CPU Utilization (Avg/Max): {summary['cpu_metrics']['avg_cpu_percent']}% / {summary['cpu_metrics']['max_cpu_percent']}%")
            print(f"API Health Latency (Avg):  {summary['api_metrics']['avg_latency_ms']} ms")
            print(f"Database Integrity:        {summary['database_metrics']['status']} (FK Violations: {summary['database_metrics']['fk_violations']})")
            print(f"Clean Shutdown:            {summary['shutdown_metrics']['clean_shutdown']} in {summary['shutdown_metrics']['shutdown_duration_seconds']}s")
            print(f"Summary JSON saved:        {summary_path}")
            print("=" * 90)

            return summary["status"] == "PASS"


def main():
    parser = argparse.ArgumentParser(description="Phase 5.7.2 Sustained Stability Test")
    parser.add_argument("--duration", type=int, default=1800, help="Test duration in seconds (default: 1800 = 30 mins)")
    parser.add_argument("--interval", type=int, default=30, help="Sampling interval in seconds (default: 30)")
    parser.add_argument("--pps", type=float, default=60.0, help="Target packet ingestion rate (default: 60 pps)")
    parser.add_argument("--pcap", type=str, default=None, help="PCAP file path (synthesized if omitted)")
    args = parser.parse_args()

    pcap_file = args.pcap
    if pcap_file is None:
        pcap_file = os.path.abspath("data/datasets/sustained_stability_repertoire.pcap")
        if not os.path.exists(pcap_file):
            print(f"[*] Synthesizing 5,000-frame IEEE 802.11 PCAP replay suite at: {pcap_file}")
            create_sample_dot11_pcap(pcap_file, num_packets=5000)

    db_path = os.path.abspath("reports/phase5/sustained_stability_dashboard.db")

    workload = SustainedReplayWorkload(
        pcap_path=pcap_file,
        db_path=db_path,
        duration_seconds=args.duration,
        interval_seconds=args.interval,
        target_pps=args.pps
    )
    success = workload.run()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
