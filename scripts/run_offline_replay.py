"""
Phase 4 Executable Script: Offline Wi-Fi PCAP & CSV Replay Runner
Replays Wi-Fi traffic through the full real-time streaming feature engine,
dual-level inference models, contextual arbitration, and dual-stream event logger.
"""

import os
import sys
import argparse
import time
import logging

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.capture.pcap_replay import PCAPReplayCapture, AWID3CSVReplayCapture, create_sample_dot11_pcap
from src.streaming.stream_manager import StreamManager

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("offline_replay")


def main():
    parser = argparse.ArgumentParser(description="Real-Time Wi-Fi Streaming Pipeline: Offline Replay")
    parser.add_argument(
        "--input",
        type=str,
        default=None,
        help="Path to .pcap, .pcapng, or AWID3 .csv capture file. If omitted, generates synthetic test pcap."
    )
    parser.add_argument(
        "--speed",
        type=float,
        default=0.0,
        help="Speed multiplier (0.0 = unlimited benchmark line-rate, 1.0 = real-time pacing, 2.0 = 2x speed)."
    )
    parser.add_argument(
        "--max-packets",
        type=int,
        default=50000,
        help="Maximum frames to process (default: 50,000)."
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default="reports/phase4/logs",
        help="Directory to save JSONL event logs."
    )
    args = parser.parse_args()

    input_path = args.input

    # If no input provided, check for standard CSV or generate synthetic pcap
    if input_path is None:
        raw_csv_candidate = r"D:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV\1.Deauth\Deauth_0.csv"
        if os.path.isfile(raw_csv_candidate):
            input_path = raw_csv_candidate
            logger.info(f"Using default AWID3 dataset capture: {input_path}")
        else:
            input_path = "tests/fixtures/temp_test_capture.pcap"
            if not os.path.isfile(input_path):
                os.makedirs("tests/fixtures", exist_ok=True)
                create_sample_dot11_pcap(input_path, num_packets=5000)
            logger.info(f"Using synthetic test pcap: {input_path}")

    is_csv = input_path.endswith(".csv") or input_path.endswith(".csv.gz")

    if is_csv:
        logger.info(f"Configuring CSV Replay Capture from: {input_path}")
        capture = AWID3CSVReplayCapture(
            csv_path=input_path,
            chunk_size=10000,
            speed_multiplier=args.speed,
            max_packets=args.max_packets
        )
    else:
        logger.info(f"Configuring PCAP Replay Capture from: {input_path}")
        capture = PCAPReplayCapture(
            pcap_path=input_path,
            speed_multiplier=args.speed,
            max_packets=args.max_packets
        )

    manager = StreamManager(output_dir=args.output_dir)

    print("\n" + "=" * 80)
    print("PHASE 4: REAL-TIME WI-FI STREAMING PIPELINE EXECUTION")
    print("=" * 80)
    print(f"Capture Source:      {input_path}")
    print(f"Capture Type:        {'AWID3 CSV' if is_csv else 'Raw PCAP'}")
    print(f"Speed Multiplier:    {'Line-Rate Benchmark (0.0)' if args.speed == 0.0 else f'{args.speed}x'}")
    print(f"Max Frames:          {args.max_packets:,}")
    print(f"Event Log Output:    {args.output_dir}")
    print("-" * 80)

    t0 = time.time()
    metrics = manager.run_stream(capture, progress_interval=5000)
    elapsed = time.time() - t0

    print("\n" + "=" * 80)
    print("STREAMING EXECUTION SUMMARY & PERFORMANCE REPORT")
    print("=" * 80)
    print(f"Total Frames Processed:      {metrics['total_processed']:,} frames")
    print(f"Total Elapsed Time:          {metrics['elapsed_seconds']:.2f} seconds")
    print(f"Throughput:                  {metrics['throughput_packets_per_second']:,} packets/second")
    print(f"Average Latency:             {metrics['latency_microseconds']['mean']:.2f} µs")
    print(f"P50 (Median) Latency:        {metrics['latency_microseconds']['p50']:.2f} µs")
    print(f"P95 Latency:                 {metrics['latency_microseconds']['p95']:.2f} µs")
    print(f"P99 Latency:                 {metrics['latency_microseconds']['p99']:.2f} µs")
    print("-" * 80)
    arb_s = metrics["arbitration_summary"]
    print(f"Raw Level A Anomalies:       {arb_s['raw_level_a_anomalies']:,}")
    print(f"Arbitrated Attack Alerts:    {arb_s['arbitrated_attack_alerts']:,}")
    print(f"Victim Degraded Traffic:     {arb_s['victim_degraded_assigned']:,}")
    print(f"False Alarms Suppressed:     {arb_s['collateral_alarms_suppressed']:,}")
    print("=" * 80)
    print(f"[✓] Event logs persisted to: {args.output_dir}/arbitrated_events.jsonl")
    print(f"[✓] Raw audit trail saved to: {args.output_dir}/raw_anomalies.jsonl\n")


if __name__ == "__main__":
    main()
