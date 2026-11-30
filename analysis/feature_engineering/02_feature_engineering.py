"""
Analysis Script 02: Feature Engineering & Extraction
Executes the feature engineering pipeline across representative AWID3 attack categories,
records sequence dynamics and multi-window behavior, and produces json metadata and sequence report.
"""

import os
import sys
import json
import time
import pandas as pd
import numpy as np

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.preprocessing.preprocessing_pipeline import AWID3PreprocessingPipeline

CSV_ROOT = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"
REPORTS_DIR = os.path.join(PROJECT_ROOT, "reports", "phase2")
INTERMEDIATE_DIR = os.path.join(PROJECT_ROOT, "data", "intermediate")

def main():
    print("=" * 80)
    print("PHASE 2 - SCRIPT 02: FEATURE ENGINEERING & SEQUENCE EXTRACTION")
    print("=" * 80)
    os.makedirs(REPORTS_DIR, exist_ok=True)
    os.makedirs(INTERMEDIATE_DIR, exist_ok=True)

    pipeline = AWID3PreprocessingPipeline(rolling_window=50)

    test_slices = [
        ("1.Deauth", "Deauth_21.csv", 20000),
        ("2.Disas", "Disas_28.csv", 20000),
        ("5.Krack", "Krack_25.csv", 20000),
        ("12.Evil_Twin", "Evil_Twin_28.csv", 20000)
    ]

    results_summary = {}
    sequence_logs = []

    for cat, filename, nrows in test_slices:
        file_path = os.path.join(CSV_ROOT, cat, filename)
        if not os.path.exists(file_path):
            print(f"[!] Warning: File not found: {file_path}")
            continue

        print(f"\n[*] Processing {cat} / {filename} (first {nrows:,} packets)...")
        pipeline.reset()
        t0 = time.time()
        X_feats, y_labels, val_report = pipeline.process_file_to_memory(file_path, nrows=nrows, chunksize=10000)
        t_elapsed = time.time() - t0

        seq_stats = pipeline.engineer.seq_analyzer.get_summary_statistics()

        print(f"    Processed {len(X_feats):,} rows in {t_elapsed:.2f}s ({len(X_feats)/t_elapsed:,.0f} pkts/s)")
        print(f"    Engineered features: {len(X_feats.columns)}")
        print(f"    Validation Status: {'PASSED' if val_report['is_valid'] else 'FAILED'}")
        print(f"    Sequence summary: {seq_stats}")

        if y_labels is not None:
            label_dist = y_labels.value_counts().to_dict()
            print(f"    Ground-truth label distribution: {label_dist}")
        else:
            label_dist = {}

        results_summary[cat] = {
            "file": filename,
            "rows": len(X_feats),
            "features": len(X_feats.columns),
            "elapsed_seconds": round(t_elapsed, 3),
            "is_valid": val_report["is_valid"],
            "sequence_stats": seq_stats,
            "labels": label_dist
        }

        # Format sequence log section
        sequence_logs.append(f"=== Category: {cat} (File: {filename}, Rows: {nrows:,}) ===")
        sequence_logs.append(f"  Total Packets Tracked with Sequence: {seq_stats['total_packets_with_sequence']}")
        sequence_logs.append(f"  Unique Transmitters Tracked:          {seq_stats['unique_transmitters_tracked']}")
        sequence_logs.append(f"  Legitimate Retransmissions Detected:  {seq_stats['duplicate_sequences_total'] - seq_stats['anomalous_duplicates_without_retry']}")
        sequence_logs.append(f"  Anomalous Duplicates (Retry=0):       {seq_stats['anomalous_duplicates_without_retry']}")
        sequence_logs.append(f"  Sequence Discontinuities (Gap > 1):   {seq_stats['sequence_discontinuities_detected']}")
        sequence_logs.append(f"  Wraparound / Transition Events:       {seq_stats['legitimate_or_wrap_transitions']}\n")

        # Save Deauth sample to intermediate storage
        if "Deauth" in cat:
            inter_sample_path = os.path.join(INTERMEDIATE_DIR, "deauth_engineered_sample.parquet")
            try:
                X_feats.head(5000).to_parquet(inter_sample_path)
                print(f"[✓] Saved sample intermediate parquet: {inter_sample_path}")
            except Exception:
                csv_sample_path = os.path.join(INTERMEDIATE_DIR, "deauth_engineered_sample.csv")
                X_feats.head(5000).to_csv(csv_sample_path, index=False)
                print(f"[✓] Saved sample intermediate CSV: {csv_sample_path}")

    # Write Sequence Analysis Report
    seq_report_path = os.path.join(REPORTS_DIR, "sequence_analysis_report.txt")
    with open(seq_report_path, "w", encoding="utf-8") as f:
        f.write("=" * 80 + "\n")
        f.write("IEEE 802.11 WIRELESS SEQUENCE NUMBER ANALYSIS REPORT\n")
        f.write("=" * 80 + "\n\n")
        f.write("METHODOLOGY SUMMARY:\n")
        f.write("1. Transmitter Resolution: wlan.ta (preferred) with fallback to wlan.sa.\n")
        f.write("2. Stream Isolation: Sequence tracking maintained independently per transmitter MAC.\n")
        f.write("3. Modulo Arithmetic: Forward step computed as (curr_seq - prev_seq) % 4096.\n")
        f.write("4. Wraparound Detection: Transitions from upper boundary (>3800) to lower boundary (<300)\n")
        f.write("   are recognized as normal modulo wraparounds rather than artificial anomalies.\n")
        f.write("5. Retransmission Separation: Duplicate sequence numbers (delta == 0) matching wlan.fc.retry == 1\n")
        f.write("   are categorized as legitimate protocol retransmissions.\n")
        f.write("6. Anomalous Duplicates: Duplicate sequences without retry flag (delta == 0, retry == 0)\n")
        f.write("   are explicitly isolated as potential packet injection or replay indicators.\n")
        f.write("7. File Isolation: Sequence states reset strictly at capture session boundaries.\n\n")
        f.write("\n".join(sequence_logs))

    print(f"\n[✓] Saved sequence analysis report to: {seq_report_path}")

    # Write Engineered Features JSON Metadata
    feat_meta = pipeline.engineer.get_feature_metadata()
    json_path = os.path.join(REPORTS_DIR, "engineered_features.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({
            "total_engineered_features": len(feat_meta),
            "feature_names": list(feat_meta.keys()),
            "feature_metadata": feat_meta
        }, f, indent=2)
    print(f"[✓] Saved engineered features metadata to: {json_path}")

if __name__ == "__main__":
    main()
