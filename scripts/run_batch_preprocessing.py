"""
Batch Preprocessing Execution Script
Executes full file preprocessing across core AWID3 attack categories and baseline files,
exports compressed feature matrices and labels, and logs the full manifest.
"""

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.preprocessing.batch_processor import AWID3BatchProcessor

CSV_ROOT = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"
OUTPUT_ROOT = os.path.join(os.path.dirname(__file__), "..", "data", "processed")

def main():
    print("=" * 85)
    print("PHASE 2 - BATCH PREPROCESSING EXECUTION ON AWID3 TELEMETRY")
    print("=" * 85)

    processor = AWID3BatchProcessor(CSV_ROOT, OUTPUT_ROOT, rolling_window=50, chunksize=15000)

    # Core target files spanning different attack families + pure normal baseline
    target_jobs = [
        ("1.Deauth", "Deauth_0.csv", "Pure normal baseline capture"),
        ("1.Deauth", "Deauth_21.csv", "Active deauthentication DoS attack split"),
        ("2.Disas", "Disas_28.csv", "Disassociation DoS attack split"),
        ("3.(Re)Assoc", "(Re)Assoc_22.csv", "Reassociation request flooding split"),
        ("4.Rogue_AP", "RogueAP_23.csv", "Rogue Access Point injection split"),
        ("5.Krack", "Krack_25.csv", "Key Reinstallation (Krack) attack split"),
        ("12.Evil_Twin", "Evil_Twin_28.csv", "Evil Twin AP spoofing split")
    ]

    total_start = time.time()
    for cat, filename, desc in target_jobs:
        csv_path = os.path.join(CSV_ROOT, cat, filename)
        if not os.path.exists(csv_path):
            print(f"[!] Warning: File {csv_path} not found. Skipping.")
            continue

        print(f"\n[*] Processing [{cat}] -> {filename} ({desc})...")
        rec = processor.process_file(csv_path, cat, max_rows=None)
        print(f"    [✓] Rows: {rec['rows_processed']:,} | Elapsed: {rec['elapsed_seconds']}s | Rate: {rec['throughput_pkts_per_sec']:,.0f} pkts/s")
        print(f"    [✓] Features: {rec['features_count']} | Valid: {rec['is_valid']} | Nulls: {rec['total_nulls']}")
        print(f"    [✓] Compressed Features Size: {rec['compressed_size_kb']} KB")
        print(f"    [✓] Ground-truth Distribution: {rec['label_distribution']}")

    processor.save_manifest()
    total_time = time.time() - total_start
    print(f"\n[✓] Batch preprocessing finished in {total_time:.2f} seconds.")
    print(f"[✓] Processed files stored in: {OUTPUT_ROOT}")

if __name__ == "__main__":
    main()
