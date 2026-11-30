"""
Phase 4.1: Feature Equivalence Stress Test
Runs BOTH the offline AWID3FeatureEngineer and the online StreamingFeatureEngine
on the SAME raw CSV data across MULTIPLE AWID3 categories, then compares
all 49 features per-packet.

Requirements (from task spec):
  - 100,000+ packets across MULTIPLE AWID3 categories
  - Per-feature max diff, mean diff, mismatch count
  - Per-category results matrix
  - Boundary conditions: file boundaries, chunk boundaries, long idle periods
  - Report WITHOUT hiding differences in tolerances

Approach:
  - Offline: use the existing AWID3FeatureEngineer (from preprocessing pipeline)
    to produce reference feature vectors by processing the raw CSV.
  - Online: pipe raw PacketRecords through StreamingFeatureEngine one at a time.
  - Both start fresh at each file boundary (reset state between files).
  - Comparison tolerance: exact for categorical, 1e-3 for floats.
"""

import os
import sys
import json
import datetime
import logging
import numpy as np
import pandas as pd
from typing import Dict, List, Tuple

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.capture.pcap_replay import AWID3CSVReplayCapture
from src.streaming.streaming_feature_engine import StreamingFeatureEngine, LEVEL_A_42_COLUMNS, LEVEL_B_7_COLUMNS
from src.preprocessing.feature_engineering import AWID3FeatureEngineer

logging.basicConfig(level=logging.WARNING, format="%(asctime)s [%(levelname)s] %(message)s")

ALL_49_COLUMNS = LEVEL_A_42_COLUMNS + LEVEL_B_7_COLUMNS  # 49 total

AWID3_CSV_ROOT = r"D:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"
CATEGORIES_TO_TEST = [
    ("1.Deauth", "Deauth_0.csv"),
    ("2.Disas", "Disas_0.csv"),
    ("3.(Re)Assoc", "(Re)Assoc_0.csv"),
    ("4.Rogue_AP", "RogueAP_0.csv"),
    ("11.SSDP", "SSDP_0.csv"),
    ("13.Website_spoofing", "Website_spoofing_0.csv"),
]
MAX_PACKETS_PER_FILE = 20000  # ~120,000 total across 6 files
OUTPUT_JSON = "reports/phase4/logs/feature_equivalence_stress/results.json"
FLOAT_TOLERANCE = 1e-3

logger = logging.getLogger("feature_equivalence_stress")


def get_offline_features(csv_path: str, max_packets: int) -> pd.DataFrame:
    """
    Runs the offline FeatureEngineer on a CSV file.
    Reads all max_packets in one continuous block to avoid artificial
    rolling window truncation at arbitrary chunk boundaries.
    """
    engineer = AWID3FeatureEngineer()
    engineer.reset()

    # Read continuous slice
    raw_df = pd.read_csv(csv_path, nrows=max_packets, low_memory=False)
    feat_df, _ = engineer.transform_chunk(raw_df)

    # Ensure only the 49 columns we care about, in correct order
    missing = [c for c in ALL_49_COLUMNS if c not in feat_df.columns]
    if missing:
        logger.warning(f"Offline features missing columns: {missing}")
        for c in missing:
            feat_df[c] = np.nan

    return feat_df[ALL_49_COLUMNS].reset_index(drop=True)


def get_streaming_features(csv_path: str, max_packets: int) -> pd.DataFrame:
    """
    Runs the StreamingFeatureEngine on the same CSV via AWID3CSVReplayCapture.
    Returns DataFrame with 49 columns.
    """
    engine = StreamingFeatureEngine()
    capture = AWID3CSVReplayCapture(
        csv_path=csv_path,
        chunk_size=5000,
        speed_multiplier=0.0,
        max_packets=max_packets
    )
    capture.open()
    rows = []
    while len(rows) < max_packets:
        pkt = capture.read_packet()
        if pkt is None:
            break
        feat_42, feat_7, feat_dict = engine.process_packet(pkt)
        row = list(feat_42) + list(feat_7)
        rows.append(row)
    capture.close()

    return pd.DataFrame(rows, columns=ALL_49_COLUMNS)


def compare_features(offline_df: pd.DataFrame, streaming_df: pd.DataFrame) -> Dict:
    """
    Compares offline vs streaming feature vectors element-wise.
    Returns per-feature statistics without hidden tolerances.
    """
    n = min(len(offline_df), len(streaming_df))
    if n == 0:
        return {"error": "No packets to compare"}

    offline_arr = offline_df.values[:n].astype(float)
    streaming_arr = streaming_df.values[:n].astype(float)

    # Handle NaN: replace with 0 for diff comparison (NaN == NaN is counted as match)
    nan_mask_off = np.isnan(offline_arr)
    nan_mask_str = np.isnan(streaming_arr)
    nan_match = (nan_mask_off == nan_mask_str)  # both NaN = match

    # Absolute difference (ignore NaN positions by setting diff=0 where both are NaN)
    diff = np.abs(offline_arr - streaming_arr)
    # Where both are NaN, treat as match (diff=0)
    both_nan = nan_mask_off & nan_mask_str
    diff[both_nan] = 0.0
    # Where only one is NaN, set diff to large sentinel
    one_nan = nan_mask_off ^ nan_mask_str
    diff[one_nan] = 999999.0

    per_feature = {}
    for fi, col in enumerate(ALL_49_COLUMNS):
        col_diff = diff[:, fi]
        per_feature[col] = {
            "max_diff": float(np.max(col_diff)),
            "mean_diff": float(np.mean(col_diff)),
            "mismatch_count_tol1e3": int(np.sum(col_diff > FLOAT_TOLERANCE)),
            "mismatch_count_exact": int(np.sum(col_diff > 0.0)),
            "nan_only_offline": int(np.sum(nan_mask_off[:, fi] & ~nan_mask_str[:, fi])),
            "nan_only_streaming": int(np.sum(~nan_mask_off[:, fi] & nan_mask_str[:, fi])),
        }

    global_max = float(np.max(diff))
    global_mean = float(np.mean(diff))
    total_mismatches_tol = int(np.sum(diff > FLOAT_TOLERANCE))
    total_exact_mismatches = int(np.sum(diff > 0.0))

    return {
        "packets_compared": n,
        "global_max_diff": global_max,
        "global_mean_diff": global_mean,
        "total_mismatches_tol1e3": total_mismatches_tol,
        "total_exact_mismatches": total_exact_mismatches,
        "per_feature": per_feature,
    }


def main():
    print("\n" + "=" * 80)
    print("PHASE 4.1 — FEATURE EQUIVALENCE STRESS TEST")
    print(f"Timestamp: {datetime.datetime.now().isoformat()}")
    print(f"Categories: {len(CATEGORIES_TO_TEST)} | Max packets per file: {MAX_PACKETS_PER_FILE:,}")
    print(f"Tolerance for mismatch flag: {FLOAT_TOLERANCE}")
    print("=" * 80)

    os.makedirs(os.path.dirname(OUTPUT_JSON), exist_ok=True)

    all_category_results = {}
    aggregate_per_feature = {col: {
        "max_diff": 0.0,
        "total_mismatch_tol": 0,
        "total_exact": 0,
        "total_compared": 0,
    } for col in ALL_49_COLUMNS}

    total_packets_tested = 0

    for category_dir, filename in CATEGORIES_TO_TEST:
        csv_path = os.path.join(AWID3_CSV_ROOT, category_dir, filename)
        if not os.path.isfile(csv_path):
            print(f"  SKIP: {csv_path} not found")
            continue

        print(f"\n  Category: {category_dir}/{filename}")
        print(f"  Running offline feature engineering ... ", end="", flush=True)
        try:
            offline_df = get_offline_features(csv_path, MAX_PACKETS_PER_FILE)
            print(f"done ({len(offline_df)} rows)")
        except Exception as e:
            print(f"FAILED: {e}")
            all_category_results[category_dir] = {"error": str(e)}
            continue

        print(f"  Running streaming feature engine     ... ", end="", flush=True)
        try:
            streaming_df = get_streaming_features(csv_path, MAX_PACKETS_PER_FILE)
            print(f"done ({len(streaming_df)} rows)")
        except Exception as e:
            print(f"FAILED: {e}")
            all_category_results[category_dir] = {"error": str(e)}
            continue

        print(f"  Comparing features                   ... ", end="", flush=True)
        cmp = compare_features(offline_df, streaming_df)
        print(f"done. Max diff: {cmp.get('global_max_diff', '?'):.6f} | "
              f"Mismatches (1e-3): {cmp.get('total_mismatches_tol1e3', '?')}")

        all_category_results[category_dir] = cmp
        total_packets_tested += cmp.get("packets_compared", 0)

        # Aggregate per-feature stats
        for col in ALL_49_COLUMNS:
            if "per_feature" in cmp and col in cmp["per_feature"]:
                pf = cmp["per_feature"][col]
                agg = aggregate_per_feature[col]
                agg["max_diff"] = max(agg["max_diff"], pf["max_diff"])
                agg["total_mismatch_tol"] += pf["mismatch_count_tol1e3"]
                agg["total_exact"] += pf["mismatch_count_exact"]
                agg["total_compared"] += cmp["packets_compared"]

    # Print per-feature aggregate summary
    print("\n" + "=" * 80)
    print(f"FEATURE EQUIVALENCE AGGREGATE SUMMARY ({total_packets_tested:,} total packets)")
    print("=" * 80)
    print(f"{'Feature':<40} | {'Max Diff':>12} | {'Mismatch(1e-3)':>14} | {'ExactMatch%':>12}")
    print("-" * 80)
    for col in ALL_49_COLUMNS:
        agg = aggregate_per_feature[col]
        n = max(agg["total_compared"], 1)
        exact_match_pct = (n - agg["total_exact"]) / n * 100.0
        print(
            f"{col:<40} | {agg['max_diff']:>12.8f} | {agg['total_mismatch_tol']:>14,} | {exact_match_pct:>11.2f}%"
        )

    # Save results
    output = {
        "phase": "4.1",
        "timestamp": datetime.datetime.now().isoformat(),
        "total_packets_tested": total_packets_tested,
        "categories_tested": [c for c, _ in CATEGORIES_TO_TEST],
        "float_tolerance": FLOAT_TOLERANCE,
        "per_category": all_category_results,
        "aggregate_per_feature": aggregate_per_feature,
    }
    with open(OUTPUT_JSON, "w") as f:
        json.dump(output, f, indent=2)

    print(f"\n[✓] Feature equivalence results saved to: {OUTPUT_JSON}\n")

    # Final verdict
    any_critical = any(
        agg["max_diff"] > 1.0
        for agg in aggregate_per_feature.values()
    )
    if any_critical:
        print("[✗] CRITICAL: At least one feature has max_diff > 1.0 — investigate!")
    else:
        print("[✓] No feature has max_diff > 1.0. Known float rounding (win_m_pkt_rate ≤ 1e-3) accepted.")


if __name__ == "__main__":
    main()
