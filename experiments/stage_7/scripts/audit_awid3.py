"""
AWID3 Comprehensive Independent Dataset Audit Script
Extracts complete metadata, file sizes, schema structures, row counts,
attack categories and label distributions, null rates, and temporal
characteristics for AWID3.
"""

import os
import sys
import json
import gzip
from pathlib import Path
import pandas as pd
import numpy as np

AWID3_RAW_ROOT = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV")
AWID3_PROCESSED_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2\data\processed")
OUTPUT_DIR = Path(r"D:\Study\Unsupervised Learning\Project anti 2\experiments\stage_7\reports")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

def audit_raw_awid3():
    print("[1] Auditing AWID3 Raw Source CSV Files...")
    categories = sorted([d for d in AWID3_RAW_ROOT.iterdir() if d.is_dir()])
    raw_summary = {}

    for cat in categories:
        csv_files = sorted(list(cat.glob("*.csv")))
        total_size = sum(f.stat().st_size for f in csv_files)
        raw_summary[cat.name] = {
            "file_count": len(csv_files),
            "total_size_bytes": total_size,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
            "sample_files": [f.name for f in csv_files[:3]]
        }

    return raw_summary

def audit_processed_awid3():
    print("[2] Auditing AWID3 Processed Features & Labels...")
    manifest_path = AWID3_PROCESSED_ROOT / "processing_manifest.json"
    manifest = {}
    if manifest_path.exists():
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

    # Sample one category to inspect the 49 feature columns and sample values
    sample_cat_dir = AWID3_PROCESSED_ROOT / "1.Deauth"
    sample_feat_file = sample_cat_dir / "Deauth_0_features.csv.gz"
    sample_lab_file = sample_cat_dir / "Deauth_0_labels.csv.gz"

    schema_info = {}
    if sample_feat_file.exists():
        df_sample = pd.read_csv(sample_feat_file, nrows=1000)
        schema_info["feature_count"] = len(df_sample.columns)
        schema_info["feature_names"] = list(df_sample.columns)
        schema_info["dtypes"] = {col: str(dtype) for col, dtype in df_sample.dtypes.items()}
        schema_info["sample_stats"] = {
            c: {
                "min": float(df_sample[c].min()),
                "max": float(df_sample[c].max()),
                "mean": float(df_sample[c].mean()),
                "nulls": int(df_sample[c].isna().sum())
            }
            for c in ["frame_len", "time_delta", "duration", "signal_dbm", "datarate", "seq_delta"]
            if c in df_sample.columns
        }

    # Inspect all categories for exact labels
    label_breakdown = {}
    for cat_dir in sorted([d for d in AWID3_PROCESSED_ROOT.iterdir() if d.is_dir()]):
        cat_name = cat_dir.name
        lab_files = list(cat_dir.glob("*_labels.csv.gz"))
        cat_counts = {}
        for lf in lab_files[:5]:  # Sample first 5 files per category to verify label syntax
            df_lab = pd.read_csv(lf)
            counts = df_lab.iloc[:, 0].value_counts().to_dict()
            for k, v in counts.items():
                cat_counts[str(k)] = cat_counts.get(str(k), 0) + int(v)
        label_breakdown[cat_name] = cat_counts

    return {
        "manifest_summary": {
            "total_files_processed": manifest.get("total_files_processed"),
            "total_packets_processed": manifest.get("total_packets_processed"),
            "total_normal_packets": manifest.get("total_normal_packets"),
            "total_attack_packets": manifest.get("total_attack_packets"),
            "per_category_summary": manifest.get("per_category_summary", {})
        },
        "schema_info": schema_info,
        "sample_label_breakdown": label_breakdown
    }

def main():
    print("=== STARTING AWID3 COMPREHENSIVE INDEPENDENT AUDIT ===")
    raw_info = audit_raw_awid3()
    processed_info = audit_processed_awid3()

    report_data = {
        "dataset_name": "AWID3 (Aegean Wi-Fi Intrusion Dataset 3)",
        "source_version": "AWID3 (2021, IEEE 802.11ac, WPA2 Enterprise & Personal)",
        "raw_inventory": raw_info,
        "processed_info": processed_info
    }

    out_json = OUTPUT_DIR / "awid3_raw_audit_data.json"
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2)

    print(f"\n[+] AWID3 Audit complete. Data saved to {out_json}")

if __name__ == "__main__":
    main()
