import os
import glob
import json
import pandas as pd
import numpy as np

CSV_ROOT = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"

def inspect():
    categories = sorted(os.listdir(CSV_ROOT))
    summary = {}
    
    first_cols = None
    consistent_columns = True
    
    for cat in categories:
        cat_dir = os.path.join(CSV_ROOT, cat)
        if not os.path.isdir(cat_dir):
            continue
        csv_files = sorted(glob.glob(os.path.join(cat_dir, "*.csv")))
        if not csv_files:
            continue
        
        sample_file = csv_files[0]
        # Inspect columns
        df_head = pd.read_csv(sample_file, nrows=50, low_memory=False)
        cols = list(df_head.columns)
        
        if first_cols is None:
            first_cols = cols
        elif cols != first_cols:
            consistent_columns = False
        
        # Check label column
        label_col = None
        for c in cols:
            if c.lower() in ['label', 'class', 'target']:
                label_col = c
                break
        
        # Check label values across files in this category
        unique_labels = set()
        total_rows_inspected = 0
        attack_files = []
        
        # Check first 3 files for attack distribution
        for f in csv_files[:5]:
            try:
                df_sub = pd.read_csv(f, usecols=[label_col] if label_col else None, nrows=10000, low_memory=False)
                if label_col and label_col in df_sub.columns:
                    val_counts = df_sub[label_col].value_counts().to_dict()
                    for k in val_counts:
                        unique_labels.add(str(k))
                    total_rows_inspected += len(df_sub)
                    # Check if any non-Normal label present
                    non_normal = [k for k in val_counts.keys() if str(k).lower() not in ['normal', 'benign', '0']]
                    if non_normal:
                        attack_files.append((os.path.basename(f), {str(k): int(v) for k, v in val_counts.items()}))
            except Exception as e:
                pass

        summary[cat] = {
            "total_files": len(csv_files),
            "num_columns": len(cols),
            "label_col": label_col,
            "sample_labels": list(unique_labels),
            "sample_attack_files": attack_files[:2],
            "first_file_size_mb": round(os.path.getsize(sample_file) / (1024 * 1024), 2)
        }

    print("=" * 80)
    print("AWID3 DATASET INSPECTION REPORT")
    print("=" * 80)
    print(f"Categories analyzed: {len(summary)}")
    print(f"Columns identical across categories: {consistent_columns}")
    if first_cols:
        print(f"Total columns in header: {len(first_cols)}")
        print("\nKey 802.11 / Network features present:")
        key_checks = [
            'frame.len', 'frame.time_delta', 'frame.time_relative', 'frame.time_epoch',
            'wlan.fc.type', 'wlan.fc.subtype', 'wlan.fc.retry', 'wlan.fc.protected',
            'wlan.duration', 'radiotap.datarate', 'radiotap.dbm_antsignal',
            'wlan.fixed.reason_code', 'wlan.seq', 'wlan.sa', 'wlan.da', 'wlan.bssid',
            'wlan.ssid', 'wlan.tag', 'wlan_rsna_eapol.keydes.msgnr', 'Label'
        ]
        for kc in key_checks:
            print(f"  - {kc:35s}: {'PRESENT' if kc in first_cols else 'MISSING'}")

    print("\nCategory breakdown:")
    for cat, data in summary.items():
        print(f"\n[{cat}]")
        print(f"  Files: {data['total_files']}, Col Count: {data['num_columns']}, Label Col: {data['label_col']}")
        print(f"  Unique Labels Found in Sample: {data['sample_labels']}")
        if data['sample_attack_files']:
            print(f"  Attack Samples: {data['sample_attack_files']}")
        else:
            print("  (First 5 files tested had only Normal traffic - attack occurs in subsequent splits)")

if __name__ == "__main__":
    inspect()
