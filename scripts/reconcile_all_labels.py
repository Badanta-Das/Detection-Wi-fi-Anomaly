import os
import glob
import time
import gzip
import pandas as pd
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"

def count_labels_in_file(lab_path):
    cat = os.path.basename(os.path.dirname(lab_path))
    fname = os.path.basename(lab_path)
    
    # Read single column with keep_default_na=False
    df = pd.read_csv(lab_path, keep_default_na=False)
    counts = df["Label"].value_counts().to_dict()
    total = len(df)
    return cat, fname, total, counts

if __name__ == "__main__":
    t0 = time.time()
    lab_files = sorted(glob.glob(os.path.join(PROCESSED_ROOT, "*", "*_labels.csv.gz")))
    print(f"Aggregating labels across {len(lab_files)} label files...")
    
    with ProcessPoolExecutor(max_workers=6) as executor:
        results = list(executor.map(count_labels_in_file, lab_files))
        
    print(f"Aggregation completed in {time.time() - t0:.2f}s.")
    
    overall_labels = Counter()
    cat_breakdown = {}
    
    for cat, fname, total, counts in results:
        if cat not in cat_breakdown:
            cat_breakdown[cat] = {
                "files": 0,
                "total_packets": 0,
                "normal": 0,
                "attack": 0,
                "blank_nan": 0,
                "label_counts": Counter()
            }
        cb = cat_breakdown[cat]
        cb["files"] += 1
        cb["total_packets"] += total
        
        for lbl, cnt in counts.items():
            overall_labels[lbl] += cnt
            cb["label_counts"][lbl] += cnt
            if lbl.lower() in ["normal", "benign", "0"]:
                cb["normal"] += cnt
            elif lbl == "" or lbl.lower() in ["nan", "null"]:
                cb["blank_nan"] += cnt
            else:
                cb["attack"] += cnt
                
    total_packets = sum(cb["total_packets"] for cb in cat_breakdown.values())
    total_normal = sum(cb["normal"] for cb in cat_breakdown.values())
    total_attack = sum(cb["attack"] for cb in cat_breakdown.values())
    total_blank = sum(cb["blank_nan"] for cb in cat_breakdown.values())
    
    print("\n" + "="*80)
    print("FULL DATASET 745-FILE LABEL RECONCILIATION")
    print("="*80)
    print(f"Total Packets: {total_packets:,}")
    print(f"Total Normal:  {total_normal:,} ({total_normal/total_packets*100:.2f}%)")
    print(f"Total Attack:  {total_attack:,} ({total_attack/total_packets*100:.2f}%)")
    print(f"Total Blank/NaN: {total_blank:,} ({total_blank/total_packets*100:.6f}%)")
    print(f"Sum Check: {total_normal + total_attack + total_blank:,} == {total_packets:,} -> {total_normal + total_attack + total_blank == total_packets}")
    
    print("\nOverall Label Frequency Counter:")
    for lbl, cnt in overall_labels.most_common():
        print(f"  {repr(lbl):<25}: {cnt:>12,}")
        
    print("\nPer-Category Detailed Breakdown:")
    print(f"{'Category':<22} | {'Files':<5} | {'Total':>10} | {'Normal':>10} | {'Attack':>10} | {'Blank':>5}")
    print("-" * 75)
    for cat in sorted(cat_breakdown.keys()):
        cb = cat_breakdown[cat]
        print(f"{cat:<22} | {cb['files']:<5} | {cb['total_packets']:>10,} | {cb['normal']:>10,} | {cb['attack']:>10,} | {cb['blank_nan']:>5}")
