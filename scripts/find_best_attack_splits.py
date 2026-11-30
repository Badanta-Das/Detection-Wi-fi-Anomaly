import os
import glob
import pandas as pd

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"

all_categories = sorted([d for d in os.listdir(PROCESSED_ROOT) if os.path.isdir(os.path.join(PROCESSED_ROOT, d))])

print(f"{'Category':<22} | {'Best Attack Split':<24} | {'Total':>8} | {'Normal':>8} | {'Attack':>8} | {'Pct Attack':>10}")
print("-" * 95)

best_splits = {}
for cat in all_categories:
    lab_files = sorted(glob.glob(os.path.join(PROCESSED_ROOT, cat, "*_labels.csv.gz")),
                        key=lambda x: int(os.path.basename(x).replace('_labels.csv.gz', '').split('_')[-1]))
    
    max_att = -1
    best_file = None
    best_stats = None
    
    for lf in lab_files:
        df = pd.read_csv(lf, keep_default_na=False)
        counts = df["Label"].value_counts().to_dict()
        normal = sum(v for k, v in counts.items() if k.lower() in ["normal", "benign", "0"])
        blank = sum(v for k, v in counts.items() if k == "" or k.lower() in ["nan", "null"])
        att = len(df) - normal - blank
        
        if att > max_att:
            max_att = att
            best_file = os.path.basename(lf).replace('_labels.csv.gz', '')
            best_stats = (len(df), normal, att)
            
    best_splits[cat] = (best_file, best_stats)
    print(f"{cat:<22} | {best_file:<24} | {best_stats[0]:>8} | {best_stats[1]:>8} | {best_stats[2]:>8} | {best_stats[2]/best_stats[0]*100:>9.2f}%")
