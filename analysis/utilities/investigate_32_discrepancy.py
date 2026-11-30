import os
import glob
import pandas as pd
from collections import Counter

CSV_ROOT = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"
PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"

categories = ["3.(Re)Assoc", "9.Malware", "12.Evil_Twin"]

print("=== Investigating 32-Record Discrepancy ===")

for cat in categories:
    cat_dir = os.path.join(PROCESSED_ROOT, cat)
    lab_files = sorted(glob.glob(os.path.join(cat_dir, "*_labels.csv.gz")))
    feat_files = sorted(glob.glob(os.path.join(cat_dir, "*_features.csv.gz")))
    
    print(f"\n--- Category: {cat} ---")
    print(f"Total processed files found: {len(lab_files)} labels, {len(feat_files)} features")
    
    cat_label_counter = Counter()
    non_standard_labels = []
    
    total_feat_rows = 0
    total_lab_rows = 0
    
    for lf, ff in zip(lab_files, feat_files):
        df_lab = pd.read_csv(lf)
        df_feat = pd.read_csv(ff)
        
        n_feat = len(df_feat)
        n_lab = len(df_lab)
        total_feat_rows += n_feat
        total_lab_rows += n_lab
        
        if n_feat != n_lab:
            print(f"[MISMATCH] {os.path.basename(lf)}: feat={n_feat}, lab={n_lab}")
            
        # Inspect label counts
        counts = df_lab["Label"].value_counts(dropna=False).to_dict()
        for k, v in counts.items():
            cat_label_counter[str(k)] += v
            if str(k).lower() not in ["normal", "benign", "0"] and not any(att in str(k).lower() for att in ["assoc", "malware", "evil", "attack", "deauth", "disas", "krack", "kr00k", "ssh", "botnet", "sql", "ssdp", "spoofing", "rogue"]):
                non_standard_labels.append((os.path.basename(lf), k, v))
                
    print(f"Total Feature Rows: {total_feat_rows}")
    print(f"Total Label Rows:   {total_lab_rows}")
    print(f"All Unique Labels and Counts: {dict(cat_label_counter)}")
    if non_standard_labels:
        print(f"Non-standard labels: {non_standard_labels}")
