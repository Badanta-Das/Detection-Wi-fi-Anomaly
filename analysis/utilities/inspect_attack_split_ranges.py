import os
import glob
import pandas as pd

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"

all_categories = sorted([d for d in os.listdir(PROCESSED_ROOT) if os.path.isdir(os.path.join(PROCESSED_ROOT, d))])

for cat in all_categories:
    lab_files = sorted(glob.glob(os.path.join(PROCESSED_ROOT, cat, "*_labels.csv.gz")),
                        key=lambda x: int(os.path.basename(x).replace('_labels.csv.gz', '').split('_')[-1]))
    
    attack_splits = []
    normal_splits = []
    
    for lf in lab_files:
        fname = os.path.basename(lf)
        base = fname.replace('_labels.csv.gz', '')
        split_num = int(base.split('_')[-1])
        df = pd.read_csv(lf, keep_default_na=False)
        counts = df["Label"].value_counts().to_dict()
        normal_cnt = sum(cnt for lbl, cnt in counts.items() if lbl.lower() in ["normal", "benign", "0"])
        blank_cnt = sum(cnt for lbl, cnt in counts.items() if lbl == "" or lbl.lower() in ["nan", "null"])
        att_cnt = len(df) - normal_cnt - blank_cnt
        
        if att_cnt > 0:
            attack_splits.append((split_num, att_cnt, len(df)))
        else:
            normal_splits.append((split_num, len(df)))
            
    norm_indices = [s[0] for s in normal_splits]
    att_indices = [s[0] for s in attack_splits]
    
    print(f"\nCategory: {cat} (Total splits: {len(lab_files)})")
    print(f"  Pure Normal splits ({len(norm_indices)}): min={min(norm_indices) if norm_indices else None}, max={max(norm_indices) if norm_indices else None}, count={len(norm_indices)}")
    print(f"  Attack splits ({len(att_indices)}): min={min(att_indices) if att_indices else None}, max={max(att_indices) if att_indices else None}, count={len(att_indices)}")
    print(f"  Attack split numbers: {att_indices}")
