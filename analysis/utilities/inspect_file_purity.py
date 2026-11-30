import os
import glob
import pandas as pd
from concurrent.futures import ProcessPoolExecutor

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"

def inspect_label_file(lab_path):
    cat = os.path.basename(os.path.dirname(lab_path))
    fname = os.path.basename(lab_path)
    base = fname.replace("_labels.csv.gz", "")
    
    # Read labels with keep_default_na=False
    df = pd.read_csv(lab_path, keep_default_na=False)
    total = len(df)
    counts = df["Label"].value_counts().to_dict()
    
    normal_cnt = sum(cnt for lbl, cnt in counts.items() if lbl.lower() in ["normal", "benign", "0"])
    blank_cnt = sum(cnt for lbl, cnt in counts.items() if lbl == "" or lbl.lower() in ["nan", "null"])
    attack_cnt = total - normal_cnt - blank_cnt
    
    if attack_cnt == 0 and blank_cnt == 0:
        file_type = "PURE_NORMAL"
    elif normal_cnt == 0 and blank_cnt == 0:
        file_type = "PURE_ATTACK"
    elif attack_cnt > 0 and normal_cnt > 0:
        file_type = "MIXED"
    else:
        file_type = "CONTAINS_BLANK"
        
    return {
        "category": cat,
        "base_name": base,
        "total_rows": total,
        "normal_rows": normal_cnt,
        "attack_rows": attack_cnt,
        "blank_rows": blank_cnt,
        "file_type": file_type,
        "label_counts": counts
    }

if __name__ == "__main__":
    lab_files = sorted(glob.glob(os.path.join(PROCESSED_ROOT, "*", "*_labels.csv.gz")))
    print(f"Auditing purity across {len(lab_files)} files...")
    
    with ProcessPoolExecutor(max_workers=6) as executor:
        records = list(executor.map(inspect_label_file, lab_files))
        
    df_files = pd.DataFrame(records)
    print("\nFile Type Distribution across 745 files:")
    print(df_files["file_type"].value_counts())
    
    print("\nPer-Category Breakdown of File Types:")
    cat_type_summary = pd.crosstab(df_files["category"], df_files["file_type"], margins=True)
    print(cat_type_summary)
    
    pure_normal_count = (df_files["file_type"] == "PURE_NORMAL").sum()
    pure_normal_rows = df_files[df_files["file_type"] == "PURE_NORMAL"]["total_rows"].sum()
    print(f"\nTotal PURE_NORMAL files: {pure_normal_count} files ({pure_normal_rows:,} rows)")
    
    mixed_count = (df_files["file_type"] == "MIXED").sum()
    mixed_rows = df_files[df_files["file_type"] == "MIXED"]["total_rows"].sum()
    print(f"Total MIXED files: {mixed_count} files ({mixed_rows:,} rows)")
    
    pure_attack_count = (df_files["file_type"] == "PURE_ATTACK").sum()
    pure_attack_rows = df_files[df_files["file_type"] == "PURE_ATTACK"]["total_rows"].sum()
    print(f"Total PURE_ATTACK files: {pure_attack_count} files ({pure_attack_rows:,} rows)")
