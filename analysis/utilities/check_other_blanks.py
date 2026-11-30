import os
import glob
import pandas as pd

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"

for cat in ["8.Botnet", "11.SSDP"]:
    lab_files = sorted(glob.glob(os.path.join(PROCESSED_ROOT, cat, "*_labels.csv.gz")))
    print(f"\n--- Checking blanks in {cat} ---")
    for lf in lab_files:
        df = pd.read_csv(lf, keep_default_na=False)
        empty_cnt = (df["Label"] == "").sum()
        if empty_cnt > 0:
            print(f"  {os.path.basename(lf)}: {empty_cnt} blank rows")
