import os
import pandas as pd

CSV_ROOT = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"

targets = [
    ("3.(Re)Assoc", "(Re)Assoc_23.csv"),
    ("9.Malware", "Malware_3.csv"),
    ("12.Evil_Twin", "Evil_Twin_56.csv"),
    ("12.Evil_Twin", "Evil_Twin_57.csv")
]

for cat, fname in targets:
    fpath = os.path.join(CSV_ROOT, cat, fname)
    print(f"\n--- Checking raw file: {cat}/{fname} ---")
    df = pd.read_csv(fpath, usecols=["Label"], keep_default_na=False)
    raw_counts = df["Label"].value_counts().to_dict()
    print("Raw string counts in CSV (keep_default_na=False):", raw_counts)
    
    # Check what those non-standard values are:
    empty_mask = df["Label"].isin(["", " ", "NaN", "null", "None", "?"])
    print("Count of empty/blank/null strings:", empty_mask.sum())
    if empty_mask.sum() > 0:
        sample_indices = df[empty_mask].index.tolist()[:5]
        print(f"Sample row indices in CSV: {sample_indices}")
        for idx in sample_indices:
            print(f"  Row {idx}: repr(Label) = {repr(df.loc[idx, 'Label'])}")
