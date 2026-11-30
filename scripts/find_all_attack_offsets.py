import os
import glob
import pandas as pd

CSV_ROOT = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"
categories = sorted(os.listdir(CSV_ROOT))

print("Scanning for attack files in each category...")
attack_map = {}

for cat in categories:
    cat_dir = os.path.join(CSV_ROOT, cat)
    if not os.path.isdir(cat_dir):
        continue
    
    files = sorted(
        glob.glob(os.path.join(cat_dir, "*.csv")),
        key=lambda x: int(os.path.splitext(os.path.basename(x))[0].split('_')[-1]) if os.path.splitext(os.path.basename(x))[0].split('_')[-1].isdigit() else 0
    )
    
    first_attack_file = None
    attack_counts = {}
    
    # Check backwards or check every 5th file to locate the transition
    for idx, f in enumerate(files):
        # Quick sample check (tail 5000 rows or full check if small)
        try:
            df = pd.read_csv(f, usecols=['Label'], low_memory=False)
            vc = df['Label'].value_counts().to_dict()
            non_norm = {k: v for k, v in vc.items() if str(k).lower() != 'normal'}
            if non_norm:
                first_attack_file = (os.path.basename(f), non_norm, len(df))
                break
        except Exception:
            pass
            
    attack_map[cat] = {
        "total_files": len(files),
        "first_attack": first_attack_file
    }
    print(f"  {cat:22s}: total={len(files):3d} | first_attack={first_attack_file}")

