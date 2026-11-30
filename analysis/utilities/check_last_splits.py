import os
import glob
import pandas as pd

CSV_ROOT = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"

all_categories = sorted([d for d in os.listdir(CSV_ROOT) if os.path.isdir(os.path.join(CSV_ROOT, d))])

for cat in all_categories:
    files = sorted(glob.glob(os.path.join(CSV_ROOT, cat, "*.csv")), key=lambda x: int(os.path.splitext(os.path.basename(x))[0].split('_')[-1]))
    last_file = files[-1]
    with open(last_file, 'rb') as f:
        count = sum(chunk.count(b'\n') for chunk in iter(lambda: f.read(1024*1024), b'')) - 1
    print(f"{cat:<24} | Total files: {len(files):3d} | Last file: {os.path.basename(last_file):<20} | Rows: {count}")
