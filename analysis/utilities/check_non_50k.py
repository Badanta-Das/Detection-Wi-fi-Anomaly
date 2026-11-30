import os
import glob

CSV_ROOT = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"

all_files = glob.glob(os.path.join(CSV_ROOT, "*", "*.csv"))
file_row_counts = {}

for f in all_files:
    with open(f, 'rb') as fp:
        lines = sum(chunk.count(b'\n') for chunk in iter(lambda: fp.read(1024*1024*2), b'')) - 1
    file_row_counts[f] = lines
    if lines not in [50000]:
        print(f"Non-50k file: {os.path.basename(f)}: {lines} rows")

non_50k = {k: v for k, v in file_row_counts.items() if v != 50000}
print(f"Total non-50,000 row files: {len(non_50k)}")
