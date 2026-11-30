import time
import os
import sys

sys.path.insert(0, r"d:\Study\Unsupervised Learning\Project anti 2")
from src.preprocessing.preprocessing_pipeline import AWID3PreprocessingPipeline

pipeline = AWID3PreprocessingPipeline(rolling_window=50)
test_file = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV\1.Deauth\Deauth_21.csv"

t0 = time.time()
X, y, val = pipeline.process_file_to_memory(test_file, nrows=None, chunksize=15000)
elapsed = time.time() - t0

print(f"Processed entire {os.path.basename(test_file)} ({len(X):,} packets) in {elapsed:.2f}s ({len(X)/elapsed:,.0f} pkts/s)")
print(f"Features: {len(X.columns)}, Validation is_valid: {val['is_valid']}")
print(f"Nulls: {val['total_nulls']}, Infs: {val['total_infs']}")
print(f"Labels: {y.value_counts().to_dict() if y is not None else None}")
