import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.data.dataset_loader import AWID3DatasetLoader
from src.data.split_manager import AWID3SplitManager

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"

def test_loader_and_splits():
    print("=== Testing AWID3DatasetLoader & AWID3SplitManager ===")
    loader = AWID3DatasetLoader(PROCESSED_ROOT)
    splits = AWID3SplitManager.get_standard_baseline_splits()
    
    print(f"Train splits: {len(splits['train'])}")
    print(f"Val splits:   {len(splits['validation'])}")
    print(f"Test splits:  {len(splits['test'])}")
    
    # Test loading 1,000 rows from a train split
    cat, base = splits["train"][0]
    X_sample, y_sample = loader.load_single_split(cat, base, nrows=1000)
    print(f"[✓] Loaded {cat}/{base}: X shape = {X_sample.shape}, y shape = {y_sample.shape}")
    assert X_sample.shape == (1000, 49), "X shape must be (1000, 49)"
    assert len(y_sample) == 1000, "y length must be 1000"
    assert "Label" not in X_sample.columns, "Target leakage detected!"
    assert all(y_sample == "Normal"), "Train traffic must be 100% normal!"
    
    # Test loading 1,000 rows from a test split with attack
    cat_t, base_t = splits["test"][0]
    X_t, y_t = loader.load_single_split(cat_t, base_t, nrows=1000)
    print(f"[✓] Loaded test split {cat_t}/{base_t}: X shape = {X_t.shape}, unique labels = {y_t.unique().tolist()}")
    assert X_t.shape == (1000, 49)
    
    # Test manifest export
    sm = AWID3SplitManager(PROCESSED_ROOT)
    manifest_path = r"d:\Study\Unsupervised Learning\Project anti 2\reports\phase3\split_manifest.json"
    sm.export_split_manifest(manifest_path, splits)
    print(f"[✓] Manifest successfully exported to {manifest_path}")

if __name__ == "__main__":
    test_loader_and_splits()
