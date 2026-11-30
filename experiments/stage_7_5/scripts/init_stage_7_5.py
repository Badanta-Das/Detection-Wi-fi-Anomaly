"""
Initializes Stage 7.5 directory structure and verifies artifact hashes.
"""

from pathlib import Path
import hashlib
import json

STAGE_7_5_DIR = Path(r"D:\Study\Unsupervised Learning\Project anti 2\experiments\stage_7_5")
for sub in ["reports", "configs", "schemas", "tests", "models", "scripts", "results"]:
    (STAGE_7_5_DIR / sub).mkdir(parents=True, exist_ok=True)

# Verify Stage 5 models
stage5_dir = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k\models")
stage5_hashes = {}
for p in sorted(stage5_dir.glob("*")):
    if p.is_file():
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        stage5_hashes[p.name] = {
            "sha256": h,
            "size_bytes": p.stat().st_size
        }

with open(STAGE_7_5_DIR / "configs" / "stage_5_baseline_hashes.json", "w", encoding="utf-8") as f:
    json.dump(stage5_hashes, f, indent=2)

print("[+] Stage 7.5 directories and Stage 5 hash manifest initialized.")
