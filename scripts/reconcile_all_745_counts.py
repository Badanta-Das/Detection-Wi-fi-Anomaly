import os
import glob
import time
import gzip
from concurrent.futures import ProcessPoolExecutor

CSV_ROOT = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"
PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"

def count_raw_lines(fpath):
    """Counts lines in a raw CSV file efficiently using chunked byte read."""
    count = 0
    with open(fpath, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024 * 4), b''):
            count += chunk.count(b'\n')
    return count

def count_gz_lines(fpath):
    """Counts lines in a .csv.gz file."""
    count = 0
    with gzip.open(fpath, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            count += chunk.count(b'\n')
    return count

def audit_file_pair(task):
    cat, raw_path = task
    fname = os.path.basename(raw_path)
    base = os.path.splitext(fname)[0]
    
    feat_gz = os.path.join(PROCESSED_ROOT, cat, f"{base}_features.csv.gz")
    lab_gz = os.path.join(PROCESSED_ROOT, cat, f"{base}_labels.csv.gz")
    
    # Raw file line count (subtract 1 for header)
    raw_lines = count_raw_lines(raw_path)
    raw_records = raw_lines - 1 if raw_lines > 0 else 0
    
    feat_exists = os.path.exists(feat_gz)
    lab_exists = os.path.exists(lab_gz)
    
    feat_records = -1
    lab_records = -1
    if feat_exists:
        feat_lines = count_gz_lines(feat_gz)
        feat_records = feat_lines - 1 if feat_lines > 0 else 0
    if lab_exists:
        lab_lines = count_gz_lines(lab_gz)
        lab_records = lab_lines - 1 if lab_lines > 0 else 0
        
    match = (raw_records == feat_records == lab_records)
    
    return {
        "category": cat,
        "filename": fname,
        "raw_records": raw_records,
        "feat_records": feat_records,
        "lab_records": lab_records,
        "match": match
    }

if __name__ == "__main__":
    t0 = time.time()
    all_categories = sorted([d for d in os.listdir(CSV_ROOT) if os.path.isdir(os.path.join(CSV_ROOT, d))])
    tasks = []
    for cat in all_categories:
        files = sorted(glob.glob(os.path.join(CSV_ROOT, cat, "*.csv")))
        for f in files:
            tasks.append((cat, f))
            
    print(f"Total raw CSV tasks to audit: {len(tasks)}")
    
    # Run with 6 workers
    with ProcessPoolExecutor(max_workers=6) as executor:
        results = list(executor.map(audit_file_pair, tasks))
        
    t_elapsed = time.time() - t0
    print(f"Audit completed in {t_elapsed:.2f} seconds.")
    
    total_raw = sum(r["raw_records"] for r in results)
    total_feat = sum(r["feat_records"] for r in results)
    total_lab = sum(r["lab_records"] for r in results)
    mismatches = [r for r in results if not r["match"]]
    
    print("\n=== SUMMARY RECONCILIATION ===")
    print(f"Total Raw Records:      {total_raw:,}")
    print(f"Total Feature Records:  {total_feat:,}")
    print(f"Total Label Records:    {total_lab:,}")
    print(f"Total Mismatched Files: {len(mismatches)}")
    
    if mismatches:
        print("\nMismatches found:")
        for m in mismatches[:20]:
            print(f"  {m['category']}/{m['filename']}: raw={m['raw_records']}, feat={m['feat_records']}, lab={m['lab_records']}")
            
    # Category level aggregation
    cat_summary = {}
    for r in results:
        cat = r["category"]
        if cat not in cat_summary:
            cat_summary[cat] = {"files": 0, "raw": 0, "feat": 0, "lab": 0}
        cat_summary[cat]["files"] += 1
        cat_summary[cat]["raw"] += r["raw_records"]
        cat_summary[cat]["feat"] += r["feat_records"]
        cat_summary[cat]["lab"] += r["lab_records"]
        
    print("\nPer-Category Breakdown:")
    for cat, s in sorted(cat_summary.items()):
        print(f"  {cat:<24} | Files: {s['files']:3d} | Raw: {s['raw']:,} | Feat: {s['feat']:,} | Lab: {s['lab']:,}")
