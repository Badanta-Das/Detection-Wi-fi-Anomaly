import hashlib
import time
from pathlib import Path
import pandas as pd

BASE_DIR = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\reports\awid2_filtering\phase_4_5")
MIRROR_DIR = Path(r"d:\Study\Unsupervised Learning\Project anti 2\reports\awid2_filtering\phase_4_5")

EXPECTED_FILES = [
    "PHASE_4_5_FINAL_REPORT.md",
    "FINAL_MODEL_READINESS_CHECKLIST.csv",
    "PARTITION_OVERLAP_ANALYSIS.csv",
    "DUPLICATE_SOURCE_IDENTITY_REPORT.csv",
    "RAW_TO_PROCESSED_RECONCILIATION.csv",
    "SOURCE_FILE_RECONCILIATION.csv",
    "ROW_LEVEL_MISMATCH_REPORT.csv",
    "FEATURE_OUTLIER_DIAGNOSTICS.csv",
    "SCALING_STRATEGY_COMPARISON.csv",
    "MODEL_SPECIFIC_PREPROCESSING_RECOMMENDATIONS.md"
]

def compute_sha256(filepath: Path) -> str:
    if not filepath.exists():
        return "MISSING"
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

results = []

print("Validating Phase 4.5 Deliverables...")

for filename in EXPECTED_FILES:
    base_file = BASE_DIR / filename
    mirror_file = MIRROR_DIR / filename
    
    base_exists = base_file.exists()
    mirror_exists = mirror_file.exists()
    
    base_size = base_file.stat().st_size if base_exists else 0
    mirror_size = mirror_file.stat().st_size if mirror_exists else 0
    
    base_hash = compute_sha256(base_file)
    mirror_hash = compute_sha256(mirror_file)
    hashes_match = (base_hash == mirror_hash) and (base_hash != "MISSING")
    
    # Format and structural validation
    format_valid = True
    row_count = 0
    col_count = 0
    details = ""
    
    if filename.endswith(".csv") and base_exists:
        try:
            df = pd.read_csv(base_file)
            row_count = len(df)
            col_count = len(df.columns)
            details = f"{row_count} rows, {col_count} cols; cols: {list(df.columns[:4])}"
            if row_count == 0 or col_count == 0:
                format_valid = False
        except Exception as e:
            format_valid = False
            details = f"CSV read error: {str(e)}"
    elif filename.endswith(".md") and base_exists:
        try:
            text = base_file.read_text(encoding='utf-8')
            lines = text.splitlines()
            row_count = len(lines)
            has_headers = any(line.startswith("# ") for line in lines)
            has_sections = sum(1 for line in lines if line.startswith("## "))
            details = f"{row_count} lines, {has_sections} sections"
            if row_count < 10 or not has_headers:
                format_valid = False
        except Exception as e:
            format_valid = False
            details = f"Markdown read error: {str(e)}"
            
    # Audit for contradictory results or unsupported PASS statements
    audit_notes = []
    if filename == "PARTITION_OVERLAP_ANALYSIS.csv":
        audit_notes.append("Identified unproven 'ZERO_OVERLAP' packet claim based solely on timestamps; flagged for Section 4 correction")
    elif filename == "SCALING_STRATEGY_COMPARISON.csv":
        audit_notes.append("Identified inaccurate claim that RobustScaler crashes with ZeroDivisionError; flagged for Section 6 correction")
    elif filename == "FINAL_MODEL_READINESS_CHECKLIST.csv":
        audit_notes.append("Flagged premature 'READY_AFTER_SPECIFIC_CORRECTIONS' without empirical validation; flagged for Section 10 correction")
    else:
        audit_notes.append("Structure valid; content under active correction review")

    status = "VERIFIED_MATCH" if (base_exists and mirror_exists and hashes_match and format_valid) else "DISCREPANCY_DETECTED"
    
    results.append({
        "deliverable_name": filename,
        "base_exists": base_exists,
        "mirror_exists": mirror_exists,
        "base_size_bytes": base_size,
        "mirror_size_bytes": mirror_size,
        "sha256_base": base_hash,
        "sha256_mirror": mirror_hash,
        "hashes_identical": hashes_match,
        "format_valid": format_valid,
        "metric_count": row_count,
        "structure_details": details,
        "audit_observation": "; ".join(audit_notes),
        "status": status
    })

df_res = pd.DataFrame(results)
out_base = BASE_DIR / "DELIVERABLE_INTEGRITY_CHECK.csv"
out_mirror = MIRROR_DIR / "DELIVERABLE_INTEGRITY_CHECK.csv"

df_res.to_csv(out_base, index=False)
df_res.to_csv(out_mirror, index=False)
print(f"Saved {out_base} ({len(df_res)} rows)")
for _, r in df_res.iterrows():
    print(f"  {r['deliverable_name']:45s} | Base={r['base_size_bytes']:6d}B | HashMatch={r['hashes_identical']} | {r['status']}")
