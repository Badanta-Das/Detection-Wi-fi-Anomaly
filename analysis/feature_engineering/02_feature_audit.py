"""
Analysis Script 02: Feature Audit Execution
Runs the complete feature audit across all 13 AWID3 categories,
generates the 8-group feature inventory, evaluates signal quality,
and writes audit reports.
"""

import os
import sys

# Ensure src is on sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.preprocessing.feature_audit import FeatureAuditor

CSV_ROOT = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV"
REPORTS_DIR = os.path.join(PROJECT_ROOT, "reports", "phase2")

def main():
    print("=" * 80)
    print("PHASE 2 - SCRIPT 01: COMPREHENSIVE AWID3 FEATURE AUDIT")
    print("=" * 80)

    auditor = FeatureAuditor(CSV_ROOT)
    
    # Run audit
    df_audit = auditor.audit_candidate_features(sample_files_per_category=1, sample_rows=10000)
    print(f"\n[✓] Audited {len(df_audit)} candidate features.")
    print("\nAudit Summary by Functional Group:")
    print(df_audit.groupby("functional_group")["decision"].value_counts())

    # Run signal quality audit
    print("\n[*] Auditing signal strength and datarate across 5 categories...")
    df_sig = auditor.audit_signal_quality()
    print(f"[✓] Audited {len(df_sig)} signal/rate measurements.")

    # Save reports
    auditor.save_reports(REPORTS_DIR)
    print(f"\n[✓] All Phase 2 audit reports saved in: {REPORTS_DIR}")

if __name__ == "__main__":
    main()
