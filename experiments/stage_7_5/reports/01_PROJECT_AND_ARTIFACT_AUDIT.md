# Phase 1: Project & Artifact Audit Report

**Project:** Unsupervised Wi-Fi Anomaly Detection Using AWID2 + AWID3 (Stage 7.5)  
**Location:** [experiments/stage_7_5/reports/01_PROJECT_AND_ARTIFACT_AUDIT.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7_5/reports/01_PROJECT_AND_ARTIFACT_AUDIT.md)  
**Audit Date:** 2026-11-25  
**Auditor:** SOC Antigravity Engineering Agent  
**Status:** Complete & Verified  

---

## 1. Executive Summary

Prior to initiating Stage 7.5 cross-dataset validation, feature engineering, and model training, a rigorous audit of all existing Stage 7 documentation, Stage 5 baseline models, and data artifacts was conducted. 

All previously established models, hashes, and datasets remain 100% frozen, intact, and verified. Stage 7.5 operates in a completely isolated directory structure:
`Project anti 2/experiments/stage_7_5/`

---

## 2. Verification of Stage 5 Frozen Baseline Models

The Stage 5 reference models represent the established production benchmark for unsupervised Wi-Fi anomaly detection. Their SHA-256 cryptographic hashes were computed directly against disk files and verified against previously recorded forensic hashes:

```
========================================================================================
Stage 5 Frozen Model Cryptographic Audit
Directory: D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k\models\
----------------------------------------------------------------------------------------
Model File:          isolation_forest.joblib
File Size:           3,740,545 bytes
Recorded SHA-256:    ef6532f362ed68f52a7918d8bbd1eb25af5a65e2f11b0558a0d36839d45d8a3b
Current SHA-256:     ef6532f362ed68f52a7918d8bbd1eb25af5a65e2f11b0558a0d36839d45d8a3b
Verification Status: MATCH VERIFIED (IMMUTABLE)

Model File:          pca_model.joblib
File Size:           11,946 bytes
Recorded SHA-256:    e39a300de460ec91104bae6f9a6512b3453f86b757568abe3cd93675365237ee
Current SHA-256:     e39a300de460ec91104bae6f9a6512b3453f86b757568abe3cd93675365237ee
Verification Status: MATCH VERIFIED (IMMUTABLE)

Model File:          pca_scaler.joblib
File Size:           1,647 bytes
Recorded SHA-256:    a84b0adec7fadb5cc4311373a08c176efa768aae76f82eec6f4d7a10855221b0
Current SHA-256:     a84b0adec7fadb5cc4311373a08c176efa768aae76f82eec6f4d7a10855221b0
Verification Status: MATCH VERIFIED (IMMUTABLE)
========================================================================================
```

---

## 3. Review of Stage 7 Precursor Artifacts

The following precursor artifacts in `experiments/stage_7/` were thoroughly reviewed and verified:

1. **[AWID2 Independent Audit](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/AWID2_INDEPENDENT_AUDIT.md):**
   - 220 raw CSV files, 185.0 GB raw footprint, 213,271,331 packets total.
   - Processed partitions: `reduced_train` (1,795,575 rows), `reduced_test` (575,643 rows), `full_train` (162.3M rows), `full_test` (48.5M rows).
   - 45 retained continuous features matching Stage 5 baseline.
2. **[AWID3 Independent Audit](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/AWID3_INDEPENDENT_AUDIT.md):**
   - 13 attack categories, 745 raw CSV files, 44.0 GB, 36,962,899 packets processed (30,387,099 normal, 6,575,490 attack).
   - Modern IEEE 802.11ac physical layers, 80 MHz channel bonding, VHT MCS rates up to 866.7 Mbps.
3. **[Revised Feature Compatibility Report V2](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/REVISED_FEATURE_COMPATIBILITY_REPORT_V2.md):**
   - Deep specification of all 45 common features, showing source columns, formulas, physical meanings, imputation rules, scaling requirements, and causal backward-looking window proofs.
4. **[Label Governance Report](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/LABEL_GOVERNANCE_REPORT.md):**
   - Established strict boundary between Track 1 (Pure Unsupervised, zero label ingestion) and Track 2 (Label-Informed normal reference baseline).
5. **[Session-Aware Split Manifest](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/SESSION_AWARE_SPLIT_MANIFEST.md):**
   - Established capture-session file boundaries to prevent temporal packet bleeding.
6. **[Dataset-Origin Diagnostic Design (EXP-G)](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/DATASET_ORIGIN_DIAGNOSTIC_DESIGN.md):**
   - Diagnostic classifier predicting AWID2 vs AWID3 to measure domain shift without attack labels.
7. **[Computational Resource Estimate](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/COMPUTATIONAL_RESOURCE_ESTIMATE.md):**
   - Validated that controlled 50k–100k sampling keeps RAM under 450 MB and execution under 8 minutes.

---

## 4. Preservation Assertions

- **Source Data Preservation:** All raw CSVs in `DATASET/` and `AWID3 dataset/CSV/` remain strictly read-only.
- **Parquet Preservation:** All processed Parquet files in `New dataset/processed/` and CSV.GZs in `Project anti 2/data/processed/` are untouched.
- **Model Preservation:** Stage 5 baseline models are completely frozen.
- **Isolation Commitment:** All Stage 7.5 work is contained inside `Project anti 2/experiments/stage_7_5/`.
