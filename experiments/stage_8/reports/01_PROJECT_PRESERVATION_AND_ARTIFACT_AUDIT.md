# Phase 1: Project Preservation and Artifact Audit Report

**Project:** Unsupervised Wi-Fi Anomaly Detection Using AWID2 + AWID3 (Stage 8)  
**Location:** [experiments/stage_8/reports/01_PROJECT_PRESERVATION_AND_ARTIFACT_AUDIT.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_8/reports/01_PROJECT_PRESERVATION_AND_ARTIFACT_AUDIT.md)  
**Audit Date:** 2026-11-25  
**Auditor:** SOC Antigravity Engineering Agent  
**Status:** **PASS — ALL ARTIFACTS VERIFIED & ISOLATED**

---

## 1. Executive Summary

Stage 8 initiates an independent, empirical reproduction and robustness validation of the Stage 7.5 cross-dataset Wi-Fi anomaly detection system. To guarantee complete scientific rigor:
1. All existing baseline and experimental artifacts from Stage 5, Stage 6, Stage 7, and Stage 7.5 were audited and cryptographically verified.
2. A strictly isolated directory structure `Project anti 2/experiments/stage_8/` was created.
3. No historical models, scalers, reports, or data files were modified or overwritten.
4. Stage 5 baseline models and Stage 7.5 experimental models remain strictly immutable.

---

## 2. Cryptographic Verification of Stage 5 Baseline Models

The Stage 5 baseline models represent the frozen production baseline. Their SHA256 checksums were verified against the historical Stage 5 freeze manifest:

| Model Artifact | File Path | Expected SHA256 | Observed SHA256 | Size (Bytes) | Verification Status |
|:---|:---|:---:|:---:|:---:|:---:|
| **Isolation Forest** | `stage_5_baseline_50k/models/isolation_forest.joblib` | `ef6532f362ed68f52a7918d8bbd1eb25af5a65e2f11b0558a0d36839d45d8a3b` | `ef6532f362ed68f52a7918d8bbd1eb25af5a65e2f11b0558a0d36839d45d8a3b` | 3,740,545 | **EXACT MATCH** |
| **PCA Model** | `stage_5_baseline_50k/models/pca_model.joblib` | `e39a300de460ec91104bae6f9a6512b3453f86b757568abe3cd93675365237ee` | `e39a300de460ec91104bae6f9a6512b3453f86b757568abe3cd93675365237ee` | 11,946 | **EXACT MATCH** |
| **PCA Scaler** | `stage_5_baseline_50k/models/pca_scaler.joblib` | `a84b0adec7fadb5cc4311373a08c176efa768aae76f82eec6f4d7a10855221b0` | `a84b0adec7fadb5cc4311373a08c176efa768aae76f82eec6f4d7a10855221b0` | 1,647 | **EXACT MATCH** |

---

## 3. Inventory & Cryptographic Audit of Stage 7.5 Model Artifacts

All Stage 7.5 candidate models stored in `experiments/stage_7_5/models/` were audited. The SHA256 checksums and file sizes were recorded in [experiments/stage_8/configs/model_hash_manifest.json](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_8/configs/model_hash_manifest.json):

| Experiment ID | Model Architecture | Saved Filename | SHA256 Checksum | Size (Bytes) |
|:---|:---|:---|:---:|:---:|
| **EXP-A** | Isolation Forest (45 feat) | `EXP-A_Track_1_iforest.joblib` | `30f336ba44b09c6e86f298ecb3de752d6a190273a54054727a94f8f314de4d0d` | 1,214,633 |
| **EXP-A** | PCA Detector (45 feat) | `EXP-A_Track_1_pca.joblib` | `de77fed1e7e612b9570545ea6c5679c544bf41ec155480bd661f0cde1d474a42` | 5,783 |
| **EXP-B** | Isolation Forest (AWID3) | `EXP-B_Track_1_iforest.joblib` | `567f338115bc2763000e9e86e279edfe79f4213c46e66abacf590504cb5ba38b` | 946,761 |
| **EXP-B** | PCA Detector (AWID3) | `EXP-B_Track_1_pca.joblib` | `32d60212b158cdfa1f5e61bc4d7d468b2a881bb73bc59c849c73be4d0c313629` | 12,495 |
| **EXP-C** | Naive Pooled IF | `EXP-C_Naive_Track_1_iforest.joblib` | `a21d814877fe762b9f32ad62e135d32a1c0402dc379d3da4da0b68871f9634a7` | 1,083,513 |
| **EXP-C** | Naive Pooled PCA | `EXP-C_Naive_Track_1_pca.joblib` | `9c84b03890bc77079c530628361c8710b5c6c10b879f641a9097a298f19a86d8` | 12,495 |
| **EXP-D** | Invariant IF (AWID2 Invar) | `EXP-D_Track_1_iforest.joblib` | `a714f1d987d58eae45d028853fa074d5ec7e2ad2078b3fa91ea858805f6e32b8` | 1,322,697 |
| **EXP-D** | Invariant PCA (AWID2 Invar) | `EXP-D_Track_1_pca.joblib` | `667c11222482336edf25f0f5b97346c2f86d9692a965a1b072edb307f506bc26` | 1,295 |
| **EXP-E** | Invariant IF (AWID3 Invar) | `EXP-E_Track_1_iforest.joblib` | `4c8dee93a5f81c957a50cc68b810984afc5db573779676210c0adbbe1e105a6d` | 751,753 |
| **EXP-E** | Invariant PCA (AWID3 Invar) | `EXP-E_Track_1_pca.joblib` | `2007ba7cc3cdd5d0fe3f32cd86632a964f6506df4d0e9d763fa1152884cfc2ef` | 1,607 |
| **EXP-F** | Harmonized IF (RobustScaler)| `EXP-F_Track_1_iforest.joblib` | `f576a0b0c8157493728c817b4a083ac76b45671c848df6999e834662a10d5cf1` | 1,107,273 |
| **EXP-F** | Harmonized PCA | `EXP-F_Track_1_pca.joblib` | `626cc9d1da7e2f59ccea187d18923d4bf6cda3fa709028973cbcc06b85bf221a` | 2,135 |

---

## 4. Preservation of Source Datasets and Evaluation Boundaries

1. **AWID2 Source Parquets:**
   - Standardized filtered dataset: `New dataset/processed/awid2_filtered/reduced_test/features.parquet` (31,435,224 bytes, 575,643 rows, 48 columns).
   - Raw physical dataset: `New dataset/processed/reduced_test/features.parquet` (23,749,343 bytes, 575,643 rows, 52 columns).
   - Attack ground-truth labels: `labels_atk.parquet` (5,717,553 bytes, 575,643 rows).
   - Binary ground-truth labels: `labels_cls.parquet` (5,716,150 bytes, 575,643 rows).
2. **AWID3 Source Parquets:**
   - 745 CSV/Parquet files across 13 attack directories (`data/processed/`) Dec 10–26, 2020.
3. **Immutability Contract:**
   - All tests in Stage 8 access these data files in strictly read-only mode (`pq.read_table()` / `pd.read_parquet()`).
   - No data generation or partition modifications are permitted.
