# Stage 6 — Baseline Freeze & Verification Report (Phase A)

**Execution Timestamp**: 2026-11-25 13:35:05  
**Baseline Artifact Status**: **FROZEN & IMMUTABLE (ALL CHECKS PASSED)**  

---

## 1. Objective
Establish an unalterable cryptographic and numerical baseline for Stage 6 before running any replay, live capture, simulation, or candidate model experiments.

---

## 2. Cryptographic Hash & File Integrity Verification

All three authoritative Stage 5 baseline artifacts were validated against their known SHA-256 checksums:

| Artifact Name | Absolute File Path | Size (Bytes) | SHA-256 Hash | Integrity |
| :--- | :--- | :--- | :--- | :---: |
| `isolation_forest.joblib` | `D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k\models\isolation_forest.joblib` | 3,740,545 | `ef6532f362ed68f52a7918d8bbd1eb25af5a65e2f11b0558a0d36839d45d8a3b` | **VERIFIED** |
| `pca_model.joblib` | `D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k\models\pca_model.joblib` | 11,946 | `e39a300de460ec91104bae6f9a6512b3453f86b757568abe3cd93675365237ee` | **VERIFIED** |
| `pca_scaler.joblib` | `D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k\models\pca_scaler.joblib` | 1,647 | `a84b0adec7fadb5cc4311373a08c176efa768aae76f82eec6f4d7a10855221b0` | **VERIFIED** |

---

## 3. Specification & Hyperparameter Inspection

### Model A: Isolation Forest
- **Class**: `src.pipeline.awid2_pipeline.stage_5_models.AWID2IsolationForest`
- **Estimators (`n_estimators`)**: 200
- **Subsample Size (`max_samples`)**: 1,024
- **Contamination**: `'auto'`
- **Random Seed**: 42
- **Training Anomaly Thresholds**:
  - `default_zero`: 0.000000
  - `train_p90`: -0.036822
  - `train_p95`: 0.006590
  - `train_p99`: 0.131194

### Model B: PCA Reconstruction Detector
- **Class**: `src.pipeline.awid2_pipeline.stage_5_models.AWID2PCAReconstructionDetector`
- **Variance Threshold Criterion**: `cumulative_variance >= 0.90`
- **Selected Principal Components**: 20 components
- **True Cumulative Explained Variance**: **90.4314%** (0.904314)
- **Pre-Transformation Scaler**: Frozen `StandardScaler` (fitted solely on 50k unsupervised baseline)
- **Training Anomaly Thresholds**:
  - `train_p90`: 0.184105
  - `train_p95`: 0.316364
  - `train_p99`: 0.869871

---

## 4. Feature Schema Invariance
The exact 45-feature schema from `training_configuration.json` was compared element-by-element with the Stage 6 schema.
- Total features: **45**
- Sequence and nomenclature match: **100.0% Exact Identity**
- Metadata columns excluded from model inputs: `['row_id', 'session_id', 'timestamp']`

---

## 5. Numerical Parity Audit
Inference was executed on 100 deterministic evaluation vectors from `awid2_filtered/reduced_test/features.parquet`:
- **Isolation Forest Max Score Discrepancy**: `0.00e+00` (Exact zero)
- **PCA Reconstruction Error Max Discrepancy**: `1.32e-07` (Within floating point tolerance `1e-5`)
- **Baseline Invariance Verdict**: **PASSED — Stage 6 inference produces identical outputs to frozen Stage 5 models.**
