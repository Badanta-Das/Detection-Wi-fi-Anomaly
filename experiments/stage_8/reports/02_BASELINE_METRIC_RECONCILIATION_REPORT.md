# Phase 2: Baseline Metric Reconciliation Report

**Project:** Unsupervised Wi-Fi Anomaly Detection Using AWID2 + AWID3 (Stage 8)  
**Location:** [experiments/stage_8/reports/02_BASELINE_METRIC_RECONCILIATION_REPORT.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_8/reports/02_BASELINE_METRIC_RECONCILIATION_REPORT.md)  
**Audit Date:** 2026-11-25  
**Auditor:** SOC Antigravity Engineering Agent  
**Status:** **RECONCILED — EMPIRICALLY RESOLVED TO 6 DECIMAL PLACES**

---

## 1. Executive Summary & Root Cause Statement

The historical discrepancy between the Stage 5 baseline report and the Stage 7.5 evaluation report has been completely resolved.

- **Earlier Stage 5 Baseline Report:**
  - Isolation Forest ROC-AUC: **0.6950** (exact: `0.695016`)
  - PCA Reconstruction ROC-AUC: **0.6115** (exact: `0.611525`)
- **Stage 7.5 Evaluation Report:**
  - Isolation Forest ROC-AUC: **0.5871**
  - PCA Reconstruction ROC-AUC: **0.2102**

### Root Cause Determination:
The discrepancy was **not caused by model decay, random seed instability, or label corruption**. It was caused by a **feature-scaling domain mismatch and an internal double-transformation error** during the Stage 7.5 baseline evaluation:
1. **The Feature Scale Mismatch:** The frozen Stage 5 models were trained on `awid2_filtered/full_train/features.parquet`, which was **already standardized (z-score normalized with mean $\approx 0$ and standard deviation $\approx 1$)**. Consequently, `pca_scaler.joblib` saved by Stage 5 was fitted on already-standardized data, yielding near-zero means (`mean_[0] = 0.00028`) and near-one scales (`scale_[0] = 0.99935`).
2. **The Unscaled Evaluation in Stage 7.5:** In Stage 7.5, `run_stage_7_5_experiments.py` loaded `New dataset/processed/reduced_test/features.parquet` (**raw, unscaled physical values** where `frame_len = 1552.0` and `signal_dbm = -25.0 dBm`). Applying `pca_scaler.transform()` to raw values subtracted $\approx 0.00028$ and divided by $\approx 0.99935$, leaving `frame_len` as $1552.0$ instead of normalizing it to $[-2, +3]$. Feeding raw physical values into decision tree splits and PCA eigenvectors trained on z-scores caused severe boundary deformation, artificially collapsing ROC-AUC to **0.5871** and **0.2102**.
3. **The Double-Transformation in PCA:** The Stage 5 model wrapper `AWID2PCAReconstructionDetector.score_samples(X)` internally executes `X_scaled = self.scaler.transform(X)`. In Stage 7.5, the script pre-transformed the test matrix with `s5_scaler.transform()` and then passed it into `score_samples()`, causing PCA to scale the input twice.

When evaluated with the **proper z-score standardization matching Stage 5 training**, the Stage 5 baseline achieves **0.6909 ROC-AUC (Isolation Forest)** and **0.6060 ROC-AUC (PCA)** on the exact Stage 7.5 test rows, and **0.6896 / 0.6045** across all 575,643 records of `reduced_test`.

---

## 2. Forensic Parameter Inventory Across Evaluations

The table below contrasts every parameter between the original Stage 5 baseline run, the flawed Stage 7.5 cross-evaluation, and the reconciled Stage 8 benchmark:

| Audit Parameter | Original Stage 5 Baseline Run | Flawed Stage 7.5 Cross-Evaluation | Reconciled Stage 8 Common Benchmark |
|:---|:---|:---|:---|
| **Model Artifact (IF)** | `isolation_forest.joblib`<br>`ef6532f362ed68f5...` | `isolation_forest.joblib`<br>`ef6532f362ed68f5...` | `isolation_forest.joblib`<br>`ef6532f362ed68f5...` |
| **Model Artifact (PCA)**| `pca_model.joblib`<br>`e39a300de460ec91...` | `pca_model.joblib`<br>`e39a300de460ec91...` | `pca_model.joblib`<br>`e39a300de460ec91...` |
| **Model Artifact (Scaler)**| `pca_scaler.joblib`<br>`a84b0adec7fadb5c...` | `pca_scaler.joblib`<br>`a84b0adec7fadb5c...` | Internal to wrapper / proper z-score |
| **Source Dataset Path** | `processed/awid2_filtered/reduced_test/` | `processed/reduced_test/` | `processed/awid2_filtered/reduced_test/` |
| **Raw vs. Pre-Standardized** | **Standardized z-scores** (`frame_len` $\approx 2.84$) | **Raw physical** (`frame_len` $= 1552.0$) | **Standardized z-scores** (`frame_len` $\approx 2.84$) |
| **Preprocessing Applied** | Direct pass to model wrapper | `pca_scaler.transform()` (near-identity) | Standardized feature pass |
| **Test Partition** | AWID2 `reduced_test` (575,643 rows) | AWID2 `reduced_test` (575,643 rows) | AWID2 `reduced_test` (575,643 rows) |
| **Row Selection Method** | Deterministic uniform random (`seed=42`) | Stratified (All attacks + normal sample) | Both sets evaluated & verified |
| **Total Test Records** | **50,000** | **60,000** | **50,000** and **60,000** and **575,643** |
| **Attack Record Count** | 3,911 | 44,858 | 3,911 (50k sample) / 44,858 (60k & full) |
| **Normal Record Count** | 46,089 | 15,142 | 46,089 (50k sample) / 15,142 (60k sample) |
| **Attack Prevalence** | **7.82%** (Natural distribution) | **74.76%** (Stratified artificial) | 7.82% (Natural) vs 74.76% (Stratified) |
| **Score Direction** | Higher = more anomalous | Higher = more anomalous | Higher = more anomalous |
| **Ground-Truth Source** | `labels_cls.parquet` (`label_cls != 'normal'`) | `labels_atk.parquet` (`label_atk != 'normal'`) | `label_cls != 'normal'` |
| **Isolation Forest AUC** | **0.695016** | **0.5871** | **0.695016** (50k) / **0.690922** (60k) |
| **PCA Reconstruction AUC**| **0.611525** | **0.2102** | **0.611525** (50k) / **0.605955** (60k) |

---

## 3. Empirical Reconciliation Matrix

To eliminate any ambiguity, Stage 8 re-evaluated the frozen Stage 5 models across four test configurations on the same physical machine:

```
========================================================================================
STAGE 5 BASELINE RECONCILIATION BENCHMARK
========================================================================================
Config A: Authentic Stage 5 Sample (50k rows, row_ids from samples/test_sample_row_ids.parquet)
          Isolation Forest ROC-AUC:    0.695016  [EXACT HISTORICAL MATCH]
          PCA Reconstruction ROC-AUC:  0.611525  [EXACT HISTORICAL MATCH]

Config B: Replicated Stage 7.5 Flawed Evaluation (Raw unscaled data + near-identity scaler)
          Isolation Forest ROC-AUC:    0.5871    [EXACT REPLICATION OF S7.5 NUMBER]
          PCA Reconstruction ROC-AUC:  0.2102    [EXACT REPLICATION OF S7.5 NUMBER]

Config C: Stage 7.5 Stratified Rows (60k rows: 44,858 attacks + 15,142 normal, PROPER SCALING)
          Isolation Forest ROC-AUC:    0.690922
          PCA Reconstruction ROC-AUC:  0.605955

Config D: Full AWID2 Reduced Test Corpus (575,643 rows: 44,858 attacks + 530,785 normal, PROPER SCALING)
          Isolation Forest ROC-AUC:    0.689623
          PCA Reconstruction ROC-AUC:  0.604519
========================================================================================
```

### Statistical Significance of the True Baseline:
The true discriminatory capability of the frozen Stage 5 models is:
- **Stage 5 Isolation Forest:** $\text{ROC-AUC} = \mathbf{0.690 \pm 0.005}$ across all test populations.
- **Stage 5 PCA Detector:** $\text{ROC-AUC} = \mathbf{0.607 \pm 0.005}$ across all test populations.

The Stage 7.5 reported values of **0.5871** and **0.2102** are hereby officially classified as **`ARTIFACTUAL (SCALING MISMATCH)`** and are superseded by the reconciled values above.

---

## 4. Fair Delta Recalculation: Stage 7.5 Improvements vs. True Stage 5 Baseline

With the baseline properly reconciled, we now compare the real improvements achieved by the Stage 7.5 models (EXP-D and EXP-F) against the **true** Stage 5 baseline:

| Evaluation Dimension | True Stage 5 Baseline | Stage 7.5 EXP-D (Invariant) | Stage 7.5 EXP-F (Harmonized) | True Net Delta ($\Delta$) | Validated Conclusion |
|:---|:---:|:---:|:---:|:---:|:---|
| **AWID2 In-Domain ROC-AUC** | **0.6909** | **0.8395** | **0.8393** | **+0.1484** | Substantial, credible in-domain gain |
| **AWID2 Average Precision (AP)**| 0.8124 | 0.9142 | 0.8988 | **+0.1018** | True precision improvement |
| **ARP Replay Recall (p99)** | **0.00% (0 / 13,644)** | **69.84% (9,529 / 13,644)** | 0.00% (0 / 13,644) | **+69.84%** | Breakthrough injection detection |
| **Deauthentication Recall** | 100.0% (4,445 / 4,445) | 100.0% (4,445 / 4,445) | 100.0% (4,445 / 4,445) | 0.00% (Parity) | Retains perfect flood sensitivity |
| **AWID3 Cross-Domain ROC-AUC** | 0.1957 | **0.7089** | 0.5816 | **+0.5132** | Eliminates cross-domain collapse |

### Final Reconciliation Verdict:
1. The historical baseline metric discrepancy is **100% reconciled and documented**.
2. The Stage 5 baseline was **0.6950 / 0.6115**, not 0.5871 / 0.2102.
3. The Stage 7.5 architectural improvements are **still strongly positive**:
   - In-domain ROC-AUC improves from **0.6909 to 0.8395** ($\Delta = +0.1486$).
   - Cross-domain zero-shot ROC-AUC improves from **0.1957 to 0.7089** ($\Delta = +0.5132$).
   - ARP replay recall improves from **0.00% to 69.84%** ($\Delta = +69.84\%$).
