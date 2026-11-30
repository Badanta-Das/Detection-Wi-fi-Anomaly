# Stage 6 — AWID2 Replay Evaluation Report (Phase B)

**Evaluation Partition**: Authoritative AWID2 Reduced Test (`awid2_filtered/reduced_test`)  
**Total Records Evaluated**: 575,643  
**Normal Records**: 530,785 (92.21%)  
**Attack Records**: 44,858 (7.79%)  
**Excluded Unknown Records**: 0  
**Evaluation Mode**: Offline AWID2 Feature Replay (Strictly Unsupervised, Post-Hoc Label Evaluation)  

---

## 1. Executive Summary

Phase B validates the complete anomaly scoring and threshold decision pipeline using genuine prepared AWID2 feature records from the Reduced Test partition. 

The evaluation was conducted under strict leakage controls:
1. Feature vectors were extracted and scored without access to ground truth labels.
2. Predictions were determined using frozen Stage 5 training-derived thresholds (`train_p90`, `train_p95`, `train_p99`) and written to disk before labels were loaded.
3. Labels were loaded solely for post-hoc independent statistical evaluation.

---

## 2. Overall Performance Comparison

| Metric | Isolation Forest | PCA Reconstruction Error | Baseline Comparison |
| :--- | :---: | :---: | :--- |
| **ROC-AUC** | **0.6896** | **0.6045** | Isolation Forest provides higher overall discriminative ability across all thresholds. |
| **Average Precision (PR-AUC)** | **0.2403** | **0.2124** | Both models demonstrate precision decay due to substantial class imbalance (7.8% attack prevalence). |
| **Scoring Throughput** | **137,912.6 rec/s** | **881,214.4 rec/s** | PCA matrix reconstruction is ~8x faster than tree ensemble traversal. |
| **Scoring Latency (575k rows)** | **4.17s** | **0.65s** | Highly suitable for high-throughput batch and streaming replay. |

---

## 3. Performance at Frozen Stage 5 Thresholds

### Model A: Isolation Forest
- **Frozen Training Thresholds**:
  - `p90`: `0.088647`
  - `p95`: `0.098488`
  - `p99`: `0.117282`

| Operating Point | Threshold | Recall (TPR) | False Positive Rate | Precision | F1-Score | Total Flagged |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **p90 Threshold** | `0.0886` | 15.79% | 2.85% | 0.3188 | 0.2112 | 22,225 (3.86%) |
| **p95 Threshold** | `0.0985` | **13.60%** | **2.14%** | **0.3496** | **0.1959** | **17,453 (3.03%)** |
| **p99 Threshold** | `0.1173` | 12.01% | 1.25% | 0.4479 | 0.1894 | 12,030 (2.09%) |

- **Confusion Matrix at p95**:
  - True Positives (TP): `6,102`
  - False Positives (FP): `11,351`
  - True Negatives (TN): `519,434`
  - False Negatives (FN): `38,756`

---

### Model B: PCA Reconstruction Error
- **Frozen Training Thresholds**:
  - `p90`: `1.155709`
  - `p95`: `1.638549`
  - `p99`: `3.424424`

| Operating Point | Threshold | Recall (TPR) | False Positive Rate | Precision | F1-Score | Total Flagged |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **p90 Threshold** | `1.1557` | 15.95% | 2.27% | 0.3724 | 0.2233 | 19,214 (3.34%) |
| **p95 Threshold** | `1.6385` | **9.97%** | **1.34%** | **0.3866** | **0.1585** | **11,566 (2.01%)** |
| **p99 Threshold** | `3.4244` | 1.36% | 0.65% | 0.1500 | 0.0249 | 4,059 (0.71%) |

- **Confusion Matrix at p95**:
  - True Positives (TP): `4,471`
  - False Positives (FP): `7,095`
  - True Negatives (TN): `523,690`
  - False Negatives (FN): `40,387`

---

## 4. Attack-Specific Breakdown & Key Findings

### Detection Rate Across Major Categories (at p95 Threshold)

| Attack Category | Support Records | Isolation Forest Recall | PCA Reconstruction Recall | Performance Assessment |
| :--- | :---: | :---: | :---: | :--- |
| **Flooding** | 8,097 | **67.16%** | **13.76%** | **High Detection**: Massive burst volumetric changes in packet rate and deauth ratios trigger strong anomaly signals. |
| **Impersonation** | 20,079 | **3.05%** | **16.10%** | **Moderate Detection**: Beacon spoofing and sequence gap anomalies trigger moderate reconstruction errors. |
| **Injection** | 16,682 | **0.31%** | **0.74%** | **Extremely Weak Detection**: Injection frames blend almost indistinguishably into standard legitimate traffic features. |

---

## 5. Micro-Attack Subtype Breakdown

| Micro-Attack Subtype | Category | Support | IForest Recall (p95) | PCA Recall (p95) | Mean IForest Score | Mean PCA Score |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `amok` | Flooding | 477 | 100.00% | 97.90% | 0.1944 | 38.0000 |
| `arp` | Injection | 13,644 | 0.00% | 0.01% | -0.0854 | 0.0636 |
| `beacon` | Flooding | 599 | 35.23% | 11.52% | 0.0644 | 0.8658 |
| `cafe_latte` | Impersonation | 379 | 14.25% | 12.40% | 0.0697 | 0.6513 |
| `chop_chop` | Injection | 2,871 | 0.00% | 0.07% | -0.0109 | 0.1239 |
| `cts` | Flooding | 1,759 | 0.00% | 0.00% | -0.1051 | 0.1312 |
| `deauthentication` | Flooding | 4,445 | 99.64% | 1.19% | 0.1530 | 0.8960 |
| `disassociation` | Flooding | 84 | 89.29% | 98.81% | 0.1420 | 53.2052 |
| `evil_twin` | Impersonation | 611 | 19.64% | 9.49% | 0.0681 | 0.7617 |
| `fragmentation` | Injection | 167 | 30.54% | 72.46% | 0.0807 | 2.2315 |
| `hirte` | Impersonation | 19,089 | 2.30% | 16.39% | 0.0499 | 1.0749 |
| `power_saving` | Flooding | 165 | 78.79% | 46.06% | 0.1330 | 1.4828 |
| `probe_request` | Flooding | 369 | 31.44% | 99.19% | 0.0952 | 2.9027 |
| `rts` | Flooding | 199 | 0.00% | 0.00% | -0.0388 | 0.1335 |

---

## 6. Generated Visualization Artifacts

The following high-resolution PNG charts were generated and preserved under `experiments/stage_6/plots/`:
- `phase_b_roc_curves.png`: Comparative ROC curves with operating point markers.
- `phase_b_pr_curves.png`: Precision-Recall curves illustrating precision drop-off.
- `phase_b_confusion_matrices.png`: Side-by-side confusion matrices at the p95 operating threshold.
- `phase_b_attack_category_recall.png`: Bar chart contrasting recall on Flooding, Impersonation, and Injection.
- `phase_b_normal_vs_attack.png`: Comparative density histograms of Normal vs. Attack anomaly scores.
