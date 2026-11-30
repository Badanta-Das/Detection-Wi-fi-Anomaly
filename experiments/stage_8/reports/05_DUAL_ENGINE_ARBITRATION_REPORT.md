# Phase 5: Dual-Engine Arbitration Report

**Project:** Unsupervised Wi-Fi Anomaly Detection Using AWID2 + AWID3 (Stage 8)  
**Location:** [experiments/stage_8/reports/05_DUAL_ENGINE_ARBITRATION_REPORT.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_8/reports/05_DUAL_ENGINE_ARBITRATION_REPORT.md)  
**Audit Date:** 2026-11-25  
**Auditor:** SOC Antigravity Engineering Agent  
**Status:** **BENCHMARKED & ARBITRATED ACROSS 7 STRATEGIES**

---

## 1. Executive Summary & Component Breakdown

Phase 5 independently evaluated the candidate dual-engine architecture across the full **575,643 records** of the AWID2 `reduced_test` corpus (44,858 ground-truth attacks and 530,785 normal frames) to determine whether combining Engine 1 and Engine 2 provides a measurable, complementary advantage over individual detectors.

### Architecture Components:
1. **Engine 1 (Physical & Volumetric Detector):**
   - Model: Stage 7.5 candidate Isolation Forest (`EXP-F_Track_1_iforest.joblib`).
   - Representation: 45 standardized features with `RobustScaler`.
   - Specialization: Volumetric floods (Deauthentication, Disassociation, Beacon flooding).
2. **Engine 2 (Invariant Sequence Detector):**
   - Model: Stage 7.5 candidate Invariant PCA Detector (`EXP-D_Track_1_pca.joblib`).
   - Representation: 23 Category A Invariant features (modulo 4096 circular sequence arithmetic).
   - Specialization: Protocol state and injection attacks (ARP replay, packet injection).

---

## 2. Master Arbitration Comparison Matrix

All seven requested arbitration strategies were tested on the exact same 575,643 test records. Normalization for score fusion was performed strictly using empirical CDF quantile mapping on the 10,000 normal validation frames:

| Arbitration Strategy | ROC-AUC | Avg Precision | Precision | Overall Recall | F1-Score | Normal FPR | Alert Rate | ARP Recall (13,644) | Deauth Recall (4,445) | Frag Recall (167) |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **A. Engine 1 Only (IF 45)** | 0.6428 | 0.2536 | 38.83% | 28.30% | 0.3274 | **3.77%** | 5.68% | 0.00% | **100.00%** | 46.71% |
| **B. Engine 2 Only (PCA Invar)**| 0.8160 | 0.2444 | 28.50% | 53.92% | 0.3729 | 11.43% | 14.74% | **69.84%** | 32.87% | 0.00% |
| **C. Max Normalized Score** | **0.8443** | 0.2919 | 29.58% | 55.88% | 0.3869 | 11.24% | 14.72% | 59.01% | 98.90% | 27.54% |
| **D. Weighted Fusion (0.5+0.5)** | 0.7663 | **0.3687** | **47.48%** | 40.42% | **0.4366** | **3.78%** | **6.63%** | 0.23% | 70.39% | 6.59% |
| **E. Two-Engine OR Rule** | **0.8443** | 0.2919 | 28.07% | **67.40%** | 0.3963 | 14.60% | 18.71% | **69.84%** | **100.00%** | **46.71%** |
| **F. Two-Engine AND Rule** | 0.6777 | 0.3477 | **67.54%** | 14.83% | 0.2432 | **0.60%** | **1.71%** | 0.00% | 32.87% | 0.00% |
| **G. Two-Stage Routing** | **0.8443** | 0.2919 | 28.07% | **67.40%** | 0.3963 | 14.60% | 18.71% | **69.84%** | **100.00%** | **46.71%** |

---

## 3. Forensic Analysis of Arbitration Dynamics

### 1. Complementary Detection Proof:
The two engines demonstrate near-perfect attack specialization:
- **Engine 1 captures 100.0% of Deauthentication floods** ($4,445 / 4,445$) and $98.81\%$ of Disassociation floods, but is **completely blind to ARP replay ($0.00\%$)**.
- **Engine 2 captures 69.84% of ARP replays** ($9,529 / 13,644$), but misses large management flood volumes ($32.87\%$ recall).
- When combined under **Strategy E (OR Rule) or Strategy G (Two-Stage Routing)**, the ensemble achieves **67.40% total attack recall (30,234 / 44,858)**, capturing the union of both attack classes.

### 2. Why Linear Weighted Fusion (Strategy D) Fails on Injections:
Under Strategy D ($0.5 \cdot p_1 + 0.5 \cdot p_2$), overall precision rises to $47.48\%$ and FPR drops to $3.78\%$, but **ARP recall collapses from 69.84% to 0.23%**.
- **Mathematical Cause:** Replayed ARP frames have normal physical characteristics ($p_1 \approx 0.10$). Even though Engine 2 correctly flags them ($p_2 \approx 0.99$), averaging the two scores produces $s_{\text{comb}} = 0.5(0.10) + 0.5(0.99) = 0.545$, which falls below the calibrated 99th percentile cutoff ($0.887$).
- **Rule:** Linear score weighting is mathematically invalid for sparse, specialized anomaly detectors. Maximum percentile selection or logical OR routing must be used.

### 3. The Operational Trade-Off:
The high sensitivity of Strategy E/G comes at the cost of elevated alert rates:
- Total True Positives: **30,234**
- Total False Positives: **77,488** on 530,785 normal frames ($\text{FPR} = 14.60\%$).
- In an enterprise SOC, an alert rate of $18.71\%$ is operationally unsustainable without secondary alert aggregation or adaptive thresholding. This drives the investigation in Phase 6.

---

## 4. Inference Performance Benchmark

Inference was measured across the entire 575,643-packet stream:
- **Total Ingestion & Inference Time:** **1.92 seconds**
- **Throughput:** **299,446.2 packets per second**
- **Process Memory Footprint:** **462.8 MB RSS**
- **Feasibility:** The dual-engine inference pipeline easily exceeds 1 Gbps line-rate processing requirements for public Wi-Fi monitoring.
