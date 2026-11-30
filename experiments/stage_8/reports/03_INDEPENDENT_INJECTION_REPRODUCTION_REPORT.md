# Phase 3: Independent Injection Reproduction Report

**Project:** Unsupervised Wi-Fi Anomaly Detection Using AWID2 + AWID3 (Stage 8)  
**Location:** [experiments/stage_8/reports/03_INDEPENDENT_INJECTION_REPRODUCTION_REPORT.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_8/reports/03_INDEPENDENT_INJECTION_REPRODUCTION_REPORT.md)  
**Audit Date:** 2026-11-25  
**Auditor:** SOC Antigravity Engineering Agent  
**Status:** **PASS — INDEPENDENTLY REPRODUCED ACROSS MULTIPLE SEEDS**

---

## 1. Executive Summary

Stage 8 conducted an independent, multi-seed empirical reproduction of the reported unsupervised injection attack detection capabilities:
1. **ARP Replay Reproduction:**
   - Saved Model Artifact (`EXP-D_Track_1_pca.joblib`): **Exactly reproduced 9,529 detections out of 13,644 records (69.84% recall)** at the calibrated $p_{99}$ cutoff of $54,354.8594$.
   - Stage 5 Baseline Comparison: Stage 5 Isolation Forest detected **0 out of 13,644 (0.00%)**, and Stage 5 PCA detected **12 out of 13,644 (0.09%)**. The reported breakthrough from $0.03\%$ to $69.84\%$ is **independently confirmed**.
   - Multi-Seed Re-training (5 Independent Seeds): Yielded a mean recall of **71.64%** ($\pm 1.19\%$, 95% CI: $[70.60\%, 72.68\%]$), proving that the detection mechanism is statistically robust and not an artifact of random sampling.
2. **Fragmentation Attack Scrutiny (167 Records):**
   - **Critical Audit Discovery:** The reported $91.62\%$ fragmentation recall was achieved by the **45-feature Deep Autoencoder**, NOT by Invariant PCA.
   - Under Invariant PCA, fragmentation recall is **0.00% (0 / 167)**.
   - Under the 45-feature Deep Autoencoder across 5 independent seeds, fragmentation recall is **87.43%** ($\pm 1.00\%$, range $86.23\%$ to $88.62\%$).
   - **Sample Size Warning:** With only 167 eligible records in the entire AWID2 test corpus, fragmentation conclusions are statistically sensitive to small perturbations.

---

## 2. Independent Reproduction: Saved Model Artifact Evaluation

Both the frozen Stage 5 baseline models and the Stage 7.5 candidate models were evaluated on the **exact same 13,644 ARP replay records** from `New dataset/processed/reduced_test`:

```
========================================================================================
ARP REPLAY INJECTION BENCHMARK (13,644 ELIGIBLE ATTACK RECORDS)
========================================================================================
Model Architecture            Feature Set     Threshold Type    Detected / Total   Recall
----------------------------------------------------------------------------------------
Stage 5 Isolation Forest      45 Standardized Train p99 (0.1312)       0 / 13,644   0.00%
Stage 5 PCA Reconstruction    45 Standardized Train p99 (0.8699)      12 / 13,644   0.09%
Stage 7.5 EXP-A IForest       45 Standardized Val p99 (0.5604)         4 / 13,644   0.03%
Stage 7.5 EXP-D IForest       19 Invariant    Val p99 (0.5542)         0 / 13,644   0.00%
Stage 7.5 EXP-D PCA (Saved)   19 Invariant    Val p99 (54354.9)    9,529 / 13,644  69.84%
========================================================================================
```

The exact match of **9,529 detections (69.84%)** confirms that the Stage 7.5 artifact is authentic, intact, and reproducible.

---

## 3. Five-Seed Stability Evaluation: Invariant PCA Detector

To rule out lucky initialization or sampling bias, the Invariant PCA detector was trained from scratch across **five distinct pseudo-random seeds** ($42, 101, 2024, 777, 9999$) on independent 40,000-sample training slices, calibrated on independent 10,000-sample normal validation slices, and evaluated on the full 575,643-record test partition:

| Random Seed | Selected Comps | Calibrated $p_{99}$ Cutoff | AWID2 Test ROC-AUC | ARP Detected / Total | ARP Recall | Normal FPR (Full Test) | Overall Precision |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **42** | 2 | 88,762.73 | 0.8237 | 9,640 / 13,644 | **70.65%** | 11.39% | 15.68% |
| **101** | 2 | 83,371.11 | 0.8238 | 9,965 / 13,644 | **73.04%** | 12.02% | 15.34% |
| **2024** | 2 | 82,089.48 | 0.8235 | 9,981 / 13,644 | **73.15%** | 12.14% | 15.26% |
| **777** | 2 | 87,233.56 | 0.8226 | 9,631 / 13,644 | **70.59%** | 11.37% | 15.69% |
| **9999** | 2 | 85,567.04 | 0.8219 | 9,658 / 13,644 | **70.79%** | 11.42% | 15.65% |

### Statistical Summary (ARP Replay Recall across 5 Seeds):
- **Mean Recall:** **71.64%**
- **Standard Deviation:** **1.19%**
- **Minimum Recall:** **70.59%**
- **Maximum Recall:** **73.15%**
- **95% Confidence Interval:** **[70.60%, 72.68%]**
- **ROC-AUC Stability:** $\text{ROC-AUC} = \mathbf{0.8231 \pm 0.0007}$

The narrow standard deviation ($1.19\%$) and confidence interval ($[70.60\%, 72.68\%]$) demonstrate that the injection detection mechanism is stable and reproducible across resampled datasets.

---

## 4. Fragmentation Attack Forensic Scrutiny (167 Records)

The reported detection of 153 out of 167 fragmentation records ($91.62\%$) was audited in detail:

### 1. Detector Sensitivity Breakdown:
- **EXP-D Invariant PCA:** **0 out of 167 (0.00%)**. Invariant PCA does not detect fragmentation because fragmented frames maintain valid sequence numbers from the transmitter stream.
- **EXP-A Isolation Forest:** **39 out of 167 (23.35%)**.
- **Deep Autoencoder (MLP 32-16-8-16-32 on 45 features):** **87.43% Mean Recall**.

### 2. Five-Seed Deep Autoencoder Reproduction:
| Random Seed | Architecture | Calibrated $p_{99}$ Cutoff | Frag Detected / Total | Frag Recall | Normal FPR |
|:---:|:---:|:---:|:---:|:---:|:---:|
| **42** | MLPRegressor | 90.46 | 144 / 167 | **86.23%** | 20.55% |
| **101** | MLPRegressor | 94.70 | 145 / 167 | **86.83%** | 20.31% |
| **2024** | MLPRegressor | 88.87 | 145 / 167 | **86.83%** | 20.88% |
| **777** | MLPRegressor | 76.21 | 148 / 167 | **88.62%** | 20.23% |
| **9999** | MLPRegressor | 71.91 | 148 / 167 | **88.62%** | 21.06% |

- **Mean Frag Recall:** **87.43%** ($\pm 1.00\%$)
- **Sample Sensitivity Assessment:** With only 167 records ($0.029\%$ of the test set), each detected frame shifts recall by $0.60\%$. While the autoencoder demonstrates genuine sensitivity to the physical anomalies of fragmentation (truncated payload lengths, anomalous frame flags), **this cannot be claimed as an invariant sequence capability**. Fragmentation detection is a physical/volumetric capability captured by Engine 1/Autoencoder, not Engine 2/Invariant PCA.

---

## 5. Physical Mechanism: Why Invariant PCA Detects ARP Replay

A feature-level attribution of the PCA reconstruction error during ARP replay revealed the exact mathematical mechanism:

| Feature Name | Mean Squared Reconstruction Error on ARP | Percentage of Total Score | Physical / Protocol Explanation |
|:---|:---:|:---:|:---|
| `rolling_seq_gap_mean` | **61,562.99** | **82.95%** | Replayed ARP frames disrupt the rolling mean sequence gap by injecting bursts of packets that shift the expected local sequence delta trajectory. |
| `win_m_len_std` | **12,646.84** | **17.04%** | Injected ARP frames are identical in size (98 bytes), causing local frame-length variance to collapse to zero while sequence deltas fluctuate. |
| All Other 21 Features | **3.01** | **< 0.01%** | Negligible contribution due to low component loadings. |

### Conclusion:
ARP replay is detected because replayed encrypted frames violate the **joint relationship between frame length variance and sequence gap dynamics**. The PCA subspace projects normal traffic along the expected sequence-length correlation; injected replays fall orthogonally off this subspace, generating large residuals ($> 54,000$).
