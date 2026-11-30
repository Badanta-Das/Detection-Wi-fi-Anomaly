# Stage 6 — Attack-Specific Model Performance Analysis Report (Phase F)

**Dataset Partition**: Authoritative AWID2 Reduced Test (`awid2_filtered/reduced_test`)  
**Total Evaluation Records**: 575,643  
**Major Attack Categories Evaluated**: Flooding, Impersonation, Injection  
**Operating Threshold**: Stage 5 Frozen Training p95 (`IForest: 0.0985`, `PCA: 1.6385`)  

---

## 1. Executive Summary

This investigation analyzes model detection efficacy across distinct Wi-Fi threat categories. While the baseline unsupervised models demonstrate **high sensitivity to Flooding attacks (67.16% IForest recall)** and **moderate sensitivity to Impersonation (16.10% PCA recall)**, they exhibit an acute vulnerability: **near-complete failure on Injection attacks (0.31% IForest recall, 0.74% PCA recall)**.

This failure is not merely an algorithmic hyperparameter limitation. It stems fundamentally from **feature representation blindness**, where injected encrypted frames are structurally and numerically indistinguishable from legitimate network traffic in the 45-feature schema.

---

## 2. Granular Performance Across Threat Categories

| Threat Category | Record Count | Prevalence | Isolation Forest Recall (p95) | PCA Reconstruction Recall (p95) | Mean IForest Score | Mean PCA Score | Detection Efficacy |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Flooding** | 8,097 | 1.407% | **67.16%** | **13.76%** | `0.0850` | `3.5408` | **HIGH**: Volumetric bursts trigger high sliding-window ratios. |
| **Impersonation** | 20,079 | 3.488% | **3.05%** | **16.10%** | `0.0508` | `1.0574` | **MODERATE**: Rogue AP beacons and sequence gaps trigger PCA errors. |
| **Injection** | 16,682 | 2.898% | **0.31%** | **0.74%** | `-0.0709` | `0.0957` | **CRITICALLY WEAK**: Camouflaged as standard protected data frames. |
| **Normal** (Baseline) | 530,785 | 92.207% | 2.14% (FPR) | 1.34% (FPR) | `-0.0451` | `0.4935` | **CALIBRATED**: False positive rate closely matches expected alpha. |

---

## 3. Label-Independent Feature Quality Audit

Inspection of the 45-feature representation revealed significant structural skew:
1. **Zero-Inflation**: **8 out of 45 features (37.8%)** contain zero values in $\ge 95\%$ of all evaluation records. Specifically:
   - `is_deauth, is_disas, is_assoc_req, is_auth, is_anomalous_dup, is_out_of_order, win_s_deauth_rate, win_s_disas_rate...`
   This zero-inflation concentrates variance into a narrow subset of management frame indicators.
2. **Collinearity and Redundancy**: **8 feature pairs** exhibit Spearman rank correlations $|ho| \ge 0.85$. Windowed features (`time_1s_mgmt_cnt` vs `time_5s_mgmt_cnt`) provide overlapping volumetric signals rather than independent orthogonal dimensions.
3. **Absence of Payload & Cryptographic Features**: The 45 features contain no byte-level payload entropy, no TCP/IP protocol flags, and no cryptographic handshake timing metrics.
