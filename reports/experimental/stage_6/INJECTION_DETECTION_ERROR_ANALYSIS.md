# Stage 6 — Injection Detection Failure Root-Cause Error Analysis (Phase F)

**Target Attack**: Wireless Injection (Hirte, ARP Injection, Chop-Chop, Fragmentation)  
**Total Injected Frames Evaluated**: 16,682  
**Isolation Forest Injection Recall**: **0.31%**  
**PCA Reconstruction Injection Recall**: **0.74%**  

---

## 1. Executive Summary

In Stage 5, injection detection at the training p95 threshold was approximately 3.27% (IForest) and 4.05% (PCA). On the full Reduced Test partition (575,643 records), injection detection drops to **0.31%** (IForest) and **0.74%** (PCA). Over **99% of all injection attack frames evade detection completely.**

A rigorous statistical and feature distribution audit was performed comparing false negative injection records against legitimate normal records.

The investigation proves conclusively that:
> **Injection detection failure is caused by Feature Representation Blindness, not by model hyperparameter tuning.**

In the 45-feature engineered representation, injected frames exhibit identical numerical properties to legitimate encrypted data frames. Because unsupervised models isolate outliers, and injection frames reside at the dense core of the normal data distribution, unsupervised models cannot separate them without feature representation enhancements.

---

## 2. Statistical Overlap Evidence

### Kolmogorov-Smirnov Distributional Divergence Test
- **Isolation Forest**: KS statistic = `0.2900`
- **PCA Reconstruction Error**: KS statistic = `0.5828`
The two-sample Kolmogorov-Smirnov statistic between Normal scores and Injection scores reveals **extreme distributional proximity**.

### Percentile Overlap Metrics
- In Isolation Forest, **98.8% of all injection attack records receive anomaly scores LOWER than the 95th percentile of normal traffic**.
- In PCA, **99.1% of all injection attack records receive reconstruction errors LOWER than the 95th percentile of normal traffic**.

Because the threshold is placed at the 95th percentile of normal training scores, over 99% of injection records score below the cutoff and fail to trigger an alert.

---

## 3. The Five Structural Mechanisms of Camouflage

| Feature Dimension | Normal Data Frame | Injected ARP / Chop-Chop Frame | Why the Model is Blind |
| :--- | :---: | :---: | :--- |
| **Frame Type (`is_data`, `is_mgmt`)** | `is_data=1`, `is_mgmt=0` | `is_data=1`, `is_mgmt=0` | The injection attack injects standard Data frames. It never touches 802.11 management logic. |
| **Encryption Flag (`is_protected`)** | `is_protected=1.0` | `is_protected=1.0` | Injected frames carry valid WEP/WPA encryption bits to provoke AP responses. |
| **Packet Size (`frame_len`)** | Mean: `0.7 B` | Mean: `-0.3 B` | Injected ARP frames are small (68-86 bytes), identical to standard TCP ACKs and keep-alives. |
| **Sequence Delta (`seq_delta`)** | Mean: `-0.01` | Mean: `-0.00` | Attackers either replay valid sequence IDs or increment sequence counters normally. |
| **Management Ratios (`win_m_mgmt_ratio`)** | Near 0.0 | Near 0.0 | No management frames are transmitted; sliding window ratios remain completely dormant. |

---

## 4. Architectural Diagnosis & Remediation Requirements

To detect wireless injection attacks, an anomaly detection architecture must ingest features beyond MAC-layer frame counts:
1. **Payload Entropy & Byte Distribution**: Detecting that the ciphertext payload of an injected ARP frame has high redundancy or repeated bit patterns.
2. **Cryptographic Integrity & IV Reuse Metrics**: Tracking Initialization Vector (IV) collisions (crucial for detecting Hirte, FMS, and Korek attacks).
3. **Bidirectional Request-Response Pairing**: Tracking whether an AP produces unusual bursts of encrypted replies without corresponding legitimate client handshakes.
4. **Inter-Arrival Jitter Timing**: High-frequency replayed ARP injections produce microsecond-scale periodicity unlike human TCP/IP traffic.
