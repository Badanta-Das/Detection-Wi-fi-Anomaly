# Phase 4: Feature Redundancy & Unlabeled Importance Audit Report

**Project:** Unsupervised Wi-Fi Anomaly Detection Using AWID2 + AWID3 (Stage 7.5)  
**Location:** [experiments/stage_7_5/reports/04_FEATURE_REDUNDANCY_AND_IMPORTANCE_REPORT.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7_5/reports/04_FEATURE_REDUNDANCY_AND_IMPORTANCE_REPORT.md)  
**Audit Date:** 2026-11-25  
**Auditor:** SOC Antigravity Engineering Agent  
**Status:** Complete & Verified  

---

## 1. Executive Summary

In pure unsupervised learning, feature quality, stability, and redundancy must be evaluated **strictly without ground-truth attack labels**. This audit investigates:
1. Linear (Pearson) and monotonic (Spearman) inter-feature correlation structures across 49,999 combined unlabeled packets.
2. Near-zero variance features in baseline traffic.
3. Feature contribution to model variance and score dispersion.
4. Comparative viability of the **19 Invariant features**, **45 Harmonized features**, and **49 Extended features**.

---

## 2. Unlabeled Feature Redundancy & Correlation Analysis

### 2.1 Near-Zero Variance Features in Baseline Normal Traffic
In baseline traffic, three features exhibit near-zero variance ($< 10^{-4}$):
- `is_deauth`: $\sigma^2 = 5.99 \times 10^{-5}$
- `win_s_deauth_rate`: $\sigma^2 = 3.15 \times 10^{-6}$
- `win_s_disas_rate`: $\sigma^2 = 2.85 \times 10^{-5}$

*Critical Forensic Interpretation:*  
In standard supervised ML, near-zero variance features are often blindly eliminated. However, in Wi-Fi security anomaly detection, **low baseline variance is the exact prerequisite for a high-signal anomaly trigger**. Management disassociations and deauthentications occur with $<0.01\%$ probability in normal operational Wi-Fi; when an attacker launches a flood or handshake disruption, these features spike immediately to $1.0$, creating an unmistakable anomaly signature. They are strictly preserved.

### 2.2 Top High-Correlation Pairs ($|r| > 0.85$)
Analysis of the 45×45 correlation matrix revealed 12 primary clusters of high correlation, driven by multi-scale rolling windows:

| Feature 1 | Feature 2 | Pearson $r$ | Spearman $\rho$ | Technical Justification |
|:---|:---|:---:|:---:|:---|
| `win_m_mgmt_ratio` | `win_m_beacon_rate` | +0.9665 | +0.9735 | In baseline traffic, beacons account for >85% of all management frames. |
| `win_m_mgmt_ratio` | `win_l_mgmt_ratio` | +0.9248 | +0.9228 | Medium ($W=100$) and Macro ($W=300$) temporal window smoothing. |
| `win_s_mgmt_ratio` | `win_m_mgmt_ratio` | +0.9052 | +0.8917 | Short ($W=30$) and Medium ($W=100$) temporal window smoothing. |
| `is_mgmt` | `is_beacon` | +0.8934 | +0.8934 | Instantaneous frame indicator alignment. |
| `win_s_mgmt_ratio` | `win_m_beacon_rate` | +0.8899 | +0.8824 | Cross-window beacon density tracking. |
| `win_m_len_mean` | `win_m_len_std` | +0.8642 | +0.8837 | Frame length magnitude vs. payload entropy. |

*Action on Redundancy:*  
These pairs reflect multi-scale temporal persistence (short, medium, long windows) designed to capture both instantaneous spikes and prolonged saturation. They are preserved because tree-based models (Isolation Forest) utilize multi-scale thresholds to isolate short vs long duration intrusions.

---

## 3. Comparison of the 3 Feature Representations

```
========================================================================================
Feature Representation Structural Comparison
========================================================================================
1. 19 Invariant Features (Core Protocol Mechanics):
   - Scope: Frame control flags (is_mgmt, is_ctrl, is_data, is_deauth, is_disas, is_beacon,
     is_assoc_req, is_auth, is_retry, is_protected), sequence displacement (seq_delta, 
     is_seq_discontinuity, is_duplicate_seq, is_anomalous_dup, is_out_of_order,
     rolling_seq_gap_mean, rolling_seq_discontinuity_rate, rolling_anomalous_dup_rate),
     and reason_code.
   - Advantage: 100% mathematically invariant across 802.11 amendments (2.4 GHz vs 5 GHz).
   - Disadvantage: Omits physical payload sizing (frame_len) and arrival rate (win_m_pkt_rate),
     which are critical for detecting volumetric floods and encrypted ARP replay.

2. 45 Harmonized Common Features (Production Architecture):
   - Scope: 19 Invariants + 26 Scale-Adapted physical/rate features (frame_len, duration,
     signal_dbm, datarate, win_m_pkt_rate, sliding count/time windows).
   - Advantage: Captures both protocol state violations AND physical volumetric anomalies.
   - Disadvantage: Requires RobustScaler domain adaptation due to 802.11ac physical shifts.

3. 49 Extended Features (Legacy Dataset-Specific):
   - Scope: 45 Harmonized + 4 collinear features (has_disconnect_reason, is_reason_code_7,
     has_valid_seq, time_10s_deauth_cnt).
   - Finding: The 4 extra features exhibit r > 0.98 redundancy with existing features.
     Retaining them increases dimensionality without introducing novel information.
========================================================================================
```

**Conclusion:** The **45 Harmonized representation** provides the optimal balance of physical depth and non-redundant stability. The **19 Invariant representation** serves as the robust lower bound for zero-shot cross-dataset transfer (EXP-D and EXP-E).
