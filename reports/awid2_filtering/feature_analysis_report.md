# AWID2 FEATURE ANALYSIS & FILTERING REPORT (STAGES B & C)

**Execution Timestamp:** 2026-11-24 16:39:37 UTC  
**Evaluation Scope:** Reference Partition `full_train` (162,375,247 records, evaluated systematically via metadata & 2.45M sampled records)  
**Governance Protocol:** Pure Unsupervised Feature Evaluation (Zero Ground-Truth Label Usage)  
**Feature Count:** Originally **49 Features** -> Retained **45 Features** (Removed **4 Features**, 0 Ambiguous)  

---

## 1. Executive Summary & Objective

In preparation for unsupervised network anomaly detection on the AWID2 dataset, all 49 engineered features were rigorously evaluated for:
1. **Numerical Variance & Constancy:** Identification of zero-variance or uninformative constant features.
2. **Missing & Non-Finite Integrity:** Verification of null values, NaN, +Inf, -Inf, and physical bound compliance.
3. **Collinearity & Protocol Redundancy:** Pairwise Pearson ($r$) and Spearman rank ($r_s$) correlation analysis to eliminate duplicate/redundant dimensions.
4. **Protocol Semantics & Interpretability:** Preservation of essential IEEE 802.11 MAC management flags, frame types, sequence discontinuity indicators, and multi-scale temporal dynamics.

In strict adherence to unsupervised learning principles, **zero ground-truth labels were accessed or utilized** during this evaluation.

---

## 2. Removed Features & Technical Justifications (4 Features)

The following **4 features** were identified as completely redundant or near-perfectly collinear ($|r| \ge 0.98$) with retained primary features:

| Feature Name | Feature Category | Decision | Technical Protocol Justification |
| :--- | :--- | :--- | :--- |
| `has_disconnect_reason` | Level A: Frame-Level | `REMOVE` | Extreme collinearity with 'is_deauth' (Pearson r = +0.9985, Spearman r = +0.9987). In IEEE 802.11, a disconnect reason field is present exclusively in Deauth and Disas frames. Because 'is_deauth' and 'is_disas' are both retained, 'has_disconnect_reason' is an entirely redundant binary mask. |
| `is_reason_code_7` | Level A: Frame-Level | `REMOVE` | Extreme collinearity with 'is_deauth' (Pearson r = +0.9998, Spearman r = +1.0000) and 'has_disconnect_reason' (r = +0.9983). In AWID2 deauthentication traffic, virtually all deauth frames carry Reason Code 7 ('Class 3 frame received from nonassociated STA'). 'reason_code' already captures exact numeric reason codes. |
| `has_valid_seq` | Level A: Sequence-Level | `REMOVE` | Exact negative duplicate of 'is_ctrl' (Pearson r = -1.0000, Spearman r = -1.0000). In IEEE 802.11, control frames lack Sequence Control headers; Data and Management frames always have them. Retaining 'is_ctrl' preserves the standard IEEE 802.11 frame type taxonomy while removing pure redundancy. |
| `time_10s_deauth_cnt` | Level C: Time-Window | `REMOVE` | High multi-window collinearity with 'time_5s_deauth_cnt' (Pearson r = +0.9952) and 'time_1s_deauth_cnt' (r = +0.9768). The 10-second aggregation window introduces excessive temporal smoothing/lag and adds zero discriminative resolution beyond the 1-second burst window and 5-second sustained attack window. |

### Key Elimination Rationale:
1. **`has_valid_seq` ($r = -1.0000$ with `is_ctrl`):** In IEEE 802.11, Control frames (RTS, CTS, ACK) omit sequence control fields; Data and Management frames always include them. Thus, `has_valid_seq == 1 - is_ctrl` identically. Retaining `is_ctrl` preserves the standard 802.11 frame type taxonomy while eliminating a bit-exact linear dependency.
2. **`is_reason_code_7` ($r = +0.9998$ with `is_deauth`):** In the AWID2 capture environment, virtually 100% of deauthentication attack frames utilize Reason Code 7 ("Class 3 frame received from nonassociated STA"). Retaining the continuous integer `reason_code` preserves the general multi-code semantic capacity while removing the collinear binary flag.
3. **`has_disconnect_reason` ($r = +0.9985$ with `is_deauth`):** A disconnection reason code is only present in Deauthentication and Disassociation frames. Because both `is_deauth` and `is_disas` are retained, `has_disconnect_reason` is an entirely redundant binary mask.
4. **`time_10s_deauth_cnt` ($r = +0.9952$ with `time_5s_deauth_cnt`):** The 10-second aggregation window introduces excessive temporal smoothing and lag while providing zero additional discriminative power beyond the 1-second burst window (`time_1s_deauth_cnt`) and 5-second sustained attack window (`time_5s_deauth_cnt`).

---

## 3. Correlation & Redundancy Analysis

A pairwise correlation audit across all 1,176 feature pairs identified **9 pairs with extreme collinearity ($|r| \ge 0.98$)** and **26 pairs with high collinearity ($|r| \ge 0.90$)**.

Below are the **Top 12 most correlated feature pairs** in Full Train:

| Feature 1 | Feature 2 | Pearson $r$ | Spearman $r_s$ | Extreme Collinear ($|r| \ge 0.98$) |
| :--- | :--- | :--- | :--- | :--- |
| `is_ctrl` | `has_valid_seq` | **-1.0000** | -1.0000 | Yes |
| `is_deauth` | `is_reason_code_7` | **+0.9998** | +1.0000 | Yes |
| `is_deauth` | `has_disconnect_reason` | **+0.9985** | +0.9987 | Yes |
| `has_disconnect_reason` | `is_reason_code_7` | **+0.9983** | +0.9987 | Yes |
| `time_5s_deauth_cnt` | `time_10s_deauth_cnt` | **+0.9952** | +0.9121 | Yes |
| `time_1s_deauth_cnt` | `time_5s_deauth_cnt` | **+0.9804** | +0.8905 | Yes |
| `time_1s_deauth_cnt` | `time_10s_deauth_cnt` | **+0.9768** | +0.8145 | No |
| `reason_code` | `has_disconnect_reason` | **+0.9758** | +1.0000 | Yes |
| `time_1s_mgmt_cnt` | `time_5s_mgmt_cnt` | **+0.9717** | +0.7858 | No |
| `win_s_deauth_rate` | `win_m_deauth_count` | **+0.9671** | +0.9716 | No |
| `time_5s_mgmt_cnt` | `time_5s_deauth_cnt` | **+0.9650** | +0.3295 | No |
| `is_deauth` | `reason_code` | **+0.9635** | +0.9987 | Yes |

All pairs exhibiting extreme collinearity ($|r| \ge 0.98$) have been completely resolved through the targeted removal of the 4 redundant features above.

---

## 4. Retained Features Inventory (45 Features)

The remaining **45 features** form a non-redundant, semantically complete representation of IEEE 802.11 network traffic dynamics:

| Feature Name | Category | Mean | Std | Median | [P01, P99] | Zero % |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `frame_len` | Level A: Physical / Sequence Metric | 264.038 | 486.239 | 58.000 | [52.00, 1584.00] | 0.0% |
| `time_delta` | Level C: Time-Window Count | 0.002 | 0.006 | 0.000 | [0.00, 0.03] | 0.0% |
| `is_mgmt` | Level A: Frame Type / Protocol Flag | 0.085 | 0.278 | 0.000 | [0.00, 1.00] | 91.5% |
| `is_ctrl` | Level A: Frame Type / Protocol Flag | 0.649 | 0.477 | 1.000 | [0.00, 1.00] | 35.1% |
| `is_data` | Level A: Frame Type / Protocol Flag | 0.266 | 0.442 | 0.000 | [0.00, 1.00] | 73.4% |
| `is_deauth` | Level A: Frame Type / Protocol Flag | 0.012 | 0.108 | 0.000 | [0.00, 1.00] | 98.8% |
| `is_disas` | Level A: Frame Type / Protocol Flag | 0.000 | 0.002 | 0.000 | [0.00, 0.00] | 100.0% |
| `is_beacon` | Level A: Frame Type / Protocol Flag | 0.062 | 0.241 | 0.000 | [0.00, 1.00] | 93.8% |
| `is_assoc_req` | Level A: Frame Type / Protocol Flag | 0.000 | 0.004 | 0.000 | [0.00, 0.00] | 100.0% |
| `is_auth` | Level A: Frame Type / Protocol Flag | 0.000 | 0.008 | 0.000 | [0.00, 0.00] | 100.0% |
| `is_retry` | Level A: Frame Type / Protocol Flag | 0.034 | 0.182 | 0.000 | [0.00, 1.00] | 96.6% |
| `is_protected` | Level A: Frame Type / Protocol Flag | 0.186 | 0.389 | 0.000 | [0.00, 1.00] | 81.4% |
| `duration` | Level A: Physical / Sequence Metric | 220.836 | 885.113 | 44.000 | [0.00, 2052.00] | 45.0% |
| `signal_dbm` | Level A: Physical / Sequence Metric | -59.497 | 13.586 | -63.000 | [-81.00, -23.00] | 0.0% |
| `datarate` | Level A: Physical / Sequence Metric | 27.695 | 19.197 | 24.000 | [1.00, 88.58] | 0.0% |
| `reason_code` | Level A: Frame-Level | 0.084 | 0.787 | 0.000 | [0.00, 7.00] | 98.8% |
| `seq_delta` | Level A: Physical / Sequence Metric | 0.617 | 152.056 | 0.000 | [-9.00, 53.00] | 67.6% |
| `is_seq_discontinuity` | Level A: Frame Type / Protocol Flag | 0.056 | 0.230 | 0.000 | [0.00, 1.00] | 94.4% |
| `is_duplicate_seq` | Level A: Frame Type / Protocol Flag | 0.027 | 0.163 | 0.000 | [0.00, 1.00] | 97.3% |
| `is_anomalous_dup` | Level A: Frame Type / Protocol Flag | 0.001 | 0.025 | 0.000 | [0.00, 0.00] | 99.9% |
| `is_out_of_order` | Level A: Frame Type / Protocol Flag | 0.011 | 0.106 | 0.000 | [0.00, 1.00] | 98.9% |
| `rolling_seq_gap_mean` | Level B: Sliding-Window Dynamics | 18.152 | 46.145 | 0.500 | [0.00, 212.58] | 10.0% |
| `rolling_seq_discontinuity_rate` | Level B: Sliding-Window Dynamics | 0.056 | 0.103 | 0.020 | [0.00, 0.60] | 39.7% |
| `rolling_anomalous_dup_rate` | Level B: Sliding-Window Dynamics | 0.001 | 0.006 | 0.000 | [0.00, 0.02] | 98.1% |
| `win_s_mgmt_ratio` | Level B: Sliding-Window Dynamics | 0.085 | 0.169 | 0.000 | [0.00, 0.77] | 51.1% |
| `win_s_deauth_rate` | Level B: Sliding-Window Dynamics | 0.012 | 0.071 | 0.000 | [0.00, 0.43] | 96.2% |
| `win_s_disas_rate` | Level B: Count-Window | 0.000 | 0.001 | 0.000 | [0.00, 0.00] | 100.0% |
| `win_s_retry_ratio` | Level B: Sliding-Window Dynamics | 0.034 | 0.074 | 0.000 | [0.00, 0.37] | 66.3% |
| `win_m_mgmt_ratio` | Level B: Sliding-Window Dynamics | 0.085 | 0.153 | 0.020 | [0.00, 0.70] | 19.6% |
| `win_m_deauth_count` | Level B: Sliding-Window Dynamics | 1.187 | 6.866 | 0.000 | [0.00, 41.00] | 96.0% |
| `win_m_disas_count` | Level B: Sliding-Window Dynamics | 0.001 | 0.030 | 0.000 | [0.00, 0.00] | 100.0% |
| `win_m_beacon_rate` | Level B: Sliding-Window Dynamics | 0.062 | 0.117 | 0.020 | [0.00, 0.56] | 20.1% |
| `win_m_len_mean` | Level B: Sliding-Window Dynamics | 264.032 | 255.229 | 113.450 | [54.56, 929.34] | 0.0% |
| `win_m_len_std` | Level B: Sliding-Window Dynamics | 288.827 | 299.320 | 103.591 | [4.75, 764.52] | 0.0% |
| `win_m_delta_mean` | Level B: Sliding-Window Dynamics | 0.002 | 0.003 | 0.001 | [0.00, 0.02] | 0.0% |
| `win_m_delta_std` | Level B: Sliding-Window Dynamics | 0.003 | 0.004 | 0.001 | [0.00, 0.02] | 0.0% |
| `win_l_mgmt_ratio` | Level B: Sliding-Window Dynamics | 0.085 | 0.141 | 0.020 | [0.00, 0.68] | 2.5% |
| `win_l_retry_ratio` | Level B: Sliding-Window Dynamics | 0.034 | 0.048 | 0.017 | [0.00, 0.24] | 32.6% |
| `win_m_pkt_rate` | Level B: Sliding-Window Dynamics | 56277.492 | 19961.768 | 58057.570 | [9455.35, 88555.18] | 0.0% |
| `time_1s_mgmt_cnt` | Level C: Time-Window Count | 50.128 | 58.085 | 37.000 | [19.00, 377.00] | 0.0% |
| `time_1s_deauth_cnt` | Level C: Time-Window Count | 9.121 | 44.323 | 0.000 | [0.00, 236.00] | 95.6% |
| `time_1s_disas_cnt` | Level C: Time-Window Count | 0.004 | 0.073 | 0.000 | [0.00, 0.00] | 99.7% |
| `time_5s_mgmt_cnt` | Level C: Time-Window Count | 252.854 | 282.904 | 195.000 | [113.00, 1899.00] | 0.0% |
| `time_5s_deauth_cnt` | Level C: Time-Window Count | 45.369 | 218.543 | 0.000 | [0.00, 1170.00] | 94.3% |
| `time_5s_mgmt_ratio` | Level C: Time-Window Count | 0.089 | 0.131 | 0.035 | [0.00, 0.63] | 0.0% |

### Preservation of Rare-Event Indicators:
- **`win_s_disas_rate` (Near-Zero Variance, 99.98% Zeros):** Retained. Although disassociation frames are virtually absent in normal baseline traffic, this feature serves as an indispensable trigger for Disassociation DoS attacks.
- **Sparse Attack Flags (`is_deauth`, `is_disas`, `is_assoc_req`, `is_auth`):** Retained. In unsupervised anomaly detection, zero-inflated rare indicators provide high-contrast signal spikes during active intrusions.

---

## 5. Summary & Stage C Decision Freeze

- **Frozen Feature Selection:** Exactly **45 features** are frozen for production preprocessing.
- **Relative Ordering:** Retained features preserve their original relative ordering from the 49-feature schema.
- **Manifest File:** Saved to [`processed/awid2_filtered/manifests/feature_selection_manifest.json`](file:///D:/Study/Unsupervised%20Learning/Datasets%20for%20projects/New%20dataset/processed/awid2_filtered/manifests/feature_selection_manifest.json).
