# AWID2 PREPROCESSING STRATEGY & FITTED PARAMETERS REPORT (STAGE D)

**Execution Timestamp:** 2026-11-24 16:43:37 UTC  
**Reference Partition:** `full_train` (Fitted on all **162,375,247 records**)  
**Governance Mode:** Strictly Unsupervised (Zero Ground-Truth Labels)  
**Total Transformed Features:** **45 Features**  

---

## 1. Preprocessing Philosophy & Architecture

The AWID2 feature preprocessing strategy was designed to meet two fundamental requirements:
1. **Preserve Semantic & Discrete Contrast:** Rare-event binary indicators (e.g., `is_deauth`, `is_anomalous_dup`) and bounded sliding-window ratios (e.g., `win_s_deauth_rate`) must **not** be linearly distorted by z-scoring, which artificially shifts zero baselines to arbitrary negative constants.
2. **Harmonize Physical Dimensional Scales:** Continuous traffic metrics spanning multiple orders of magnitude (`win_m_pkt_rate` up to 100,000 pkts/s vs `time_delta` at 0.001s) are standardized using exact population moments derived exclusively from the Full Train reference partition.

### Invariant Preprocessing Constraints Satisfied:
- **Reference Fitting:** Transformations were fitted on **162,375,247 records** of Full Train only.
- **No Test / Reduced Contamination:** Scalers will be applied freeze-locked to Full Test, Reduced Train, and Reduced Test without refitting.
- **Deterministic:** All transformation operations are closed-form, deterministic mathematical functions.

---

## 2. Standardized Continuous Features (20 Features)

The following 20 continuous features are standardized using exact Full Train population parameters $z = \frac{x - \mu}{\sigma}$:

| Feature Name | Preprocessing Method | Exact Full Train Mean ($\mu$) | Exact Full Train Std ($\sigma$) | Mathematical Transformation |
| :--- | :--- | :--- | :--- | :--- |
| `frame_len` | Standardized | $\mu = +247.4314$ | $\sigma = 459.4769$ | $z = (x - 247.4314) / 459.4769$ |
| `time_delta` | Standardized | $\mu = +0.0021$ | $\sigma = 0.0075$ | $z = (x - 0.0021) / 0.0075$ |
| `duration` | Standardized | $\mu = +205.4150$ | $\sigma = 830.1958$ | $z = (x - 205.4150) / 830.1958$ |
| `signal_dbm` | Standardized | $\mu = -59.0716$ | $\sigma = 13.6566$ | $z = (x - -59.0716) / 13.6566$ |
| `datarate` | Standardized | $\mu = +26.8222$ | $\sigma = 20.1409$ | $z = (x - 26.8222) / 20.1409$ |
| `reason_code` | Standardized | $\mu = +0.3832$ | $\sigma = 117.0609$ | $z = (x - 0.3832) / 117.0609$ |
| `seq_delta` | Standardized | $\mu = +0.6261$ | $\sigma = 147.2900$ | $z = (x - 0.6261) / 147.2900$ |
| `rolling_seq_gap_mean` | Standardized | $\mu = +16.8154$ | $\sigma = 37.4236$ | $z = (x - 16.8154) / 37.4236$ |
| `win_m_deauth_count` | Standardized | $\mu = +0.7812$ | $\sigma = 6.6168$ | $z = (x - 0.7812) / 6.6168$ |
| `win_m_disas_count` | Standardized | $\mu = +0.0046$ | $\sigma = 0.2092$ | $z = (x - 0.0046) / 0.2092$ |
| `win_m_len_mean` | Standardized | $\mu = +247.4314$ | $\sigma = 230.3189$ | $z = (x - 247.4314) / 230.3189$ |
| `win_m_len_std` | Standardized | $\mu = +276.6198$ | $\sigma = 288.3581$ | $z = (x - 276.6198) / 288.3581$ |
| `win_m_delta_mean` | Standardized | $\mu = +0.0021$ | $\sigma = 0.0045$ | $z = (x - 0.0021) / 0.0045$ |
| `win_m_delta_std` | Standardized | $\mu = +0.0033$ | $\sigma = 0.0050$ | $z = (x - 0.0033) / 0.0050$ |
| `win_m_pkt_rate` | Standardized | $\mu = +54330.9851$ | $\sigma = 22068.3960$ | $z = (x - 54330.9851) / 22068.3960$ |
| `time_1s_mgmt_cnt` | Standardized | $\mu = +48.7637$ | $\sigma = 77.5035$ | $z = (x - 48.7637) / 77.5035$ |
| `time_1s_deauth_cnt` | Standardized | $\mu = +5.8946$ | $\sigma = 47.5511$ | $z = (x - 5.8946) / 47.5511$ |
| `time_1s_disas_cnt` | Standardized | $\mu = +0.0160$ | $\sigma = 0.4759$ | $z = (x - 0.0160) / 0.4759$ |
| `time_5s_mgmt_cnt` | Standardized | $\mu = +245.2849$ | $\sigma = 379.2611$ | $z = (x - 245.2849) / 379.2611$ |
| `time_5s_deauth_cnt` | Standardized | $\mu = +29.1646$ | $\sigma = 233.4351$ | $z = (x - 29.1646) / 233.4351$ |

---

## 3. Preserved Binary Indicators (14 Features)

In accordance with user guidelines to preserve rare-event anomaly indicators, the 14 binary MAC and sequence flags remain strictly in $\{0.0, 1.0\}$:

| Feature Name | Feature Nature | Transformed Range | Technical Justification |
| :--- | :--- | :--- | :--- |
| `is_mgmt` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_ctrl` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_data` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_deauth` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_disas` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_beacon` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_assoc_req` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_auth` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_retry` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_protected` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_seq_discontinuity` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_duplicate_seq` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_anomalous_dup` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |
| `is_out_of_order` | Binary Boolean Flag | Identical $\{0.0, 1.0\}$ | Preserves discrete indicator semantics |

---

## 4. Preserved Normalized Ratios & Rates (11 Features)

The 11 sliding-window ratio and rate features are naturally bounded in $[0.0, 1.0]$ and remain untransformed:

| Feature Name | Feature Nature | Transformed Range | Technical Justification |
| :--- | :--- | :--- | :--- |
| `rolling_seq_discontinuity_rate` | Ratio / Probability | $[0.0, 1.0]$ | Naturally bounded probabilistic interpretation |
| `rolling_anomalous_dup_rate` | Ratio / Probability | $[0.0, 1.0]$ | Naturally bounded probabilistic interpretation |
| `win_s_mgmt_ratio` | Ratio / Probability | $[0.0, 1.0]$ | Naturally bounded probabilistic interpretation |
| `win_s_deauth_rate` | Ratio / Probability | $[0.0, 1.0]$ | Naturally bounded probabilistic interpretation |
| `win_s_disas_rate` | Ratio / Probability | $[0.0, 1.0]$ | Naturally bounded probabilistic interpretation |
| `win_s_retry_ratio` | Ratio / Probability | $[0.0, 1.0]$ | Naturally bounded probabilistic interpretation |
| `win_m_mgmt_ratio` | Ratio / Probability | $[0.0, 1.0]$ | Naturally bounded probabilistic interpretation |
| `win_m_beacon_rate` | Ratio / Probability | $[0.0, 1.0]$ | Naturally bounded probabilistic interpretation |
| `win_l_mgmt_ratio` | Ratio / Probability | $[0.0, 1.0]$ | Naturally bounded probabilistic interpretation |
| `win_l_retry_ratio` | Ratio / Probability | $[0.0, 1.0]$ | Naturally bounded probabilistic interpretation |
| `time_5s_mgmt_ratio` | Ratio / Probability | $[0.0, 1.0]$ | Naturally bounded probabilistic interpretation |

---

## 5. Artifacts and Model Deliverables

- **Fitted Preprocessor Object:** [`processed/awid2_filtered/preprocessing/preprocessor.joblib`](file:///D:/Study/Unsupervised%20Learning/Datasets%20for%20projects/New%20dataset/processed/awid2_filtered/preprocessing/preprocessor.joblib)
- **Fitted Parameters JSON:** [`processed/awid2_filtered/preprocessing/preprocessing_config.json`](file:///D:/Study/Unsupervised%20Learning/Datasets%20for%20projects/New%20dataset/processed/awid2_filtered/preprocessing/preprocessing_config.json)
