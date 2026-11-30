# Revised Stage 7 Detailed Experimental Design Plan (Version 2.0)
## Cross-Dataset Unsupervised Wi-Fi Anomaly Detection (AWID2 + AWID3)

**Project:** Wi-Fi Network Anomaly Detection SOC Platform  
**Location:** [experiments/stage_7/reports/REVISED_STAGE_7_EXPERIMENT_PLAN_V2.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/REVISED_STAGE_7_EXPERIMENT_PLAN_V2.md)  
**Configuration File:** [experiments/stage_7/configs/experiment_config.json](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/configs/experiment_config.json)  
**Split Manifest:** [experiments/stage_7/configs/session_split_manifest.json](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/configs/session_split_manifest.json)  
**Author:** SOC Antigravity Engineering Agent  
**Date:** 2026-11-25  
**Review Status:** Training Authorization Gate Submission  

---

## 1. Executive Summary & Review Revisions

Following the Phase 1 review, this revised experiment plan incorporates critical scientific corrections:
1. **Dual-Track Governance:** Complete operational separation between **Track 1 (Pure Unsupervised)** and **Track 2 (Normal-Reference / Label-Informed)**.
2. **Improved Experiment C:** Expanded beyond naive concatenation to investigate balanced pooling, dataset-origin effects, and domain-aware normalization.
3. **New Experiment G (Dataset-Origin Diagnostic):** Diagnostic classifier measuring whether feature representations retain dataset-specific signatures, with zero attack labels used.
4. **New Experiment H (Feature Representation Comparison):** Direct empirical comparison between (a) Shared 45-feature representation, (b) 19 Invariant Category A features, and (c) 49 Full feature set.
5. **Session-Aware Anti-Leakage Partitioning:** Replaces random packet shuffling with discrete capture session files and chronological block splits.
6. **Realistic Threshold Calibration Policy:** Explicitly recognizes the 99th-percentile cutoff as an empirical calibration target, reporting observed FPR independently on AWID2 and AWID3 without test-label optimization.

---

## 2. Dual-Track Operational Governance

Every experiment (EXP-A through EXP-F, EXP-H) will be trained and evaluated under two independent tracks:

```
+-----------------------------------------------------------------------------------------+
| Dual-Track Operational Governance Architecture                                          |
+-----------------------------------------------------------------------------------------+
| Protocol Dimension      | TRACK 1: Pure Unsupervised        | TRACK 2: Label-Informed   |
+-------------------------+-----------------------------------+---------------------------+
| Ingestion Data          | Unlabeled raw packet stream       | Curated normal (y==normal)|
| Preprocessing Fit       | Fitted strictly on unlabeled X    | Fitted on normal X        |
| Threshold Calibration   | 99th %ile unlabeled training score| 99th %ile held-out normal |
| Operational Label       | Pure Unsupervised SOC Deployment  | Normal-Reference Baseline |
| Post-Hoc Reporting      | Offline diagnostic evaluation     | Offline diagnostic eval   |
+-------------------------+-----------------------------------+---------------------------+
```

---

## 3. The 8-Experiment Comparative Matrix (EXP-A through EXP-H)

```
========================================================================================
Stage 7 Complete Experimental Matrix
========================================================================================
EXP-A: AWID2 Single Baseline        - Measure in-domain and zero-shot transfer to AWID3.
EXP-B: AWID3 Single Baseline        - Measure in-domain and zero-shot transfer to AWID2.
EXP-C: Improved Pooled Training     - Evaluate naive, balanced, and origin-weighted pooling.
EXP-D: Invariant Transfer A -> 3    - Zero-shot transfer using 19 Category A invariants.
EXP-E: Invariant Transfer 3 -> A    - Zero-shot transfer assessing legacy WEP injection.
EXP-F: Domain-Adapted Harmonized    - Scaled Category B + Identity Category A training.
EXP-G: Dataset-Origin Diagnostic    - Measure dataset separability; verify bias attenuation.
EXP-H: Representation Comparison    - Benchmark 45 shared vs. 19 invariant vs. 49 extended.
========================================================================================
```

---

## 4. Comprehensive Experiment Specifications

### 4.1 Experiment A: AWID2 Single-Domain Baseline
- **Purpose:** Establish standalone AWID2 detection capability and baseline cross-dataset degradation when evaluated on AWID3.
- **Training Population:** AWID2 session `reduced_train_1` (Rows 0 to 1,200,000), 50,000 sampled packets (`seed=42`).
  - *Track 1:* 50,000 unlabeled packets.
  - *Track 2:* 50,000 confirmed normal packets.
- **Validation / Calibration:** AWID2 `reduced_train_1` (Rows 1,200,001 to 1,795,575), 10,000 records.
- **Test Populations:**
  - *In-Domain:* AWID2 `reduced_test_1` (575,643 packets; 530,785 normal, 44,858 attacks).
  - *Cross-Domain:* AWID3 Test Session Files (100,000 packets stratified across 13 categories).
- **Feature Space:** 45 common features.
- **Preprocessing:** Standard zero-mean unit-variance scaling fitted on training split only.
- **Models:** Isolation Forest ($n=100$), PCA Reconstruction (95% variance), DualDetector Arbitrated.
- **Threshold Source:** 99th percentile of calibration scores.

### 4.2 Experiment B: AWID3 Single-Domain Baseline
- **Purpose:** Establish standalone modern 802.11ac detection capability and baseline degradation on legacy 802.11n.
- **Training Population:** AWID3 Train Sessions (Files 0 to $0.6 \times N$), 50,000 packets sampled chronologically.
  - *Track 1:* 50,000 unlabeled packets.
  - *Track 2:* 50,000 confirmed normal packets.
- **Validation / Calibration:** AWID3 Validation Sessions (Files $0.6 \times N$ to $0.8 \times N$), 10,000 records.
- **Test Populations:**
  - *In-Domain:* AWID3 Test Sessions (Files $> 0.8 \times N$), 100,000 packets.
  - *Cross-Domain:* AWID2 `reduced_test_1` (575,643 packets).
- **Feature Space:** 45 common features.
- **Preprocessing:** Standard scaling fitted on AWID3 training split only.
- **Threshold Source:** 99th percentile of calibration scores.

### 4.3 Experiment C: Improved Pooled Cross-Dataset Training
- **Purpose:** Evaluate whether pooling AWID2 and AWID3 data without domain adaptation introduces boundary corruption or dataset shortcutting.
- **Variants Evaluated:**
  1. *Naive Pooled:* Direct concatenation of 50k AWID2 + 50k AWID3 with uniform standard scaling.
  2. *Balanced Pooled:* Equalized category representation preventing AWID3 volume domination.
  3. *Dataset-Specific Scaling:* AWID2 scaled by AWID2 statistics, AWID3 scaled by AWID3 statistics, then merged.
- **Training Population:** 100,000 combined packets (50k AWID2 + 50k AWID3).
- **Validation / Calibration:** 20,000 combined validation packets (10k each).
- **Test Populations:** AWID2 Test Set and AWID3 Test Set evaluated independently.
- **Feature Space:** 45 common features.
- **Threshold Source:** 99th percentile of combined validation scores.

### 4.4 Experiment D: Cross-Dataset Zero-Shot Transfer (AWID2 $\rightarrow$ AWID3)
- **Purpose:** Isolate the 19 verified Category A invariant features and evaluate how well an 802.11n trained model detects 802.11ac attacks without physical scale interference.
- **Training Population:** AWID2 Train Block (50,000 records).
- **Evaluation Set:** AWID3 Test Sessions (100,000 records).
- **Feature Space:** Exactly the 19 Category A features (`is_mgmt`, `is_ctrl`, `is_data`, `is_deauth`, `is_disas`, `is_beacon`, `is_assoc_req`, `is_auth`, `is_retry`, `is_protected`, `reason_code`, `seq_delta`, `is_seq_discontinuity`, `is_duplicate_seq`, `is_anomalous_dup`, `is_out_of_order`, `win_s_disas_rate`, `win_m_disas_count`, `time_1s_disas_cnt`).
- **Preprocessing:** Identity pass-through (zero rescaling).

### 4.5 Experiment E: Cross-Dataset Zero-Shot Transfer (AWID3 $\rightarrow$ AWID2)
- **Purpose:** Evaluate whether modern 802.11ac models transferred via invariant features can detect legacy WEP injection attacks (`arp`, `chop_chop`, `fragmentation`).
- **Training Population:** AWID3 Train Sessions (50,000 records).
- **Evaluation Set:** AWID2 Test Partition (575,643 records).
- **Feature Space:** 19 Category A invariant features.
- **Preprocessing:** Identity pass-through (zero rescaling).

### 4.6 Experiment F: Domain-Adapted Harmonized Cross-Dataset Training
- **Purpose:** Validate the core hypothesis that combining datasets with scale adaptation (RobustScaler + Log1p on Category B; Identity on Category A) outperforms EXP-A, EXP-B, and EXP-C.
- **Training Population:** 100,000 combined packets (50,000 AWID2 + 50,000 AWID3).
- **Validation / Calibration:** 20,000 combined validation packets.
- **Test Populations:** AWID2 Test Partition and AWID3 Test Sessions evaluated independently.
- **Feature Space:** 45 common features.
- **Preprocessing:**
  - Category A (19 features): Identity pass-through.
  - Category B Physical (4 features: `frame_len`, `duration`, `signal_dbm`, `datarate`): `RobustScaler` (median-centered, IQR-scaled).
  - Category B Rates (4 features: `time_delta`, `win_m_pkt_rate`, `win_m_delta_mean`, `win_m_delta_std`): $\log(1 + x)$ followed by `RobustScaler`.
  - Category B Windows (18 features): `RobustScaler`.
- **Threshold Source:** 99th percentile of harmonized validation scores.

### 4.7 Experiment G: Dataset-Origin Detection Diagnostic
- **Purpose:** Measure whether feature representations retain dataset-specific signatures.
- **Target Label:** Binary dataset origin ($y_{\text{origin}} = 0$ for AWID2, $y_{\text{origin}} = 1$ for AWID3).
- **Attack Labels Used:** **STRICTLY ZERO**.
- **Dataset:** 50,000 balanced packets (25,000 AWID2 + 25,000 AWID3).
- **Classifiers:** Random Forest (100 estimators) and L1-penalized Logistic Regression.
- **Evaluations:**
  1. *Representation 1:* Raw Standard Scaled features.
  2. *Representation 2:* Harmonized Robust Scaled features.
- **Metrics Reported:** ROC-AUC, Accuracy, Confusion Matrix, and Ranked Feature Importances.

### 4.8 Experiment H: Feature Representation Comparison
- **Purpose:** Determine whether retaining dataset-specific features helps or harms within-dataset detection vs. cross-dataset generalization.
- **Representations Compared:**
  1. *Rep 1 (Invariant Core):* 19 Category A features.
  2. *Rep 2 (Harmonized Shared):* 45 common features.
  3. *Rep 3 (Full Extended):* 49 features (includes the 4 collinear Category C features: `has_disconnect_reason`, `is_reason_code_7`, `has_valid_seq`, `time_10s_deauth_cnt`).
- **Evaluation Matrix:** Tested on both in-domain test sets and cross-domain test sets under Track 1 and Track 2.

---

## 5. Threshold Calibration & Evaluation Policy

1. **Non-Guarantee Disclosure:**  
   The 99th-percentile cutoff established on validation/reference-normal data targets an empirical 1.0% False Positive Rate on similar normal traffic. **It does not mathematically guarantee 1% FPR on unseen out-of-domain traffic.**
2. **Independent FPR Reporting:**  
   Actual observed False Positive Rate will be reported independently for AWID2 normal test traffic and AWID3 normal test traffic:
   $$\text{FPR}_{\text{AWID2}} = \frac{\text{FP}_{\text{AWID2}}}{\text{Normal}_{\text{AWID2}}}, \quad \text{FPR}_{\text{AWID3}} = \frac{\text{FP}_{\text{AWID3}}}{\text{Normal}_{\text{AWID3}}}$$
3. **No Test Optimization:**  
   Thresholds will never be tuned or adjusted using test set performance.

---

## 6. Training Authorization Gate Checklist

Prior to launching full-scale model training, all Phase 1 gate conditions must be verified:

- [x] **Deliverable 1:** Revised Feature Compatibility Report (`REVISED_FEATURE_COMPATIBILITY_REPORT_V2.md`).
- [x] **Deliverable 2:** Revised Experiment Plan (`REVISED_STAGE_7_EXPERIMENT_PLAN_V2.md`).
- [x] **Deliverable 3:** Label Governance Report (`LABEL_GOVERNANCE_REPORT.md`).
- [x] **Deliverable 4:** Session-Aware Split Manifest (`SESSION_AWARE_SPLIT_MANIFEST.md` and JSON).
- [x] **Deliverable 5:** Leakage Prevention Tests (`test_leakage_prevention.py` — 100% PASS).
- [x] **Deliverable 6:** Dataset-Origin Diagnostic Design (`DATASET_ORIGIN_DIAGNOSTIC_DESIGN.md`).
- [x] **Deliverable 7:** Computational Resource Estimate (`COMPUTATIONAL_RESOURCE_ESTIMATE.md`).

**Training Gate Status:** **SUBMITTED FOR AUTHORIZATION**. Model training will begin only upon explicit user sign-off.
