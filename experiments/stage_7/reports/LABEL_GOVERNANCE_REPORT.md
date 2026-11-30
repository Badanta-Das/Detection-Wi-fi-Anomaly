# Unsupervised Learning Governance and Dual-Track Protocol Report

**Project:** Wi-Fi Network Anomaly Detection SOC Platform (Stage 7)  
**Location:** [experiments/stage_7/reports/LABEL_GOVERNANCE_REPORT.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/LABEL_GOVERNANCE_REPORT.md)  
**Author:** SOC Antigravity Engineering Agent  
**Date:** 2026-11-25  
**Governance Status:** Frozen & Approved Protocol for Stage 7 Execution  

---

## 1. Executive Summary & Policy Charter

In real-world Security Operations Center (SOC) environments, network traffic is uncurated and unlabeled. Ground-truth intrusion labels do not exist during model fitting, preprocessing scaling, or operational threshold setting.

To resolve architectural ambiguity identified in Phase 1 review, **Stage 7 establishes two strictly decoupled experimental tracks**:

```
========================================================================================
Stage 7 Dual-Track Operational Governance
----------------------------------------------------------------------------------------
TRACK 1: PURE UNSUPERVISED (Zero-Label Ingestion)
  - Training Population:   100% Unlabeled raw packet stream (natural mixture of normal 
                           traffic with potential unseen attacks).
  - Preprocessing/Scaling: Fit strictly on unlabeled training tensor.
  - Feature Selection:     Domain-driven & collinearity-driven (45 common features).
  - Thresholding:          Pure score distribution percentiles (e.g. 99th percentile of
                           unlabeled training scores). Zero label lookahead.
  - Reporting Status:      Certified Pure Unsupervised Wi-Fi Anomaly Detection.

TRACK 2: NORMAL-REFERENCE / LABEL-INFORMED (Controlled Baseline)
  - Training Population:   Confirmed normal records filtered via ground-truth labels.
  - Preprocessing/Scaling: Fit on curated normal traffic.
  - Thresholding:          Calibrated on held-out confirmed normal reference set.
  - Reporting Status:      EXPLICITLY DISCLOSED as "Label-Informed Reference Baseline".
                           Never reported as pure unsupervised learning.
========================================================================================
```

---

## 2. Detailed Technical Track Specifications

### 2.1 Track 1: Pure Unsupervised Protocol

Track 1 represents true autonomous machine learning in operational deployment:
1. **Sampling & Record Ingestion:**
   - Packets are drawn chronologically from raw capture sessions without reading `label`, `label_cls`, or `label_atk`.
   - The training set contains an uncurated natural mixture (approx. 90–98% normal traffic and 2–10% background intrusion packets).
2. **Preprocessing & Transformation:**
   - Feature harmonizers (`RobustScaler`, logarithmic compression) are fitted strictly on the unlabeled training matrix:
     $$\mu_{\text{median}}, \text{IQR} = \text{fit}(\mathbf{X}_{\text{unlabeled}})$$
   - Zero label guidance is used to normalize features.
3. **Model Fitting:**
   - Unsupervised models (Isolation Forest, PCA Reconstruction, Deep Autoencoder) are fitted directly on $\mathbf{X}_{\text{unlabeled}}$:
     $$\mathcal{M} = \text{fit}(\mathbf{X}_{\text{unlabeled}})$$
   - The model learns the dominant distribution manifold directly from raw network telemetry. Contamination parameter is set to $\nu = 0.01$.
4. **Autonomous Threshold Determination:**
   - Anomaly scores are computed on the unlabeled training population:
     $$\mathbf{s}_{\text{train}} = \mathcal{M}.\text{score}(\mathbf{X}_{\text{unlabeled}})$$
   - The global cutoff $\tau$ is set strictly at the 99th percentile of $\mathbf{s}_{\text{train}}$:
     $$\tau = \text{Quantile}(\mathbf{s}_{\text{train}}, 0.99)$$
   - No attempt is made to adjust $\tau$ based on whether records above $\tau$ are true attacks.
5. **Post-Hoc Evaluation:**
   - Once thresholds and models are completely frozen, the offline evaluation harness loads test set labels solely to report diagnostic metrics (Recall per attack class, normal FPR, ROC-AUC, PR-AUC).

### 2.2 Track 2: Label-Informed / Normal-Reference Protocol

Track 2 serves as a scientific control to quantify the performance upper bound when clean normal baselines are guaranteed:
1. **Curated Normal Selection:**
   - Training records are selected where $y_{\text{ground\_truth}} == \text{'normal'}$.
2. **Preprocessing:**
   - Scalers are fitted exclusively on verified normal traffic.
3. **Model Fitting:**
   - Models are fitted on confirmed clean baselines.
4. **Calibration Target:**
   - The cutoff $\tau_{\text{ref}}$ is computed on a separate held-out set of confirmed normal records to target an empirical 1.0% False Positive Rate:
     $$\tau_{\text{ref}} = \text{Quantile}(\mathbf{s}_{\text{normal\_ref}}, 0.99)$$
5. **Strict Disclosure Mandate:**
   - Every table, report, and artifact originating from Track 2 must carry the mandatory tag: `[LABEL-INFORMED NORMAL REFERENCE]`.
   - Track 2 results must never be cited as unsupervised operational capability.

---

## 3. Non-Leakage Contract & Audit Rules

To guarantee mathematical integrity across both tracks:

```
+-----------------------------------------------------------------------------------------+
| Strict Non-Leakage Rules Matrix                                                         |
+-----------------------------------------------------------------------------------------+
| Pipeline Phase          | Track 1 (Pure Unsupervised)       | Track 2 (Label-Informed)  |
| Record Selection        | Blind / Unlabeled                | y == 'normal'             |
| Scaler Fitting          | Unlabeled Training Set Only      | Normal Training Set Only  |
| Dimensionality/PCA      | Unlabeled Training Set Only      | Normal Training Set Only  |
| Anomaly Thresholding    | 99th %ile Unlabeled Scores       | 99th %ile Normal Ref      |
| Test Set Ingestion      | Frozen Test Partition            | Frozen Test Partition     |
| Test Label Usage        | Post-Hoc Reporting Only          | Post-Hoc Reporting Only   |
| Feedback to Training    | STRICTLY PROHIBITED              | STRICTLY PROHIBITED       |
+-----------------------------------------------------------------------------------------+
```

### Verification in Code:
All training scripts will assert:
```python
if track == "pure_unsupervised":
    assert "label" not in train_df.columns, "Label column leaked into Track 1 training!"
    assert "label_cls" not in train_df.columns, "Label column leaked into Track 1 training!"
    assert "label_atk" not in train_df.columns, "Label column leaked into Track 1 training!"
```

---

## 4. Reporting Architecture for Comparative Results

The final Stage 7 benchmarking suite will present results side-by-side in this structured format:

| Experiment ID | Architecture | Track | Training Population | Calibrated Normal FPR (%) | Attack Detection Rate (%) | Offline ROC-AUC |
|:---|:---|:---:|:---:|:---:|:---:|:---:|
| EXP-A (AWID2) | Isolation Forest | Track 1 | 50k Unlabeled | Actual observed | Actual observed | Offline diag |
| EXP-A (AWID2) | Isolation Forest | Track 2 | 50k Ref Normal | Actual observed | Actual observed | Offline diag |
| EXP-B (AWID3) | Isolation Forest | Track 1 | 50k Unlabeled | Actual observed | Actual observed | Offline diag |
| EXP-B (AWID3) | Isolation Forest | Track 2 | 50k Ref Normal | Actual observed | Actual observed | Offline diag |
| EXP-F (Harmonized) | DualDetector | Track 1 | 100k Unlabeled | Actual observed | Actual observed | Offline diag |
| EXP-F (Harmonized) | DualDetector | Track 2 | 100k Ref Normal | Actual observed | Actual observed | Offline diag |

This dual-track reporting prevents false claims of pure unsupervised performance while providing rigorous scientific clarity on the benefit or penalty of label-informed baseline curation.
