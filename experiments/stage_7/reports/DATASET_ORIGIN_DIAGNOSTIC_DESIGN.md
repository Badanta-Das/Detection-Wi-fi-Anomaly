# Experiment G Technical Design: Dataset-Origin Detection Diagnostic

**Project:** Wi-Fi Network Anomaly Detection SOC Platform (Stage 7)  
**Location:** [experiments/stage_7/reports/DATASET_ORIGIN_DIAGNOSTIC_DESIGN.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/DATASET_ORIGIN_DIAGNOSTIC_DESIGN.md)  
**Author:** SOC Antigravity Engineering Agent  
**Date:** 2026-11-25  
**Review Status:** Approved Diagnostic Design  

---

## 1. Executive Summary & Diagnostic Purpose

In cross-dataset unsupervised machine learning, a severe pitfall occurs when models inadvertently learn **dataset identity** instead of underlying normal vs. abnormal traffic behavior. If an unsupervised detector can easily tell AWID2 from AWID3 packets based on physical layer shifts, pooled training or cross-evaluation may simply trigger on dataset artifacts (e.g. 802.11ac vs 802.11n transmission rates) rather than legitimate intrusion anomalies.

**Experiment G is a dedicated diagnostic experiment designed to measure and mitigate dataset-origin leakage.**

```
========================================================================================
Experiment G Operational Summary
----------------------------------------------------------------------------------------
Purpose:               Quantify how easily an algorithm can distinguish AWID2 vs. AWID3
                       records from feature representations alone.
Classification Task:   Binary classification (y_origin = 0 for AWID2, 1 for AWID3).
Input Features:        45 Common Harmonized Features.
Attack Labels Used:    STRICTLY ZERO. Attack labels are prohibited from this experiment.
Diagnostic Models:     Logistic Regression (L1-penalized) & Random Forest (100 trees).
Key Outputs:           ROC-AUC, Confusion Matrix, and Ranked Feature Importances.
Comparison Target:     Evaluate separability before vs. after domain-aware harmonization.
========================================================================================
```

---

## 2. Experimental Methodology

### 2.1 Population Sampling & Labeling
- **Sample Construction:**
  - $\mathbf{X}_{\text{AWID2}}$: 25,000 packets sampled chronologically from AWID2 reduced training sessions. Target label $y_{\text{origin}} = 0$.
  - $\mathbf{X}_{\text{AWID3}}$: 25,000 packets sampled chronologically from AWID3 training partitions. Target label $y_{\text{origin}} = 1$.
  - Total Diagnostic Tensor: 50,000 rows $\times$ 45 features (perfectly balanced 50/50 prior).
- **Split Strategy:**
  - 80% Stratified Training split (40,000 rows).
  - 20% Held-out Evaluation split (10,000 rows) from distinct capture session files.
  - Zero packet leakage across session boundaries.

### 2.2 Dual-Representation Evaluation
To measure whether domain-aware normalization actually mitigates dataset-specific signatures, Experiment G evaluates two distinct representations:
1. **Representation 1 (Naive Unadapted / Standard Scaled):**
   - Features standardized using standard zero-mean, unit-variance scaling:
     $$z = \frac{x - \mu}{\sigma}$$
   - Hypothesis: High ROC-AUC ($> 0.95$), proving that raw features betray dataset origin.
2. **Representation 2 (Domain-Adapted / Harmonized):**
   - Category A invariant features passed through as identity.
   - Category B physical features subjected to `RobustScaler` (median-centered, IQR-scaled) and logarithmic compression for rates ($\log(1 + x)$).
   - Hypothesis: Substantial reduction in origin classifier certainty, demonstrating alignment of common feature manifolds.

```mermaid
flowchart TD
    subgraph EXP_G ["Experiment G Diagnostic Workflow"]
        direction TB
        A1["AWID2 Packets (25,000)<br/>Origin Label = 0"]
        A2["AWID3 Packets (25,000)<br/>Origin Label = 1"]
        
        MERGE["Balanced Diagnostic Dataset<br/>(50,000 rows x 45 features)"]
        A1 --> MERGE
        A2 --> MERGE
        
        REP1["Representation 1: Naive Standard Scaled"]
        REP2["Representation 2: Domain-Adapted Harmonized"]
        MERGE --> REP1
        MERGE --> REP2
        
        M1["Diagnostic Classifier (RF + LogReg)"]
        M2["Diagnostic Classifier (RF + LogReg)"]
        REP1 --> M1
        REP2 --> M2
        
        OUT1["Metrics Rep 1:<br/>- ROC-AUC<br/>- Accuracy<br/>- Top Origin Signatures"]
        OUT2["Metrics Rep 2:<br/>- ROC-AUC<br/>- Accuracy<br/>- Attenuation of Bias"]
        M1 --> OUT1
        M2 --> OUT2
        
        COMPARE["Origin Leakage Comparative Audit<br/>(Verifies whether harmonizer prevents dataset shortcutting)"]
        OUT1 --> COMPARE
        OUT2 --> COMPARE
    end
```

---

## 3. Mathematical Metrics and Feature Attribution

### 3.1 Primary Diagnostic Metrics
1. **Receiver Operating Characteristic Area Under Curve (ROC-AUC):**
   - Measures discrimination capability. An ideal domain-invariant representation approaches $\text{ROC-AUC} \approx 0.50$ (random guess), whereas severe leakage yields $\text{ROC-AUC} \approx 1.00$.
2. **Diagnostic Accuracy and Confusion Matrix:**
   - Reports exact False Positive (predicting AWID3 for AWID2) and False Negative rates.
3. **Gini Feature Importance & Logistic Coefficients:**
   - Rank the top features contributing to origin separation:
     $$I(f) = \sum_{t \in T, v(s_t) = f} \Delta \text{Gini}(t)$$
   - Pinpoints exactly which features act as physical layer "fingerprints" (e.g. `datarate`, `frame_len`, `signal_dbm`, `win_m_pkt_rate`).

---

## 4. Operational Guardrail & Anti-Shortcutting Guarantee

- If Experiment G reveals that a Category B feature retains an extreme origin separation score ($>0.99$ single-feature AUC) even after robust scaling, that feature will be:
  1. Dynamically down-weighted in the DualDetector arbitration.
  2. Or transferred to Category C (dataset-specific) for Experiment H.
- **Strict Guarantee:** Dataset identity will never be permitted to serve as a surrogate or shortcut for anomaly scores in Stage 7.
