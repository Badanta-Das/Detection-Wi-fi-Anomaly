# Stage 7 Detailed Experimental Design Plan: Cross-Dataset Unsupervised Wi-Fi Anomaly Detection (AWID2 + AWID3)

**Project:** Wi-Fi Network Anomaly Detection SOC Platform  
**Location:** [experiments/stage_7/reports/STAGE_7_EXPERIMENT_PLAN.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/STAGE_7_EXPERIMENT_PLAN.md)  
**Configuration File:** [experiments/stage_7/configs/experiment_config.json](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/configs/experiment_config.json)  
**Author:** SOC Antigravity Engineering Agent  
**Date:** 2026-11-25  
**Review Status:** Awaiting User Review & Approval before Execution  

---

## 1. Primary Objective and Core Hypothesis

The primary objective of Stage 7 is to investigate whether cross-dataset training, feature alignment, temporal feature engineering, and advanced unsupervised learning can improve anomaly detection performance and cross-protocol generalization across both AWID2 (IEEE 802.11a/b/g/n) and AWID3 (IEEE 802.11ac) network traffic.

### Core Scientific Hypothesis:
> **Hypothesis:** Naively pooling AWID2 and AWID3 raw features will degrade detection precision due to physical layer protocol drift (802.11n vs 802.11ac bandwidth, VHT MCS rates, and RSSI geometry). Conversely, a domain-adapted pipeline that preserves invariant temporal/sequence structures (Category A) while applying robust scale adaptation to physical attributes (Category B) will yield superior cross-dataset generalization compared to single-domain baselines.

```
========================================================================================
Stage 7 Target Verdicts
----------------------------------------------------------------------------------------
[PASS]             Domain-adapted cross-dataset model outperforms single-domain baselines
                   on both AWID2 test (+2% recall) and AWID3 test (+2% recall) while 
                   maintaining normal FPR <= 1.0%.
[CONDITIONAL PASS] Cross-dataset model achieves parity with single-domain models on 
                   in-domain test sets while substantially improving cross-domain transfer
                   (e.g., AWID2 -> AWID3 recall increases by >15%).
[NO IMPROVEMENT]   Combined models perform identically or marginally worse than separate 
                   domain-specific models.
[FAIL]             Combined models suffer boundary corruption, false positive rate spikes 
                   (> 5% FPR), or catastrophic forgetting on either dataset.
========================================================================================
```

---

## 2. Unsupervised Governance & Non-Leakage Architecture

In compliance with the project's pure unsupervised operating charter:
1. **Fit Isolation:** All models (Isolation Forest, PCA, Autoencoder) are fitted exclusively on confirmed normal traffic ($\mathbf{X}_{\text{normal}}$). Labels ($y$) are strictly prohibited from entering `fit()`, `fit_transform()`, or feature scaling.
2. **Threshold Determination:** Cutoffs are determined via the 99th percentile score calibration on a held-out reference partition of normal traffic ($FPR_{\text{target}} \approx 1.0\%$). No attack records are used to tune decision thresholds.
3. **Feature Selection:** Common feature schema (45 continuous features) is frozen based on physical protocol semantics and collinearity audits ($r < 0.98$), never by supervised mutual information or label-correlated importance.
4. **Post-Hoc Reporting:** Classification metrics (Recall per attack class, False Positive Rate, AUC-ROC, PR-AUC) are computed post-hoc solely for offline diagnostic comparison across experiments.

```mermaid
flowchart TD
    subgraph S7_Pipeline ["Stage 7 Pure Unsupervised Pipeline Architecture"]
        direction TB
        D1["AWID2 Normal Traffic<br/>(802.11n, 50k samples)"]
        D2["AWID3 Normal Traffic<br/>(802.11ac, 50k samples)"]
        
        HARMONIZER["Cross-Dataset Feature Harmonizer<br/>(45 Common Features, RobustScaler on Cat B)"]
        D1 --> HARMONIZER
        D2 --> HARMONIZER
        
        TRAIN_SET["Unified Normal Training Tensor<br/>(100k Unlabeled Normal Vectors)"]
        HARMONIZER --> TRAIN_SET
        
        subgraph MODELS ["Candidate Model Suite"]
            M1["Level A: Isolation Forest<br/>(100 Trees, max_samples=256)"]
            M2["Level B: PCA Reconstruction<br/>(95% Variance Threshold)"]
            M3["Deep Autoencoder<br/>(32-16-8-16-32 Bottleneck)"]
            M4["DualDetector Arbitrated<br/>(Production Architecture)"]
        end
        
        TRAIN_SET --> MODELS
        
        REF_CALIB["Reference Normal Calibration<br/>(Held-out 10k Normal Set)"]
        MODELS --> REF_CALIB
        
        THRESHOLD["99th-Percentile Anomaly Cutoff<br/>(Enforces <= 1.0% FPR)"]
        REF_CALIB --> THRESHOLD
        
        EVAL_AWID2["AWID2 Evaluation Set<br/>(All Attack Types + Normal)"]
        EVAL_AWID3["AWID3 Evaluation Set<br/>(13 Attack Types + Normal)"]
        
        THRESHOLD --> EVAL_AWID2
        THRESHOLD --> EVAL_AWID3
        
        BENCHMARK["Post-Hoc Benchmark Report<br/>(In-Domain vs Cross-Domain Generalization)"]
        EVAL_AWID2 --> BENCHMARK
        EVAL_AWID3 --> BENCHMARK
    end
```

---

## 3. The 6-Experiment Comparative Matrix (Experiments A through F)

To test the hypothesis systematically, Stage 7 defines 6 distinct experiments:

| Exp ID | Experiment Name | Training Data ($X_{\text{train}}$) | Feature Adaptation Strategy | Test Sets ($X_{\text{test}}$) | Scientific Goal |
|:---|:---|:---|:---|:---|:---|
| **EXP-A** | **AWID2 Baseline** | AWID2 Normal (50,000) | Standard Scaler (45 features) | AWID2 Test, AWID3 Test | Measure pure AWID2 performance and zero-shot baseline on AWID3 |
| **EXP-B** | **AWID3 Baseline** | AWID3 Normal (50,000) | Standard Scaler (45 features) | AWID3 Test, AWID2 Test | Measure pure AWID3 performance and zero-shot baseline on AWID2 |
| **EXP-C** | **Naive Pooled** | AWID2 (50k) + AWID3 (50k) | Unadapted Naive Concatenation | AWID2 Test, AWID3 Test | Test whether unaligned cross-dataset pooling causes boundary distortion |
| **EXP-D** | **Zero-Shot Transfer (AWID2 $\rightarrow$ AWID3)** | AWID2 Normal (50,000) | Invariant Subset (19 Cat A features) | AWID3 Test | Quantify protocol drift penalty and evaluate invariant transferability |
| **EXP-E** | **Zero-Shot Transfer (AWID3 $\rightarrow$ AWID2)** | AWID3 Normal (50,000) | Invariant Subset (19 Cat A features) | AWID2 Test | Test whether modern 802.11ac models can catch legacy WEP injection attacks |
| **EXP-F** | **Domain-Adapted Harmonized** | AWID2 (50k) + AWID3 (50k) | RobustScaler / Quantile Harmonization | AWID2 Test, AWID3 Test | Prove whether scale-adapted combined training outperforms EXP-A, B, and C |

---

## 4. Evaluated Attack Matrix & Specific Hypotheses

### 4.1 In-Domain vs Cross-Domain Evaluation Scope:
- **AWID2 Test Suite (575,643 packets):**
  - Normal traffic: 530,785
  - Impersonation: `hirte` (19,089), `evil_twin` (611), `cafe_latte` (379), `power_saving` (165)
  - Injection: `arp` (13,644), `chop_chop` (2,871), `fragmentation` (167)
  - Flooding: `deauthentication` (4,445), `cts` (1,759), `beacon` (599), `amok` (477), `probe_request` (369), `rts` (199), `disassociation` (84)
- **AWID3 Test Suite (Stratified 100,000 packets across 13 categories):**
  - Floods / DoS: `Deauth`, `Disas`, `(Re)Assoc`, `SSDP`
  - Handshake / Vulnerability: `Krack`, `Kr00k`, `Rogue_AP`, `Evil_Twin`
  - High-Layer Wi-Fi Abuse: `SSH`, `Botnet`, `Malware`, `SQL_Injection`, `Website_spoofing`

### 4.2 Critical Technical Vulnerability to Test:
- **The Unsupervised Injection Blind Spot:**  
  AWID2 injection attacks (`arp`, `chop_chop`, `fragmentation`) show $<1\%$ recall on baseline models because frames look like normal encrypted data. Does combining with AWID3's diverse high-volume background traffic improve or further blind the models to these attacks?
- **Protocol Rate Mismatch:**  
  AWID3 datarates reach 866.7 Mbps while AWID2 peaks at 54.0 Mbps. In naive EXP-C, does the model flag all AWID3 data as anomalous, or does RobustScaler in EXP-F successfully eliminate this false positive source?

---

## 5. Candidate Model Architectures & Parameter Prescriptions

All models are trained with fixed seeds (`random_state=42`) for 100% reproducibility:

1. **Isolation Forest (Level A Tree Model):**
   - Estimators: $n=100$, sub-sampling size: 256 samples per tree.
   - Contamination parameter: `0.01` (1% nominal baseline outlier rate).
   - Scoring: Inverse path length normalized across isolation depths.
2. **PCA Reconstruction Detector (Level B Linear Reconstruction):**
   - Component Selection: Cumulative explained variance threshold $\ge 95\%$.
   - Scoring: Squared reconstruction error $\| \mathbf{x} - \hat{\mathbf{x}} \|^2$ normalized by residual variance.
3. **Deep Multi-Layer Autoencoder (Nonlinear Reconstruction):**
   - Architecture: $45 \rightarrow 32 \rightarrow 16 \rightarrow 8 \rightarrow 16 \rightarrow 32 \rightarrow 45$.
   - Activation: LeakyReLU ($\alpha=0.1$) to prevent dying neurons; Linear output.
   - Optimizer: Adam ($\text{lr}=10^{-3}$, weight decay $= 10^{-5}$), batch size 256, 15 epochs with early stopping.
4. **DualDetector Arbitrated (Production Architecture):**
   - Arbitrator: Maximum scaled percentile score from Level A (Isolation Forest) and Level B (PCA Reconstruction).
   - High alert triggered if either detector identifies statistically significant deviance.

---

## 6. Execution Guardrail & Computational Protection

```
========================================================================================
MANDATORY EXECUTION GUARDRAIL
----------------------------------------------------------------------------------------
In accordance with the project governance rules:
- Audits and feature compatibility verifications are COMPLETED.
- Schema definitions and unit validation tests are COMPLETED (100% pass).
- Experimental configuration is STAGED under experiments/stage_7/configs/.
- Heavy model training MUST NOT be executed until this design plan has been reviewed 
  and authorized by the user.
========================================================================================
```

---

## 7. Deliverables and Reporting Milestones

Upon authorization to proceed with training:
1. `experiments/stage_7/scripts/train_stage_7.py`: Fast batch sampling and multi-experiment runner.
2. `experiments/stage_7/scripts/evaluate_stage_7.py`: Comprehensive offline evaluator generating detailed confusion matrices, per-attack recall tables, and drift comparisons.
3. `experiments/stage_7/reports/STAGE_7_FINAL_EXPERIMENT_REPORT.md`: Complete comparative analysis across Experiments A–F with definitive PASS/FAIL verdict.
4. Artifact Preservations: Candidate models saved under `experiments/stage_7/models/`. Baseline Stage 5 models remain frozen and untouched.
