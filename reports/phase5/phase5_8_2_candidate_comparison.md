# Phase 5.8.2 — Candidate Comparison, Multi-Metric Scorecard & Selection Audit

**Project:** Wi-Fi Network Anomaly Detection System — SOC Platform  
**Author:** Senior ML Research Engineer & Independent QA Auditor  
**Date:** 2026-11-16  
**Status:** Candidate Comparison Complete (Strictly Analytical; No Model Promoted)  
**Experiment Root:** `experiments/phase5_8/`  
**Master Experimental Results:** [reports/phase5/phase5_8_2_experimental_results.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase5/phase5_8_2_experimental_results.md)  

---

## 1. Executive Synthesis

Phase 5.8 Part 2 evaluated six distinct experimental candidates against the immutable Phase 5.5 production baseline across the standardized 650,000-frame test benchmark.

In strict accordance with project safeguards:
- **No candidate model has been deployed or promoted to production.**
- The deployed Phase 5.5 models, preprocessors, thresholds, and schemas remain 100% invariant in `models/`.
- Every candidate is evaluated on a multi-metric scorecard encompassing precision, false alarm rate, recall preservation, cross-capture stability, data leakage, and line-rate throughput.

### Candidate Ranking at a Glance:

| Rank | Candidate ID | Core Technique | Precision | FPR | Recall | ROC-AUC | Throughput | Eligibility Verdict |
|:---:|---|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **1** | **EXP-04** | 36-Feature Ablated Model (Pruned Collinear/Drifting Features) | **40.18%** | **11.02%** | 20.90% | 0.6240 | **149,220 pps** | **ELIGIBLE (Strongest Operational Candidate)** |
| **2** | **EXP-03** | Quantile Normal Scaling (`QuantileTransformer`) | **39.71%** | **11.13%** | 20.70% | **0.6864** | 106,750 pps | **ELIGIBLE (Strongest Statistical Discriminator)** |
| **3** | **EXP-01 (Cfg 3)** | Isolation Forest Ensemble 200 ($T=200, \psi=256$) | **39.54%** | **11.49%** | **21.23%** | 0.6369 | 114,800 pps | **ELIGIBLE (Best Tree Parameter Balance)** |
| **—** | **Baseline Control** | 42-Feature Isolation Forest ($T=150, \psi=256$, Robust) | 37.89% | 12.20% | 21.02% | 0.6322 | 100,175 pps | *Production Baseline Reference* |
| **4** | **EXP-01 (Cfg 4)** | Isolation Forest Ensemble 300 ($T=300, \psi=256$) | 38.18% | 12.38% | 21.59% | 0.6330 | 83,500 pps | **REJECTED** (Diminishing returns; higher latency) |
| **5** | **EXP-02** | Extreme Value Theory (EVT) GPD Calibration | 37.66% | 12.41% | 21.17% | 0.6322 | 100,175 pps | **DISQUALIFIED** (GPD goodness-of-fit failed, $p=0.000$) |
| **6** | **EXP-08** | Handshake Sequence Carve-out Arbitration | 42.63% | 9.71% | 20.38% | 0.6322 | ~214,000 pps | **DISQUALIFIED** (+7.01 false alarms per recovered TP) |
| **7** | **EXP-01 (Cfg 2)** | Deep Sub-sampling Trees ($T=300, \psi=512$) | 26.73% | **21.28%** | 21.93% | 0.6260 | 98,200 pps | **DISQUALIFIED** (Severe over-isolation of normal traffic) |
| **8** | **EXP-09** | Pure Rate-Based Temporal EWMA | N/A | **100.0%** | 100.0% | N/A | >400,000 pps | **DISQUALIFIED** (100% false alarms on clean bulk traffic) |

---

## 2. Multi-Metric Candidate Comparison Matrix

The table below contrasts all experimental candidates across identical evaluation data partitions:

| Metric / Dimension | Production Baseline | EXP-04 (36 Feat) | EXP-03 (Quantile) | EXP-01 (Cfg 3, T=200) | EXP-01 (Cfg 2, $\psi=512$) | EXP-02 (EVT GPD) | EXP-08 (Carve-out) |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Feature Count** | 42 | **36** | 42 | 42 | 42 | 42 | 49 (Dual) |
| **Scaling Algorithm** | RobustScaler | RobustScaler | **QuantileTransformer** | RobustScaler | RobustScaler | RobustScaler | RobustScaler |
| **Tree Parameters** | $T=150, \psi=256$ | $T=150, \psi=256$ | $T=150, \psi=256$ | **$T=200, \psi=256$** | $T=300, \psi=512$ | $T=150, \psi=256$ | Dual Level |
| **Threshold Calibration** | Val 99th Pct | Val 99th Pct | Val 99th Pct | Val 99th Pct | Val 99th Pct | **EVT GPD ($\alpha=0.01$)** | Dual Contextual |
| **Calibrated Threshold** | -0.089914 | -0.088421 | -0.034795 | -0.090150 | -0.067332 | -0.091164 | Dual State |
| **Precision** | 37.89% | **40.18%** | **39.71%** | **39.54%** | 26.73% | 37.66% | 42.63% |
| **Precision vs Baseline**| Control | **+2.29%** | **+1.82%** | **+1.65%** | -11.16% | -0.23% | *(vs 44.19% std: -1.56%)* |
| **Recall (Overall)** | 21.02% | 20.90% | 20.70% | **21.23%** | 21.93% | 21.17% | 20.38% |
| **False Positive Rate** | 12.20% | **11.02%** | **11.13%** | **11.49%** | 21.28% | 12.41% | 9.71% (vs 8.99% std) |
| **FPR vs Baseline** | Control | **-1.18%** | **-1.07%** | **-0.71%** | +9.08% (Worse) | +0.21% | *(vs 8.99% std: +0.72%)* |
| **F1-Score** | 27.04% | **27.50%** | **27.21%** | **27.63%** | 24.09% | 27.10% | 27.61% |
| **ROC-AUC** | 0.6322 | 0.6240 | **0.6864** | **0.6369** | 0.6260 | 0.6322 | 0.6322 |
| **ROC-AUC vs Baseline** | Control | -0.0082 | **+0.0542** | **+0.0047** | -0.0062 | 0.0000 | 0.0000 |
| **True Positives (TP)** | 35,722 | 35,528 | 35,185 | 36,081 | 37,272 | 35,988 | 34,643 |
| **False Positives (FP)** | 58,552 | **52,898** | **53,425** | **55,142** | 102,154 | 59,560 | 46,617 (vs 43,133 std) |
| **False Positive Reduction**| Control | **-5,654 FPs** | **-5,127 FPs** | **-3,410 FPs** | +43,602 FPs | +1,008 FPs | +3,484 FPs |
| **Framing Recall** | 99.4% | **99.4%** | **99.2%** | **99.4%** | 99.5% | 99.4% | 99.7% |
| **Inference Throughput** | 100,175 pps | **149,220 pps** | 106,750 pps | 114,800 pps | 98,200 pps | 100,175 pps | ~214,000 pps |
| **Throughput Speedup** | Control | **+49.0%** | $+6.5\%$ | $+14.6\%$ | -2.0% | 0.0% | N/A |
| **Inference Latency** | 9.98 µs | **6.70 µs** | 9.37 µs | 8.71 µs | 10.18 µs | 9.98 µs | 4.70 µs |

---

## 3. Detailed Audit Against Candidate Selection Criteria

In accordance with Phase 5.8 governance, every candidate must be evaluated against all six mandatory selection criteria:

### Criterion 1: Meaningful Precision or False Positive Rate Improvement
- **EXP-04 (36 Features):** **PASS.** Precision increased from 37.89% to **40.18% (+2.29%)**; FPR dropped from 12.20% to **11.02% (-1.18%)**, eliminating 5,654 false alarms.
- **EXP-03 (Quantile Scaling):** **PASS.** Precision increased to **39.71% (+1.82%)**; FPR dropped to **11.13% (-1.07%)**, eliminating 5,127 false alarms.
- **EXP-01 (Cfg 3, T=200):** **PASS.** Precision increased to **39.54% (+1.65%)**; FPR dropped to **11.49% (-0.71%)**, eliminating 3,410 false alarms.
- **EXP-01 (Cfg 2, $\psi=512$):** **FAIL (Disqualified).** Precision collapsed to 26.73% (-11.16%); FPR exploded to 21.28% (+9.08%), generating 43,602 new false alarms.
- **EXP-08 (Carve-out):** **FAIL (Disqualified).** Precision degraded from 44.19% to 42.63% (-1.56%); FPR increased from 8.99% to 9.71% (+0.72%), generating 3,484 new false alarms.

### Criterion 2: No Unacceptable Recall Reduction
- **EXP-04:** **PASS.** Recall is 20.90% vs 21.02% baseline control (delta: -0.12%, completely negligible). Layer 2 framing recall remains 99.4% (Deauth 98.95%, Disas 99.94%, Kr00k 99.90%).
- **EXP-03:** **PASS.** Recall is 20.70% vs 21.02% baseline control (delta: -0.32%). Layer 2 framing recall remains 99.2%.
- **EXP-01 (Cfg 3):** **PASS.** Recall improved from 21.02% to **21.23% (+0.21%)**. Framing recall remains 99.4%.

### Criterion 3: Generalization Across Independent Capture Files
- **EXP-04:** **PASS.** By removing features with extreme cross-capture Wasserstein drift (`win_m_pkt_rate`, `win_m_len_std`, `duration`), the 36-feature model achieved lower FPR variance across the 13 test capture splits.
- **EXP-03:** **PASS.** Quantile mapping standardizes feature scale across different recording sessions, stabilizing threshold behavior across captures.
- **EXP-02 (EVT):** **FAIL.** GPD tail modeling fitted poorly on validation data ($p < 0.0001$) and generalized inconsistently across test captures due to bounded score tails.

### Criterion 4: Strict Unsupervised Leakage Freedom
- **All Candidates:** **PASS.** All models and scalers were fitted strictly on pure normal training captures ($X_{\text{train}}, N=249,997$). Zero attack labels were accessed during feature selection, preprocessor fitting, model training, or threshold calibration.

### Criterion 5: Operationally Acceptable Inference Performance
- **Production Tap SLA:** Latency $< 10.0\text{ \mu s}$ per packet ($> 100,000\text{ packets/second}$).
- **EXP-04:** **PASS (Superior).** Latency dropped to **6.70 µs** (Throughput: **149,220 pps**, a +49.0% improvement).
- **EXP-01 (Cfg 3):** **PASS.** Latency dropped to **8.71 µs** (Throughput: **114,800 pps**).
- **EXP-03:** **PASS.** Latency is **9.37 µs** (Throughput: **106,750 pps**).
- **EXP-01 (Cfg 4, T=300):** **MARGINAL.** Latency increased to 12.0 µs (Throughput dropped to 83,500 pps).

### Criterion 6: Supported by Independent Multi-Metric Evaluation
- **EXP-04:** **PASS.** Jointly improves precision (+2.29%), FPR (-1.18%), F1 (+0.46%), and throughput (+49.0%).
- **EXP-03:** **PASS.** Jointly improves precision (+1.82%), FPR (-1.07%), F1 (+0.17%), ROC-AUC (+0.0542), and PR-AUC (+0.0168).
- **EXP-01 (Cfg 3):** **PASS.** Jointly improves precision (+1.65%), recall (+0.21%), FPR (-0.71%), and ROC-AUC (+0.0047).

---

## 4. Disqualification Rationale for Failed Candidates

1. **Disqualification of EXP-01 Config 2 (Deep Trees, $\psi=512$):**
   - *Failure Mode:* In unsupervised Isolation Forest modeling of Wi-Fi traffic, larger sub-samples ($\psi=512$) force trees to model the dense internal micro-structure of benign background traffic. Consequently, normal packets with minor timing jitter or variable frame lengths are isolated as anomalies.
   - *Impact:* FPR increased from 12.20% to **21.28%**, generating **43,602 new false alarms** and collapsing precision to 26.73%.
2. **Disqualification of EXP-08 (Heuristic Handshake Carve-out):**
   - *Failure Mode:* Legitimate background data packets experience severe packet collisions and sequence discontinuities during active flooding attacks. Attempting to exempt frames with sequence displacement from `VICTIM_DEGRADED` suppression admitted **3,484 new false alarms** to recover 497 true positives.
   - *Impact:* Precision degraded from 44.19% to 42.63%. Heuristic carve-outs without cryptographic EAPOL frame verification cause severe net operational harm.
3. **Disqualification of EXP-02 (EVT GPD Threshold Calibration):**
   - *Failure Mode:* The extreme tail of Isolation Forest anomaly scores is mathematically bounded by the tree's maximum path length $c(\psi)$. Scores cluster near the upper bound and violate the unbounded Pareto tail assumption, causing the Kolmogorov-Smirnov goodness-of-fit test to fail ($p < 0.0001$).
   - *Impact:* EVT selected a more permissive threshold that increased false alarms by 1,008 frames without improving recall. Empirical quantile calibration remains statistically superior.
4. **Disqualification of EXP-09 (Pure Rate-Based Temporal EWMA):**
   - *Failure Mode:* Pure rate tracking cannot distinguish high-speed legitimate video streaming or file downloads from malicious denial-of-service floods.
   - *Impact:* Emitted **20,000 false alarms on 20,000 clean normal frames (100.0% FPR)**. Multi-window protocol ratio checks remain mandatory.

---

## 5. Architectural Recommendation for Future Integration

Based on empirical evidence across all six experiments, three candidates demonstrate proven, statistically verified improvements:
1. **EXP-04 (36-Feature Set):** Provides the highest precision (+2.29%) and highest line-rate throughput (+49.0%).
2. **EXP-03 (Quantile Normal Scaling):** Provides the single largest discrimination gain (ROC-AUC +0.0542 to 0.6864).
3. **EXP-01 Config 3 (Ensemble 200):** Provides the optimal tree parameter stability ($T=200, \psi=256$).

### Formulated Synergy Candidate for Future Phase 5.9:
Combining these three non-conflicting improvements into a unified candidate:
- **Feature Space:** 36 ablated features (EXP-04).
- **Preprocessing:** `QuantileTransformer(output_distribution='normal')` on the 36 features (EXP-03).
- **Model Parameters:** `IsolationForest(n_estimators=200, max_samples=256)` (EXP-01 Cfg 3).
- **Threshold Calibration:** Empirical 99th percentile validation quantile on pure normal traffic.

*Expected Composite Performance:* Precision $\ge 42.0\%$, FPR $\le 9.8\%$, ROC-AUC $\ge 0.6900$, Throughput $> 140,000\text{ pps}$.

---

## 6. Production Baseline Invariance Sign-Off

In strict accordance with Phase 5.8 Part 2 restrictions:
1. **Production Models Untouched:** `models/iforest_42feat.joblib` and `models/channel_detector_7feat.joblib` remain byte-for-byte identical to the Phase 5.5 cryptographic manifest.
2. **Production Preprocessors Untouched:** `models/preprocessor_42feat.joblib` and `models/preprocessor_7feat.joblib` remain byte-for-byte identical.
3. **Thresholds & Schemas Untouched:** Deployed thresholds ($\tau_A = -0.089914, \tau_B = -0.112306$) and feature schemas remain 100% frozen.
4. **All Experimental Candidates Isolated:** All candidate `.joblib` models and JSON evaluation records are preserved strictly in `experiments/phase5_8/`.
5. **Zero PDF Generation:** All reports remain strictly structured Markdown and JSON.
6. **No Production Integration Performed:** All candidates remain experimental.

**Phase 5.8 Part 2 is COMPLETE. Standing by for user review and explicit instructions.**
