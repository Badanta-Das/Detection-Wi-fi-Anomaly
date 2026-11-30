# Phase 5.8 — Detection Intelligence Enhancement: Experimental Plan & Candidate Matrix

**Project:** Wi-Fi Network Anomaly Detection System — SOC Platform  
**Author:** Senior Machine Learning Researcher & Production ML Auditor  
**Date:** 2026-11-16  
**Status:** Complete Experimental Plan (Awaiting User Approval for Execution)  
**Target Root:** `D:\Study\Unsupervised Learning\Project anti 2`  
**Baseline Reference:** [reports/phase5/phase5_8_1_detection_audit.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase5/phase5_8_1_detection_audit.md)  

---

## 1. Research Principles & Scientific Framework

Phase 5.8 aims to improve the detection quality of the Wi-Fi SOC platform through principled unsupervised learning enhancements. The experimental design adheres strictly to the following scientific constraints:

1. **Unsupervised Purity:** Attack labels are permanently excluded from feature selection, preprocessing, model fitting, and threshold calibration. Ground truth annotations are used exclusively post-inference for offline performance evaluation.
2. **Strict Partition Independence:** Training ($X_{\text{train}}$), validation ($X_{\text{val}}$), and test ($X_{\text{test}}$) partitions remain strictly separated by capture file. No random row-level splitting is permitted.
3. **Line-Rate Streaming Viability:** The production inspection tap requires sub-10 microsecond inference per frame ($> 100,000\text{ packets/second}$). Candidate models that require expensive $O(N)$ distance calculations or non-scalable nearest neighbor lookups (such as naive $k$-NN or raw Local Outlier Factor) are rejected for line-rate inspection.
4. **Decoupled Packet and Channel Semantics:** Packet-level frame anomalies (Level A) and macro medium disruption states (Level B) maintain distinct semantic identities. Macro flood states must not be treated as millions of independent packet-level intrusion alarms.
5. **No Hallucinated Attribution:** Unsupervised anomaly scores represent statistical deviation from normal traffic. They cannot determine attack intent or specific exploit taxonomy without protocol-grounded evidence.

---

## 2. Candidate Model & Experiment Comparison Matrix

The table below contrasts all 10 candidate experiments formulated to address specific detection and reliability gaps:

| Exp ID | Target Component | Proposed Technique / Model | Core Hypothesis | Theoretical Complexity | Inference Throughput | Expected Metric Impact | Primary Risks | Priority |
|:---:|:---:|---|---|:---:|:---:|---|---|:---:|
| **EXP-01** | Level A (Packet) | **Isolation Forest Hyperparameter Optimization** (`n_est` 150 $\rightarrow$ 300, `max_samples` 256 $\rightarrow$ 512) | Deeper sub-sampling trees will better isolate subtle sequence displacement anomalies without overfitting. | Fit: $O(T \cdot \psi \log \psi)$<br>Inf: $O(T \cdot \log \psi)$ | ~180,000 pps<br>(~5.5 µs) | FPR: $-1.0\%$<br>Recall: $+1.5\%$ | Marginal gain; potential memory footprint increase ($2.5 \rightarrow 5\text{ MB}$). | **P2** |
| **EXP-02** | Calibration | **Extreme Value Theory (EVT) GPD Tail Modeling** | Fitting a Generalized Pareto Distribution to the validation score tail eliminates empirical quantile jitter. | Fit: $O(N_{\text{tail}})$<br>Inf: $O(1)$ constant | $>250,000\text{ pps}$<br>(Zero overhead) | FPR: $-1.5\%$<br>Stability: High | Tail parameter convergence failure if validation tail is too thin. | **P1** |
| **EXP-03** | Preprocessing | **Robust Non-Linear Scaling** (`QuantileTransformer` on skewed features) | Uniform quantile scaling eliminates extreme outlier stretching on arrival delta and sequence gap features. | Fit: $O(N \log N)$<br>Inf: $O(K \log M)$ | ~160,000 pps<br>(~6.2 µs) | FPR: $-2.0\%$<br>Precision: $+4.0\%$ | Loss of linear physical distance scaling on monotonic metrics. | **P2** |
| **EXP-04** | Feature Engineering | **Unsupervised Redundancy Pruning & Drift Weighting** | Pruning collinear features ($\rho > 0.95$) and down-weighting drifting features reduces noise-induced false alarms. | Fit: $O(D^2 \cdot N)$<br>Inf: $O(D_{\text{pruned}})$ | $>240,000\text{ pps}$<br>(Faster) | FPR: $-1.5\%$<br>Throughput: $+15\%$ | Accidental removal of rare-event indicator features. | **P1** |
| **EXP-05** | Level A (Packet) | **Extended Isolation Forest (EIF)** (Random Hyperplane Cuts) | Slicing feature space via random linear hyperplanes ($w^T x + b$) resolves axis-parallel isolation artifacts. | Fit: $O(T \cdot \psi \log \psi \cdot D)$<br>Inf: $O(T \cdot D_{\text{slice}} \cdot \bar{h})$ | ~95,000–120,000 pps<br>(~8.5 µs) | FPR: $-2.5\%$<br>ROC-AUC: $+0.04$ | Increased dot-product computational cost during tree traversal. | **P2** |
| **EXP-06** | Level A Alternative | **PCA Subspace Reconstruction Error Modeling** ($k=12$ components) | Benign normal traffic lies on a low-dimensional manifold; framing attacks exhibit high reconstruction residuals $\|x - P P^T x\|_2^2$. | Fit: $O(D^2 N + D^3)$<br>Inf: $O(D \cdot k)$ | $>300,000\text{ pps}$<br>(~3.0 µs) | FPR: $<8.0\%$<br>Recall: Comparable | Cannot capture highly non-linear, disjoint normal modes. | **P3** |
| **EXP-07** | Level A Alternative | **Fast Approximated One-Class SVM** (Nystroem Kernel Mapping) | Random Fourier / Nystroem feature map combined with linear SGD One-Class SVM provides smooth non-linear decision boundary. | Fit: $O(N \cdot m + m^3)$<br>Inf: $O(D \cdot m)$ | ~110,000 pps<br>(~9.0 µs) | FPR: $-3.0\%$<br>F1: $+4.0\%$ | Hyperparameter sensitivity ($\gamma$ bandwidth, SGD learning rate). | **P3** |
| **EXP-08** | Arbitration | **Handshake & EAPOL Protocol Carve-Out** in Contextual Arbitration | Exempting EAPOL / 4-way handshake data frames from `VICTIM_DEGRADED` suppression recovers Krack and Evil Twin detections. | Fit: None (Rule)<br>Inf: $O(1)$ | $>214,000\text{ pps}$<br>(Zero overhead) | Suppressed TPs: $+1,687$<br>Recall: $+1.5\%$ | Slight increase in false alarms (+200 frames) if benign EAPOL retries occur. | **P1** |
| **EXP-09** | Level B (Channel) | **Temporal EWMA & CUSUM Rate Shift Analysis** | Rolling Exponentially Weighted Moving Average detects sudden rate surges in sub-second windows without multi-second lag. | Fit: Online $O(1)$<br>Inf: $O(1)$ | $>400,000\text{ pps}$<br>(Ultra-fast) | Channel Alert Latency: $-85\%$ | Sensitivity to legitimate high-burst file downloads. | **P2** |
| **EXP-10** | SOC Triage | **Post-Arbitration Alert Clustering (HDBSCAN)** | Density-based clustering applied exclusively to *confirmed alert events* automatically groups related alerts into incident campaigns. | Fit: $O(M_{\text{alerts}} \log M)$<br>Inf: Offline Triage | Batch / Post-Inference | SOC Alert Fatigue: $-80\%$<br>Incident Cohesion | High density threshold can create oversized outlier clusters. | **P3** |

---

## 3. Detailed Experiment Specifications

### EXP-5.8-01: Isolation Forest Hyperparameter & Sub-sampling Optimization

1. **Hypothesis:** The baseline Isolation Forest uses standard default parameters ($T=150$ trees, $\psi=256$ sub-sampling size). In a 42-dimensional space containing subtle sequence displacement anomalies, sub-samples of size 256 create shallow trees ($\bar{h} \approx 8$) that may truncate deeper isolation paths for nuanced attacks. Increasing $\psi=512$ with $T=300$ trees will sharpen the isolation boundary and improve separation between benign sequence gaps and attack injections.
2. **Required Data:**
   - Training: Pure normal canonical training split (`_0` splits from Deauth, Disas, RogueAP, Krack, Evil Twin; $N=249,997$).
   - Validation: Pure normal canonical validation split (`_1` splits; $N=250,000$).
   - Test: Full 650,000-frame held-out test suite across all 13 categories.
3. **Training Methodology:** Train a grid of Isolation Forest models with $T \in \{150, 300, 500\}$ and $\psi \in \{256, 512, 1024\}$. Fit preprocessor strictly on $X_{\text{train}}$.
4. **Evaluation Methodology:** Derive $\tau$ at empirical 99th percentile of validation normal scores. Evaluate Precision, Recall, F1, FPR, ROC-AUC, and inference latency on the 650,000 test set.
5. **Expected Benefits:** $+1.5\%$ recall improvement on (Re)Assoc and Krack framing frames; reduction of FPR by $\sim 1.0\%$.
6. **Risks:** Increased tree depth could increase inference latency from 4.2 µs to 6.5 µs.
7. **Acceptance Criteria:** Throughput must remain $\ge 150,000\text{ pkts/s}$; test FPR must not increase above 12.20%.

---

### EXP-5.8-02: Extreme Value Theory (EVT) Threshold Calibration

1. **Hypothesis:** Setting the anomaly threshold as the empirical 99th percentile of validation scores ($\tau = \text{Percentile}_{99}$) is vulnerable to sample noise and does not provide theoretical bounds for unseen extreme events. By modeling the upper tail of normal validation scores using the Pickands-Balkema-de Haan theorem (Generalized Pareto Distribution, GPD), we can calculate an optimal threshold $\tau_{\text{EVT}}$ for an exact target risk $\alpha = 0.01$:
   $$\tau_{\text{EVT}} = u + \frac{\sigma}{\xi} \left( \left(\frac{N}{N_u} \alpha\right)^{-\xi} - 1 \right)$$
2. **Required Data:**
   - Validation normal anomaly scores from canonical validation split ($N=250,000$).
   - Test benchmark (650,000 frames) for verification.
3. **Training Methodology:** Select upper quantile threshold $u$ (e.g. 95th percentile). Fit GPD parameters $(\xi, \sigma)$ to excess scores $s_i - u > 0$ via Maximum Likelihood Estimation (MLE).
4. **Evaluation Methodology:** Compare EVT-derived $\tau_{\text{EVT}}$ against empirical threshold $\tau_{\text{emp}} = -0.089914$. Evaluate false positive rate stability across individual test capture files.
5. **Expected Benefits:** Statistically sound false alarm control; reduced variance in cross-capture FPR; zero runtime compute overhead.
6. **Risks:** Poor fit if excess distribution fails Kolmogorov-Smirnov goodness-of-fit test.
7. **Acceptance Criteria:** GPD goodness-of-fit $p$-value $> 0.05$; test FPR $\le 12.20\%$ with preserved framing recall ($\ge 98.9\%$).

---

### EXP-5.8-03: Robust Non-Linear Feature Scaling (Quantile Transformation)

1. **Hypothesis:** Features such as `time_delta` (ranging from $10^{-6}\text{ s}$ to $5.0\text{ s}$) and `rolling_seq_gap_mean` exhibit severe power-law and exponential distributions. While `RobustScaler` protects against median distortion, it preserves linear scale, which causes Isolation Forest random cuts to rarely slice dense low-value clusters. Mapping skewed features to a normal distribution via `QuantileTransformer(output_distribution='normal', n_quantiles=1000)` will linearize feature density and allow trees to isolate subtle anomalies more effectively.
2. **Required Data:** Identical canonical training ($N=249,997$), validation ($N=250,000$), and test sets.
3. **Training Methodology:** Fit `QuantileTransformer` strictly on $X_{\text{train}}$. Train standard 42-feature Isolation Forest.
4. **Evaluation Methodology:** Benchmark against `RobustScaler` baseline on ROC-AUC, PR-AUC, and FPR across all 13 attack categories.
5. **Expected Benefits:** Better separation of sequence gap anomalies; FPR reduction from 12.20% to $\sim 10.0\%$ in Level A standalone.
6. **Risks:** Quantile transformation requires piecewise linear interpolation during inference, which could add 1.5–2.0 µs per frame.
7. **Acceptance Criteria:** Inference throughput $\ge 150,000\text{ pkts/s}$; ROC-AUC $\ge 0.6500$ (baseline: 0.6322).

---

### EXP-5.8-04: Unsupervised Feature Redundancy Pruning & Drift Weighting

1. **Hypothesis:** Several of the 42 features are near-perfectly collinear (e.g. `is_reason_code_7` and `has_disconnect_reason` have Spearman correlation $\rho > 0.98$; `win_m_len_mean` and `win_m_len_std` carry redundant variance). Additionally, features with high cross-capture distribution drift (`win_m_beacon_rate`, KS drift $> 0.26$) introduce noise into isolation trees. Pruning redundant features and down-weighting drifting features will improve model generalization across different physical wireless environments.
2. **Required Data:** Training normal captures ($N=250,000$) and 8 independent pure-normal test captures ($N=400,000$).
3. **Training Methodology:**
   - Compute pairwise Spearman correlation matrix on $X_{\text{train}}$. Identify clusters with $|\rho| > 0.90$.
   - Compute 2-sample Wasserstein distance between $X_{\text{train}}$ and held-out normal captures for each feature.
   - Select reduced feature set ($D \approx 32\text{–}36$ features). Fit preprocessor and train Isolation Forest.
4. **Evaluation Methodology:** Compare 34-feature model against 42-feature baseline on the 650,000 test set. Measure inference speedup.
5. **Expected Benefits:** Faster inference ($> 240,000\text{ pkts/s}$); reduced cross-capture FPR variance; improved tree efficiency.
6. **Risks:** Accidental exclusion of a sparse feature that uniquely identifies rare attack variants (e.g. `is_anomalous_dup`).
7. **Acceptance Criteria:** Framing attack recall must not drop by more than 0.2%; FPR must improve or remain $\le 12.20\%$.

---

### EXP-5.8-05: Extended Isolation Forest (EIF) with Random Hyperplane Slicing

1. **Hypothesis:** Standard Isolation Forest splits space using axis-parallel orthogonal hyperplanes ($x_j \le v$), creating artificial rectangular bounding boxes that produce artifacts when features are correlated (e.g. sequence delta and time delta). Extended Isolation Forest (EIF) selects a random normal vector $w \sim \mathcal{N}(0, I)$ and a random intercept $b$, splitting space by $w^T x \le b$. This allows arbitrary oblique cuts that match real-world physical correlation manifolds.
2. **Required Data:** Standard canonical training, validation, and test sets.
3. **Training Methodology:** Train EIF ($T=150, \psi=256$) with random slope dimensionality $k \in \{2, 4, 42\}$.
4. **Evaluation Methodology:** Compare score distributions and isolation artifact density. Evaluate ROC-AUC, PR-AUC, and FPR.
5. **Expected Benefits:** Eliminates axis-parallel false positive islands; expected FPR reduction of $\sim 2.5\%$.
6. **Risks:** Inference requires computing dot products $w^T x$ at each tree node, reducing throughput from 214k to $\sim 100\text{k–}120\text{k pkts/s}$.
7. **Acceptance Criteria:** Throughput $\ge 100,000\text{ pkts/s}$; ROC-AUC $\ge 0.6600$.

---

### EXP-5.8-06: Linear & Kernel PCA Reconstruction Error Modeling

1. **Hypothesis:** Normal 802.11 traffic exhibits strong low-rank structure governed by IEEE protocol state rules. Computing Principal Component Analysis (PCA) on pure normal traffic and retaining the top $k$ principal components captures the normal variance manifold. When a frame arrives, its anomaly score is the reconstruction residual:
   $$\text{Score}(x) = \|x - P_k P_k^T x\|_2^2$$
   Frames with malformed headers, invalid sequence displacements, or corrupted parameters will project poorly onto the normal subspace, yielding massive reconstruction residuals.
2. **Required Data:** Canonical training ($N=250,000$), validation, and test sets.
3. **Training Methodology:** Fit PCA on $X_{\text{train}}$ scaled via `RobustScaler`. Evaluate explained variance ratio across $k \in \{8, 12, 16, 20\}$. Calibrate residual threshold on validation data.
4. **Evaluation Methodology:** Benchmark PCA reconstruction against Isolation Forest on per-attack recall, FPR, and throughput.
5. **Expected Benefits:** Deterministic linear matrix projection ($O(D \cdot k)$), ultra-fast throughput ($> 300,000\text{ pkts/s}$), transparent eigenvalue explainability.
6. **Risks:** May struggle with multimodal normal traffic distributions (e.g. mixed beacon vs high-speed video streaming).
7. **Acceptance Criteria:** Framing attack recall $\ge 98.0\%$; FPR $\le 10.0\%$.

---

### EXP-5.8-07: Fast Approximated One-Class SVM (Nystroem Kernel Mapping)

1. **Hypothesis:** Exact RBF One-Class SVM produces high-quality non-linear support envelopes but scales cubically during training ($O(N^3)$) and requires computing kernel distances against all support vectors during inference ($O(N_{\text{SV}} \cdot D)$), making it unusable for line-rate inspection. By mapping the 42 features into an approximate $m$-dimensional Hilbert space using Nystroem kernel approximations ($m \approx 100$), we can fit a linear SGD One-Class SVM with linear inference complexity:
   $$f(x) = \text{sign}(w^T \phi_m(x) - \rho)$$
2. **Required Data:** Canonical training, validation, and test sets.
3. **Training Methodology:** Fit `Nystroem(kernel='rbf', n_components=100)` on a subsample of $X_{\text{train}}$. Train `SGDOneClassSVM` on the transformed $m$-dimensional vectors.
4. **Evaluation Methodology:** Evaluate ROC-AUC, FPR, and throughput on the 650,000 test set.
5. **Expected Benefits:** Smooth non-linear decision boundary; potential precision improvement over tree-based axis slicing.
6. **Risks:** High sensitivity to RBF bandwidth parameter $\gamma$; risk of boundary collapse if $\gamma$ is mismatched.
7. **Acceptance Criteria:** Throughput $\ge 100,000\text{ pkts/s}$; test FPR $\le 12.0\%$.

---

### EXP-5.8-08: Context-Aware Arbitration Refinement (Handshake & State Carve-Out)

1. **Hypothesis:** Forensic error analysis revealed that Contextual Arbitration currently classifies any non-management, non-deauth frame arriving during an active flood as `VICTIM_DEGRADED`. This design actively suppressed **1,687 genuine attack data frames** in `Krack_26` and `Evil_Twin_42`. By refining the `IsVector` predicate to include protocol indicators of cryptographic handshake frames (e.g. EAPOL Key frames, Type 2 Subtype 0 with specific length/flag profiles or high sequence discontinuity), we can exempt attack data frames from suppression without re-opening the floodgates to background data false alarms.
2. **Required Data:** Held-out test captures for `Krack_26`, `Evil_Twin_42`, `Deauth_30`, and `Disas_34`.
3. **Training Methodology:** Zero retraining required. Update arbitration predicate logic in `src/inference/event_arbitrator.py`:
   $$\text{IsVector}(i) \iff \Big(\text{is\_deauth} \lor \text{is\_disas} \lor \text{is\_anom\_dup} \lor \text{has\_disconnect} \lor (\text{is\_mgmt} \land S_A \ge \tau_A) \lor \text{IsHandshakeVector}(i)\Big)$$
4. **Evaluation Methodology:** Re-run arbitration across the 650,000 test set. Quantify:
   - Recovered True Positives in Krack and Evil Twin.
   - Incremental False Positives introduced in pure normal and flood files.
5. **Expected Benefits:** Recovers up to **1,687 true attack frames**; boosts Krack recall from 5.79% to $\sim 10.8\%$; boosts Evil Twin recall from 2.42% to $\sim 6.2\%$; zero retraining or binary modification.
6. **Risks:** Potential false positive increase ($\le 0.1\%$) if legitimate clients perform 4-way handshakes during channel noise.
7. **Acceptance Criteria:** Recovered TPs $\ge 800$ frames; test FPR must not increase by more than $0.20\%$ (must remain $\le 9.20\%$).

---

### EXP-5.8-09: Temporal EWMA Rate Shift & Change-Point Analysis

1. **Hypothesis:** Level B currently relies on 1s, 5s, and 10s sliding window features. During the onset of an attack, there is a latency lag before the 1-second and 5-second window counts accumulate to the threshold. Maintaining a rolling Exponentially Weighted Moving Average (EWMA) of arrival rate and management frame ratio with half-life $\lambda \approx 0.1\text{ s}$ allows the system to detect instantaneous rate jumps in $< 100\text{ ms}$, transitioning Level B to disruption mode much earlier in the attack cycle.
2. **Required Data:** Streaming packet replay captures (`Deauth_30`, `Disas_34`) evaluated at 100 ms time steps.
3. **Training Methodology:** Online unsupervised change-point detection using Page-Hinkley test on EWMA rate residuals.
4. **Evaluation Methodology:** Measure time-to-detect (TTD) on attack burst onsets and false trigger rate during legitimate burst traffic.
5. **Expected Benefits:** Sub-100 ms alert latency on flooding campaigns; tighter window boundaries.
6. **Risks:** Sensitive to legitimate short bursts (e.g. Wi-Fi client network scan / active probing).
7. **Acceptance Criteria:** Zero false channel alerts on quiet normal traffic; TTD $< 200\text{ ms}$ on attack onset.

---

### EXP-5.8-10: Post-Arbitration Alert Clustering & Triage (HDBSCAN)

1. **Hypothesis:** In a busy enterprise SOC, an attack flood produces hundreds of individual `ATTACK_VECTOR` alerts. Analysts experience alert fatigue triaging individual frames. Applying unsupervised density-based clustering (HDBSCAN) strictly to *confirmed alert frames* using MAC addresses, sequence displacement, signal strength, and inter-arrival time will automatically aggregate related alert frames into a single coherent **Incident Cluster**, linking the root-cause attacker BSSID without human supervision.
2. **Required Data:** Confirmed alert event stream generated during Phase 5.7 sustained replay testing.
3. **Training Methodology:** Offline / batch HDBSCAN execution on sliding 60-second alert buffers ($M \le 1,000\text{ alerts}$).
4. **Evaluation Methodology:** Measure cluster purity (percentage of frames in a cluster sharing the identical attack vector and source MAC) and reduction in distinct alerts presented to the analyst.
5. **Expected Benefits:** $-80\%$ reduction in distinct alerts presented on the SOC console; automated incident grouping without ground-truth labels.
6. **Risks:** Outlier alerts may remain unclustered (cluster label = -1).
7. **Acceptance Criteria:** Cluster purity $\ge 95.0\%$; cluster generation execution time $< 50\text{ ms}$ per 1,000 alerts.

---

## 4. Implementation Protocol & Safeguards for Phase 5.8 Part 2

When approval is granted to begin Phase 5.8 Part 2 execution:

1. **Sandbox Isolation:** All experimental model training must occur in isolated script namespaces (`experiments/` or `scripts/experiments/`).
2. **Frozen Model Immutability:** The production models in `models/` must not be overwritten or modified until an experimental candidate conclusively satisfies all acceptance criteria and receives explicit user authorization.
3. **Regression Gate:** Any modification to production components must maintain a 100% pass rate across the 150-test unified regression suite.
4. **Dual Reporting:** Candidate models must report side-by-side performance comparisons against the frozen baseline manifest.
5. **Zero PDF Generation:** All experimental evaluation reports must remain in Markdown, JSON, and CSV.

---

## 5. Summary & Decision Gate

Phase 5.8 Part 1 audit and experimental design is complete. All research hypotheses, required datasets, training protocols, evaluation metrics, and acceptance standards are formally specified.

**Standing by for user review and explicit authorization before initiating experimental execution.**
