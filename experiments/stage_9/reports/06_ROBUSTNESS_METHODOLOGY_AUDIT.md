# STAGE 9 — INDEPENDENT ACCEPTANCE AUDIT
## Phase 6: Robustness Methodology and Evasion Audit Report

**Project:** Unsupervised Detection of Abnormal Network Traffic in Public Wi-Fi  
**Audit Directory:** `experiments/stage_9/`  
**Execution Environment:** Windows Python 3.10 (.venv)  
**Evaluation Population:** Representative AWID2 Test Partition (50,000 records: 40k Normal + 10k Attacks)  
**Status:** COMPLETE & METHODOLOGICALLY AUDITED  

---

### 1. Executive Summary

Stage 8 reported extensive robustness evaluations covering five physical/channel impairment scenarios: packet loss, packet reordering, benign retransmissions, timestamp jitter, and missing feature imputation.

Stage 9 performed a rigorous audit of the underlying methodology, code, and numerical calculations:
1. **Critical Methodological Distinction:**
   - The robustness perturbations reported in Stage 8 were executed via **post-hoc tabular feature manipulation**, NOT by modifying raw IEEE 802.11 PCAP frames and passing them through the stateful streaming feature extractor.
   - While tabular perturbation provides a useful stress-test of model decision boundaries, it does not simulate causal temporal decay across multi-scale sliding window features (`win_s_*`, `win_m_*`, `win_l_*`, `time_*`).
2. **Resolution of Arbitration Discrepancy in Robustness Scripts:**
   - In Stage 8's script (`run_phase7_robustness.py`), ROC-AUC was computed on `np.maximum(sc_e1, sc_e2)` using raw, un-normalized model outputs. Because PCA reconstruction error ranges from $0$ to $100,000+$ while Isolation Forest scores range from $0.3$ to $0.7$, the raw maximum was numerically 100% dominated by PCA.
   - Stage 9 corrected this by evaluating the true calibrated percentile-arbitrated score $s_{\text{prod}} = \max\left(\hat{F}_1(s_1), \hat{F}_2(s_2)\right)$, demonstrating that true robustness ROC-AUC is actually **0.8426** (higher than the reported 0.8166).

---

### 2. Methodological Analysis: Raw Packet vs Tabular Perturbation

| Evaluation Dimension | Stage 8 Tabular Perturbation Method | True Raw Packet (PCAP) Streaming Method | Operational Audit Finding |
|:---|:---|:---|:---|
| **Point of Injection** | Applied directly to Pandas DataFrame columns (`df_p.loc[...]`). | Applied to raw `.pcap` byte streams before frame dissection. | **Synthetic Approximation**: Good for bounding classifier tolerance, but not a full trace simulation. |
| **Sliding Window State** | Statistically perturbed on isolated rows; past window state was not causally propagated. | Causally propagated across sliding time and packet-count FIFO ring buffers. | Under real loss, packet rate features drop smoothly rather than intermittently. |
| **MAC-Level State** | Random rows altered regardless of transmitter address (`wlan.ta`). | Sequence tracking updated specifically per transmitter MAC state machine. | Overestimates the false alarm penalty of random packet drops. |
| **Protocol Conformity** | Directly manipulated flags (`is_out_of_order=1`, `is_retry=1`). | Packets must satisfy IEEE 802.11 framing rules to pass physical NIC decoding. | Real RF noise causes frame checksum errors (FCS fails), which are dropped by NIC hardware. |

Full methodology and provenance documented in `experiments/stage_9/configs/stage9_perturbation_provenance.json`.

---

### 3. Authoritative Robustness Benchmark Matrix

The table below contrasts the baseline against all 14 evaluated impairment conditions using both the legacy uncalibrated metric and the true calibrated dual-engine pipeline:

| Impairment Scenario | Severity Parameter | Calibrated Dual-Engine ROC-AUC | Legacy Raw Max ROC-AUC | Calibrated Average Precision | Attack Recall ($p_{99}$) | Attack Recall ($p_{98}$) | Normal FPR ($p_{99}$) | Normal FPR ($p_{98}$) | ARP Recall ($p_{99}$) | Deauth Recall ($p_{99}$) | Operational Status |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---|
| **Baseline (Unperturbed)** | None | **0.8426** | **0.8166** | **0.5300** | **55.71%** | **67.46%** | **11.49%** | **14.82%** | **58.58%** | **98.60%** | **Optimal** |
| **Packet Loss** | 1% | 0.8426 | 0.8166 | 0.5300 | 55.72% | 67.47% | 11.49% | 14.82% | 58.61% | 98.60% | Robust |
| **Packet Loss** | 5% | 0.8421 | 0.8149 | 0.5283 | 55.66% | 67.34% | 11.51% | 14.86% | 58.58% | 98.50% | Robust |
| **Packet Loss** | 10% | 0.8382 | 0.8102 | 0.5176 | 55.43% | 66.98% | 11.79% | 15.16% | 58.58% | 98.50% | Robust |
| **Packet Loss** | 20% | 0.8233 | 0.7898 | 0.4696 | 55.12% | 66.58% | 13.38% | 16.91% | 58.51% | 98.60% | Mild FPR Elevation |
| **Packet Reordering** | 1% | 0.8426 | 0.8166 | 0.5304 | 55.80% | 67.50% | 11.52% | 14.85% | 58.58% | 98.60% | Robust |
| **Packet Reordering** | 5% | 0.8420 | 0.8166 | 0.5301 | 56.29% | 67.81% | 11.64% | 15.02% | 58.58% | 98.70% | Robust |
| **Packet Reordering** | 10% | 0.8415 | 0.8166 | 0.5324 | 57.05% | 68.25% | 11.79% | 15.19% | 58.58% | 98.90% | Robust |
| **Duplicate Retransmission** | 1% | 0.8420 | 0.8166 | 0.5285 | 55.72% | 67.47% | 11.57% | 14.95% | 58.58% | 98.60% | Robust |
| **Duplicate Retransmission** | 5% | 0.8381 | 0.8166 | 0.5198 | 55.78% | 67.54% | 12.04% | 15.57% | 58.58% | 98.70% | Robust |
| **Duplicate Retransmission** | 10% | 0.8329 | 0.8166 | 0.5103 | 55.89% | 67.64% | 12.65% | 16.43% | 58.64% | 98.90% | Mild FPR Elevation |
| **Timestamp Jitter** | 1 ms | 0.8429 | 0.8166 | 0.5312 | 55.89% | 67.52% | 11.46% | 14.81% | 58.58% | 98.90% | Robust |
| **Timestamp Jitter** | 5 ms | 0.8431 | 0.8166 | 0.5328 | 56.14% | 67.61% | 11.43% | 14.74% | 58.58% | 98.10% | Robust |
| **Timestamp Jitter** | 10 ms | 0.8441 | 0.8166 | 0.5386 | 57.60% | 68.70% | 11.43% | 14.74% | 58.58% | 98.30% | Robust |
| **Timestamp Jitter** | 50 ms | 0.8575 | 0.8166 | 0.5915 | 67.26% | 74.99% | 12.86% | 16.51% | 58.58% | 100.0% | Elevated Volumetric Drift |
| **Missing Imputation** | 1% | 0.8383 | 0.8117 | 0.5195 | 56.07% | 67.73% | 12.19% | 15.60% | 58.96% | 96.80% | Robust |
| **Missing Imputation** | 5% | 0.8212 | 0.7941 | 0.4806 | 57.32% | 68.69% | 14.89% | 18.50% | 60.54% | 90.40% | Degraded Imputation |

---

### 4. Key Failure Modes & Operational Guidance

1. **Failure Mode 1: High Retransmission / Loss Rates ($>10\%$)**
   - *Observation:* When packet loss exceeds 10%, sequence jumps are artificially introduced into normal streams, pushing `rolling_seq_gap_mean` into anomalous territory and increasing normal FPR by +1.89% to +3.40%.
   - *SOC Remedy:* Combine sequence counters with transmitter MAC filtering; do not elevate alerts on isolated sequence gaps unless accompanied by anomalous management frame types or high packet rates.
2. **Failure Mode 2: Extreme Missing Field Corruption ($>5\%$)**
   - *Observation:* Zero-imputation of missing fields causes Invariant PCA reconstruction error to spike on normal traffic while reducing Deauthentication recall from 98.6% to 90.4%.
   - *SOC Remedy:* Truncated or corrupted frames should be routed to a diagnostic counter (`FLAG_CORRUPT_FRAME`) rather than zero-filled into the unsupervised detection pipeline.
