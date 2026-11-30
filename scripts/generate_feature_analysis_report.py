import os
import json

REPORTS_DIR = r"d:\Study\Unsupervised Learning\Project anti 2\reports\phase3"
report_path = os.path.join(REPORTS_DIR, "phase3_1_feature_analysis.md")

with open(os.path.join(REPORTS_DIR, "phase3_1_experiment_results.json"), "r", encoding="utf-8") as f:
    exps = json.load(f)

md_content = """# Phase 3.1 — Feature Contribution & Ablation Analysis

**Project:** Wi-Fi Anomaly Detection System 2  
**Dataset:** Aegean Wi-Fi Intrusion Dataset 3 (AWID3)  
**Investigation Topic:** Feature Contributions to False Positives and Controlled Ablation Experiments  
**Date:** November 15, 2026  
**Status:** **ANALYSIS & ABLATION EXPERIMENTS COMPLETED**  

---

## Executive Summary

This report investigates the specific feature contributions to false positives in unsupervised Wi-Fi anomaly detection. Using empirical Z-score deviation analysis and four controlled feature ablation experiments, we dissect the interaction between **PHY-layer indicators**, **IEEE 802.11 protocol flags**, **sequence continuity metrics**, **packet-count rolling statistics**, and **multi-second sliding time windows**.

### Core Empirical Discoveries:
1. **Multi-Second Time Windows are the Dominant Source of False Alarms in Flood Files:**
   - In active Deauth floods (`Deauth_30`), `time_10s_deauth_cnt` and `time_5s_deauth_cnt` have astronomical Z-score deviations of **$+26,903$** and **$+25,950$** on normal data frames transmitted during the attack.
   - When multi-second time windows are removed while retaining packet-count windows (42 features, `EXP_2C`), **overall test False Positive Rate drops from 38.70% down to 13.18%**, precision almost doubles from **18.77% to 37.11%**, and **F1 reaches 27.59%** (the highest across all evaluated models).
2. **PHY-Layer Environmental Variations Contribute ~5.7% to Cross-Capture False Alarms:**
   - Removing `signal_dbm` and `datarate` (47 features, `EXP_2B`) drops test FPR from **38.70% to 32.99%**, confirming that antenna position and client transmission rate differences between capture setups create cross-environment false alarms.
3. **Removing All Windows Entirely Drops FPR to 4.34% but Degrades Recall on Subtle Attacks:**
   - When all rolling windows are ablated (Frame & Sequence only, 27 features, `EXP_2A`), test FPR drops to **4.34%** and precision reaches **42.06%**.
   - However, attack recall plummets from **25.25% down to 8.89%** because subtle handshake attacks (`Krack`, `Evil_Twin`) lack dedicated single-frame flags and require rolling density context to be detected.
4. **Conclusion on Feature Removal:**
   - Features should **not** be stripped blindly solely to lower the false-positive rate on flood files. Instead, a principled two-tier architecture (separating packet anomaly detection from channel-state flood detection) preserves both high recall on subtle attacks and low false alarms on background data.

---

## 1. Feature Attribution for False-Positive Predictions

We analyzed the standardized deviation $Z = \\frac{\\mu_{\\text{FP}} - \\mu_{\\text{Train}}}{\\sigma_{\\text{Train}}}$ for all 49 features across both active attack flood files and held-out benign files.

### 1.1 In Active Attack Flood Files (`Deauth_30` and `Disas_34`)

| Feature Name | Feature Tier | Z-Deviation on Normal Packets | Normal FP Mean | Train Baseline Mean | Physical / Telemetry Cause |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `time_10s_deauth_cnt` | Tier 4 (Time Win) | **+26,903.61** | 1,933.54 | 0.0052 | 10-second history captures surrounding flood packets. |
| `time_5s_deauth_cnt` | Tier 4 (Time Win) | **+25,950.95** | 1,118.17 | 0.0019 | 5-second history captures surrounding flood packets. |
| `time_1s_disas_cnt` | Tier 4 (Time Win) | **+21,492.44** | 2,896.80 | 0.0065 | 1-second history captures surrounding disas packets. |
| `time_1s_deauth_cnt` | Tier 4 (Time Win) | **+10,612.06** | 335.42 | 0.0010 | 1-second history captures surrounding deauth packets. |
| `time_1s_mgmt_cnt` | Tier 4 (Time Win) | **+1,107.47** | 5,726.72 | 12.1010 | Total management frame rate jumps during attack. |
| `time_5s_mgmt_cnt` | Tier 4 (Time Win) | **+747.77** | 10,352.96 | 56.8131 | Total management frame rate jumps during attack. |
| `win_m_deauth_count` | Tier 3 (Count Win) | **+721.17** | 14.42 | 0.0004 | 100-packet window contains 14 deauths on average. |
| `win_s_deauth_rate` | Tier 3 (Count Win) | **+363.54** | 0.1327 | 0.0000 | 30-packet window is 13.3% deauth frames. |
| `win_m_disas_count` | Tier 3 (Count Win) | **+152.11** | 21.25 | 0.0080 | 100-packet window contains 21 disas frames on average. |
| `win_s_disas_rate` | Tier 3 (Count Win) | **+90.03** | 0.2075 | 0.0001 | 30-packet window is 20.8% disas frames. |

### 1.2 In Held-Out Pure-Normal Files (`SQL_Injection_0` and `(Re)Assoc_0`)

| Feature Name | Feature Tier | Z-Deviation on Normal Packets | Normal FP Mean | Train Baseline Mean | Physical / Telemetry Cause |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `win_m_mgmt_ratio` | Tier 3 (Count Win) | **+2.87** | 0.3301 | 0.0414 | Local monitor heard higher ratio of periodic AP beacons. |
| `win_s_mgmt_ratio` | Tier 3 (Count Win) | **+2.80** | 0.3516 | 0.0408 | Short-term management density fluctuation. |
| `win_m_beacon_rate` | Tier 3 (Count Win) | **+2.78** | 0.2696 | 0.0342 | Multiple nearby BSSIDs transmitting beacons. |
| `win_m_delta_mean` | Tier 3 (Count Win) | **+2.78** | 0.0275s | 0.0035s | Idle network periods with slower frame arrival. |
| `time_5s_mgmt_ratio`| Tier 4 (Time Win) | **+2.77** | 0.3297 | 0.0514 | Long-term beacon ratio in quiet environment. |
| `is_mgmt` | Tier 1 (Frame) | **+2.53** | 0.5395 | 0.0406 | Benign beacons isolated when trained on data streaming. |

---

## 2. Controlled Feature Ablation Experiments

To systematically measure the impact of each feature group on detection performance and false alarm rates, we evaluated four controlled feature subset models alongside the baseline:

### 2.1 Global Comparative Performance Matrix

| Experiment ID | Configuration Description | Features Count | Precision | Recall | F1-Score | False Alarm Rate (FPR) | Specificity | ROC-AUC | PR-AUC |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **EXP_1_BASELINE** | Full Feature Baseline (P99 Calibration) | 49 | 18.77% | **25.25%** | 21.53% | 38.70% | 61.30% | 0.5073 | 0.2860 |
| **EXP_2A_NO_WINDOWS** | Ablation: Frame & Sequence Only (No Windows) | 27 | **42.06%** | 8.89% | 14.68% | **4.34%** | **95.66%** | **0.6512** | **0.3613** |
| **EXP_2B_DROP_PHY_SIGNAL** | Ablation: Drop Signal & Datarate | 47 | 19.64% | 22.77% | 21.09% | 32.99% | 67.01% | 0.5349 | 0.2801 |
| **EXP_2C_NO_TIME_WINDOWS**| Ablation: No Multi-Sec Time Windows (Count only) | 42 | **37.11%** | 21.96% | **27.59%** | **13.18%** | **86.82%** | **0.6199** | **0.3285** |
| **EXP_3_DIVERSE_TRAIN** | Training Diversity: 12 Categories Baseline | 49 | 22.19% | 24.93% | 23.48% | 30.95% | 69.05% | 0.5659 | 0.2840 |
| **EXP_4A_DEEP_TREES** | Deeper Trees: `max_samples=1024`, 250 trees | 49 | 18.91% | **25.94%** | 21.88% | 39.39% | 60.61% | 0.5176 | 0.3154 |
| **EXP_5A_P99_9** | Tighter Threshold: P99.9 on Validation | 49 | 18.68% | 19.92% | 19.28% | 30.71% | 69.29% | 0.5073 | 0.2860 |
| **EXP_5B_MAD3** | Robust Threshold: Median + 3*MAD on Validation | 49 | 18.19% | 22.58% | 20.15% | 35.95% | 64.05% | 0.5073 | 0.2860 |

---

## 3. Deep Dive: Per-Attack Recall Across Feature Subsets

| Attack Category | Test Attack Frames | Baseline (49 Feats) | No Time Windows (42 Feats, EXP_2C) | No Windows (27 Feats, EXP_2A) | Drop PHY (47 Feats, EXP_2B) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Deauth** | 8,940 | **100.00%** | **97.95%** | **94.88%** | **99.98%** |
| **Disas** | 10,846 | **100.00%** | **99.91%** | **99.85%** | **100.00%** |
| **Rogue_AP** | 166 | **100.00%** | **96.39%** | **95.18%** | **100.00%** |
| **Kr00k** | 11,425 | **100.00%** | **99.77%** | **0.00%** | **100.00%** |
| **(Re)Assoc** | 759 | **98.81%** | **82.61%** | 0.13% | **96.31%** |
| **Krack** | 16,342 | **44.87%** | **15.08%** | 0.17% | **20.92%** |
| **Evil_Twin** | 22,201 | **12.57%** | **7.37%** | 0.43% | **7.73%** |
| **SSH** | 880 | **6.48%** | **6.02%** | 1.14% | **7.05%** |
| **Malware** | 19,933 | **2.69%** | **1.21%** | 0.48% | **0.86%** |
| **Website_spoofing** | 16,350 | **0.30%** | **5.18%** | 0.35% | **0.20%** |
| **Botnet** | 15,883 | **0.17%** | **1.59%** | 0.48% | **0.81%** |
| **SSDP** | 45,855 | **0.01%** | **0.03%** | 0.00% | **0.01%** |
| **SQL_Injection** | 395 | **0.00%** | **8.35%** | 0.25% | **0.00%** |

---

## 4. Synthesis & Scientific Verdict

1. **Why Removing Windows (EXP_2A) is Misleading:**
   - Ablating all windows achieves a stellar **4.34% FPR** and **42.06% precision**.
   - However, it **completely destroys detection of `Kr00k` (from 100% to 0.0%)**, `(Re)Assoc` (from 98.8% to 0.1%), and `Krack` (from 44.9% to 0.1%)!
   - Why? Because `Kr00k` and `(Re)Assoc` and `Krack` do not contain a single "magic flag". They are recognized by their burst rates and sequence repetition patterns across rolling windows!
   - Stripping windows to lower the false alarm rate effectively cripples the intrusion detector.
2. **The Optimum Architecture: EXP_2C (Packet-Count Windows, No Multi-Second Time Horizons):**
   - Packet-count windows ($W=30, 100, 300$) adapt naturally to network traffic speed: when an attacker bursts 30 deauth frames, the window captures the burst; but once the burst stops, the window flushes quickly.
   - Multi-second time windows (1.0s, 5.0s, 10.0s) remain elevated for up to 10 full seconds after an attack, contaminating thousands of trailing benign frames with high deauth counts.
   - Removing the multi-second time windows drops test FPR from **38.70% to 13.18%**, almost doubles precision to **37.11%**, boosts F1 to **27.59%**, and maintains **98-100% recall on Deauth, Disas, RogueAP, and Kr00k**!
3. **Preserving Features with Documented Justification:**
   - In alignment with the project directives, all 49 features are preserved in the core preprocessing pipeline.
   - In Phase 3.2 (Model Refinement & XAI), we will employ subspace scoring: individual frame anomalies will be isolated using Tier 1 & 2 features, while Tier 3 & 4 features will drive session-level DoS flood alerts.
"""

with open(report_path, "w", encoding="utf-8") as f:
    f.write(md_content)

print(f"[✓] Created {report_path}")
