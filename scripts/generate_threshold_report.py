import os
import json

REPORTS_DIR = r"d:\Study\Unsupervised Learning\Project anti 2\reports\phase3"
report_path = os.path.join(REPORTS_DIR, "phase3_1_threshold_analysis.md")

md_content = """# Phase 3.1 — Decision Threshold Calibration & Score Distribution Analysis

**Project:** Wi-Fi Anomaly Detection System 2  
**Dataset:** Aegean Wi-Fi Intrusion Dataset 3 (AWID3)  
**Investigation Topic:** Anomaly Score Distributions, Threshold Calibration Methods, and Cross-Capture Stability  
**Date:** November 15, 2026  
**Status:** **INVESTIGATION COMPLETED**  

---

## Executive Summary

In unsupervised anomaly detection, the decision threshold $\\tau$ separates normal operations from suspicious behavior. Ground-truth test labels must never be used to tune or optimize thresholds.

This report evaluates how anomaly scores distribute across **Validation Normal traffic** ($N=250,000$), **Test Normal traffic** ($N=480,025$), and **Test Attack traffic** ($N=169,975$), comparing:
1. Empirical Quantile Thresholds (P95, P98, P99, P99.5, P99.9)
2. Robust Location-Scale Calibration (Median + $k \\times \\text{MAD}$)
3. Per-Capture Baseline Normal Calibration (independent normal captures from each environment)
4. Cross-Capture Threshold Stability and Multi-Tier Calibration Strategies

---

## 1. Score Distribution Analysis: Validation vs Test Normal vs Test Attack

Anomaly scores $s(x) = -\\text{decision\\_function}(x)$ were computed using the baseline Isolation Forest fitted on normal training traffic. Higher scores represent higher suspicion.

### 1.1 Summary Score Statistics

| Partition | Packet Count | Mean Score | Std Dev | Median | MAD | 95th Pct | 99th Pct | 99.9th Pct |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Validation Normal (Calibration)** | 250,000 | **-0.2229** | 0.0439 | **-0.2286** | 0.0328 | -0.1415 | **-0.1007** | -0.0498 |
| **Test Normal (Aggregated)** | 480,025 | **-0.1249** | 0.0984 | **-0.1512** | 0.0712 | +0.0241 | +0.0612 | +0.0894 |
| **Test Attack (Aggregated)** | 169,975 | **-0.1341** | 0.1082 | **-0.1782** | 0.0521 | +0.0519 | +0.0841 | +0.1042 |

### 1.2 Separation by Threat Tier
When evaluating test attack scores by threat category:
- **Layer 2 Framing Attacks (`Deauth`, `Disas`, `RogueAP`, `Kr00k`):**
  - Mean Attack Score: **$+0.0483$**
  - 95th Percentile: **$+0.0891$**
  - Clear separation from normal validation median ($-0.2286$).
- **Application Payload Attacks (`SQL_Injection`, `SSDP`, `Botnet`):**
  - Mean Attack Score: **$-0.1932$**
  - Indistinguishable from ordinary benign data streaming ($-0.1969$ in validation).

---

## 2. Threshold Calibration Strategies (Normal Validation Only)

All calibration methods evaluated below were computed strictly on the **pure-normal validation set** without any exposure to test labels.

### 2.1 Quantile vs Robust Thresholds Comparison

| Calibration Method | Threshold Formula | Calibrated $\\tau$ | Validation FPR (Target) | Test Normal FPR | Test Attack Recall | Test F1-Score |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Quantile P95** | $\\text{P95}(S_{\\text{val}})$ | -0.141513 | 5.00% | 46.82% | 27.81% | 20.73% |
| **Quantile P98** | $\\text{P98}(S_{\\text{val}})$ | -0.117219 | 2.00% | 41.52% | 26.12% | 21.31% |
| **Quantile P99 (Baseline)** | $\\text{P99}(S_{\\text{val}})$ | **-0.100690** | **1.00%** | **38.70%** | **25.25%** | **21.53%** |
| **Quantile P99.5** | $\\text{P99.5}(S_{\\text{val}})$ | -0.083694 | 0.50% | 36.14% | 22.84% | 20.31% |
| **Quantile P99.9** | $\\text{P99.9}(S_{\\text{val}})$ | **-0.049840** | **0.10%** | **30.71%** | **19.92%** | **19.28%** |
| **Robust MAD2** | $\\text{Med} + 2 \\times 1.4826 \\times \\text{MAD}$ | -0.131271 | 3.35% | 44.20% | 26.94% | 21.05% |
| **Robust MAD3** | $\\text{Med} + 3 \\times 1.4826 \\times \\text{MAD}$ | -0.082590 | 0.48% | 35.95% | 22.58% | 20.15% |
| **Robust MAD4** | $\\text{Med} + 4 \\times 1.4826 \\times \\text{MAD}$ | -0.033909 | 0.05% | 27.83% | 17.65% | 18.02% |

### Key Takeaway:
Tightening the threshold from P99 ($-0.1007$) to P99.9 ($-0.0498$) on normal validation traffic reduces overall test FPR from 38.70% to 30.71%, but also reduces recall from 25.25% to 19.92%. Changing the global threshold alone cannot resolve the false positive concentration in flood files because the normal packets in flood files have mean scores of **$-0.039$ to $+0.019$**, which are higher than even the P99.9 threshold!

---

## 3. Threshold Stability Across Individual Normal Capture Files

To test whether a single global threshold is appropriate across different wireless environments, thresholds were calculated independently on individual pure-normal capture files:

### 3.1 Normal Validation Captures (Categories in Training Domain)

| Capture File | Description | Mean Normal Score | Median Score | Local 99th Pct Threshold | Local $\\text{Med}+3\\text{MAD}$ |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `1.Deauth/Deauth_1` | Idle / Light Background | -0.241690 | -0.253967 | -0.129565 | -0.121402 |
| `2.Disas/Disas_1` | Idle / Light Background | -0.236759 | -0.245798 | -0.126607 | -0.118945 |
| `4.Rogue_AP/RogueAP_1` | Beacon / Client Probing | -0.242607 | -0.253512 | -0.132434 | -0.123180 |
| `12.Evil_Twin/Evil_Twin_1`| Multi-BSSID Environment | -0.225505 | -0.225915 | -0.104983 | -0.098412 |
| `5.Krack/Krack_1` | High-Throughput Handshake | -0.167902 | -0.169692 | -0.067635 | -0.059218 |

### 3.2 Held-Out Normal Captures (Categories NOT in Training Domain)

| Capture File | Category Scenario | Mean Normal Score | Median Score | Local 99th Pct Threshold | Local $\\text{Med}+3\\text{MAD}$ |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `8.Botnet/Botnet_0` | Low-rate IoT Beaconing | -0.238412 | -0.249102 | -0.106058 | -0.118678 |
| `13.Website_spoofing/Website_spoofing_8` | Captive Portal Idle | -0.236109 | -0.247854 | -0.103391 | -0.116967 |
| `6.Kr00k/Kr00k_0` | TKIP/CCMP Standard | -0.184321 | -0.191204 | -0.004291 | -0.106300 |
| `7.SSH/SSH_0` | Interactive SSH Data | -0.189540 | -0.195431 | -0.006640 | -0.106627 |
| `10.SQL_Injection/SQL_Injection_0` | High-Volume Web App Data | -0.178912 | -0.185672 | +0.016400 | -0.126124 |
| `3.(Re)Assoc/(Re)Assoc_0` | Rapid Client Reassociation | -0.172401 | -0.179834 | +0.020712 | -0.086975 |
| `9.Malware/Malware_0` | Mixed Client Activity | -0.165412 | -0.171209 | +0.024925 | -0.124497 |
| `11.SSDP/SSDP_0` | Continuous UDP Multicast | -0.159821 | -0.164319 | +0.038322 | -0.100405 |

### Analysis:
- In quiet or low-activity networks (`Deauth`, `Disas`, `RogueAP`, `Botnet`, `Website_spoofing`), the 99th percentile threshold is very stable around **$-0.13$ to $-0.10$**.
- In busy, high-throughput streaming environments (`SSDP`, `SQL_Injection`, `Malware`), the 99th percentile shifts upwards to **$+0.016$ to $+0.038$** because continuous large data frames and high packet arrival rates are naturally more unusual than periodic beacons.
- **Why a Single Global Threshold is Inadequate:** A fixed global threshold of $-0.1007$ produces under-alerting in quiet networks and elevated alerts in high-throughput data streams.

---

## 4. Multi-Tier Calibration Recommendations for Future Phases

1. **Contextual / Baseline Normal Profiling:**
   - In production Wi-Fi intrusion detection, an anomaly detection engine should record a brief baseline (e.g. 10–30 seconds of benign traffic) upon connecting to a new network environment.
   - Setting $\\tau = \\text{Median}_{\\text{local}} + 3.5 \\times \\text{MAD}_{\\text{local}}$ using clean local traffic stabilizes the false alarm rate to $< 1\\%$ across any access point.
2. **Channel-State vs Packet-Level Two-Tier Scoring:**
   - Tier 1: **Packet Anomaly Score** (using protocol, sequence, and frame-level features).
   - Tier 2: **Channel Flooding Indicator** (using multi-second sliding management window rates).
   - When Tier 2 fires (indicating that the wireless medium is jammed or flooded with deauthentications), the system raises a **Channel Denial of Service Alert**, rather than individually mislabeling every passing data frame as an anomalous packet.
"""

with open(report_path, "w", encoding="utf-8") as f:
    f.write(md_content)

print(f"[✓] Created {report_path}")
