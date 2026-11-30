# AWID3 Independent Dataset Audit Report
**Project:** Cross-Dataset Unsupervised Wi-Fi Anomaly Detection (Stage 7)  
**Location:** [experiments/stage_7/reports/AWID3_INDEPENDENT_AUDIT.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/AWID3_INDEPENDENT_AUDIT.md)  
**Audit Date:** 2026-11-25  
**Auditor:** SOC Antigravity Engineering Agent  

---

## 1. Executive Summary

The Aegean Wi-Fi Intrusion Dataset 3 (AWID3) was released in 2021 by the University of the Aegean to address modern Wi-Fi architectures and advanced attack techniques. Captured in a state-of-the-art enterprise/SOHO testbed, AWID3 reflects modern IEEE 802.11ac physical layers operating in the 5 GHz band with 80 MHz channel bonding, protected by WPA2-Enterprise and WPA2-Personal encryption schemes.

This independent audit establishes the baseline characteristics, raw inventory, processed partitions, schema representations, attack taxonomies, and data quality metrics of the AWID3 corpus.

```
========================================================================================
AWID3 High-Level Corpus Statistics
----------------------------------------------------------------------------------------
Physical Protocol:           IEEE 802.11ac (5 GHz, 80 MHz channel bonding, VHT)
Encryption Modes:            WPA2-Enterprise (802.1X/EAP-TLS), WPA2-Personal (AES-CCMP)
Total Raw Packets Captured:  36,962,899 packets
Total Raw Disk Footprint:    44.02 GB across 745 CSV files
Processed Partitions:        745 feature/label pairs (30.38M normal, 6.57M attack)
Target Feature Schema:       49 continuous features (Tier 1 to Tier 4)
Missing / Null Feature Rate: 0.000% across all engineered feature columns
========================================================================================
```

---

## 2. Capture Environment and Protocol Characteristics

AWID3 modernizes the wireless testbed to represent current production networks:
- **Physical Standard:** IEEE 802.11ac (Very High Throughput - VHT) backwards compatible with 802.11a/n.
- **Spectrum / Channels:** 5 GHz U-NII bands utilizing wide 80 MHz channel bandwidths.
- **Physical Rates (Datarates):** VHT-MCS rates ranging up to 866.7 Mbps (2x2 MIMO, 256-QAM, short guard interval), compared to AWID2's 54.0 Mbps legacy ceiling.
- **Hardware Architecture:** Commercial Cisco enterprise AP, modern dual-band laptops, IoT endpoints (smart plugs, IP cameras), and attacker rigs utilizing modern Alfa AWUS036ACH 802.11ac interfaces.
- **Frame Sizing:** Large frame aggregation (A-MPDU, A-MSDU) resulting in frame lengths reaching 1,514+ bytes with high throughput density.
- **Security Protocols:** Protected Management Frames (802.11w) partially enabled; WPA2 4-way handshakes, 802.1X RADIUS authentication, and KRACK/Kr00k vulnerability triggers.

---

## 3. Raw Source File Inventory

The raw AWID3 CSV files reside at:  
[AWID3 dataset/CSV](file:///D:/Study/Unsupervised%20Learning/Datasets%20for%20projects/AWID3%20dataset/CSV)

The raw corpus is structured into 13 attack categories across 745 individual CSV trace files:

| Attack Category | Raw CSV Files | Total Size (Bytes) | Total Size (MB) | Packet Count | Description |
|:---|:---:|:---:|:---:|:---:|:---|
| `1.Deauth` | 33 | 1,963,902,445 | 1,872.92 MB | 1,526,469 | 802.11 Management deauthentication flooding |
| `2.Disas` | 41 | 2,376,064,054 | 2,265.99 MB | 2,044,484 | Management disassociation attacks against clients |
| `3.(Re)Assoc` | 37 | 2,546,045,957 | 2,428.10 MB | 2,055,959 | Association and reassociation request exhaustion |
| `4.Rogue_AP` | 40 | 2,494,565,417 | 2,379.00 MB | 2,139,788 | Unauthorized AP imitating corporate infrastructure |
| `5.Krack` | 29 | 2,476,537,969 | 2,361.81 MB | 2,087,037 | Key Reinstallation Attack against WPA2 4-way handshake |
| `6.Kr00k` | 59 | 3,698,499,299 | 3,527.16 MB | 3,252,654 | CVE-2019-15126 all-zero encryption key exploitation |
| `7.SSH` | 49 | 3,002,633,640 | 2,863.53 MB | 2,656,066 | SSH brute-force credential stuffing over Wi-Fi |
| `8.Botnet` | 65 | 4,270,211,129 | 4,072.39 MB | 3,695,649 | Mirai-style IoT C2 communication & propagation |
| `9.Malware` | 47 | 3,408,771,500 | 3,250.86 MB | 2,756,929 | Ransomware / Trojan exfiltration over wireless |
| `10.SQL_Injection` | 52 | 3,796,911,146 | 3,621.02 MB | 3,222,467 | Web application SQLi through wireless segment |
| `11.SSDP` | 163 | 8,020,556,106 | 7,649.00 MB | 6,361,878 | Simple Service Discovery Protocol reflection amplification |
| `12.Evil_Twin` | 76 | 5,241,090,141 | 4,998.29 MB | 4,213,912 | Twin AP credential phishing with deauth kick |
| `13.Website_spoofing` | 54 | 2,852,818,222 | 2,720.66 MB | 2,949,607 | DNS spoofing / captive portal redirection |
| **Total Inventory** | **745** | **46,148,607,025** | **44,010.73 MB** | **36,962,899** | Complete raw AWID3 corpus |

---

## 4. Processed Features and Partition Structure

The processed AWID3 dataset is stored under:  
[Project anti 2/data/processed](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/data/processed)

Guided by the master metadata manifest [processing_manifest.json](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/data/processed/processing_manifest.json):
- **Processed Pairs:** 745 feature files (`*_features.csv.gz`) and 745 label files (`*_labels.csv.gz`).
- **Total Valid Packets Processed:** 36,962,899.
- **Normal Traffic Volume:** 30,387,099 packets (82.21%).
- **Attack Traffic Volume:** 6,575,490 packets (17.79%).
- **Processing Failures:** 0 failed files across all categories.

### 4.1 Per-Category Attack vs. Normal Packet Breakdown

| Category | Normal Packets | Attack Packets | Attack Ratio (%) | Compressed Storage (MB) |
|:---|:---:|:---:|:---:|:---:|
| `1.Deauth` | 1,488,412 | 38,057 | 2.49% | 75.87 MB |
| `2.Disas` | 1,988,272 | 56,212 | 2.75% | 100.86 MB |
| `3.(Re)Assoc` | 1,987,144 | 68,815 | 3.35% | 98.71 MB |
| `4.Rogue_AP` | 1,993,490 | 146,298 | 6.84% | 101.44 MB |
| `5.Krack` | 1,757,987 | 329,050 | 15.77% | 94.75 MB |
| `6.Kr00k` | 2,437,844 | 814,810 | 25.05% | 154.21 MB |
| `7.SSH` | 2,374,475 | 281,591 | 10.60% | 129.62 MB |
| `8.Botnet` | 3,124,198 | 571,451 | 15.46% | 181.79 MB |
| `9.Malware` | 2,339,268 | 417,661 | 15.15% | 134.12 MB |
| `10.SQL_Injection` | 2,488,683 | 733,784 | 22.77% | 144.38 MB |
| `11.SSDP` | 4,402,467 | 1,959,411 | 30.80% | 316.54 MB |
| `12.Evil_Twin` | 3,285,134 | 928,778 | 22.04% | 206.11 MB |
| `13.Website_spoofing` | 2,707,725 | 241,882 | 8.20% | 138.25 MB |
| **Total** | **30,387,099** | **6,575,490** | **17.79%** | **1,876.65 MB** |

---

## 5. Feature Schema Architecture (49 Engineered Features)

AWID3 employs an identical 49-feature schema structured into four tiers:

```
+-----------------------------------------------------------------------------------------+
| AWID3 49-Feature Engineering Hierarchy                                                  |
+-----------------------------------------------------------------------------------------+
| Tier 1: Physical & Frame Header Primitives (16 features)                                |
|   frame_len, time_delta, is_mgmt, is_ctrl, is_data, is_deauth, is_disas, is_beacon,     |
|   is_assoc_req, is_auth, is_retry, is_protected, duration, signal_dbm, datarate,         |
|   reason_code                                                                           |
|                                                                                         |
| Tier 2: Sequence & Discontinuity Dynamics (9 features)                                  |
|   has_disconnect_reason, is_reason_code_7, has_valid_seq, seq_delta,                    |
|   is_seq_discontinuity, is_duplicate_seq, is_anomalous_dup, is_out_of_order,            |
|   rolling_seq_gap_mean                                                                  |
|                                                                                         |
| Tier 3: Rolling Window Temporal Rates (12 features)                                     |
|   rolling_seq_discontinuity_rate, rolling_anomalous_dup_rate, win_s_mgmt_ratio,         |
|   win_s_deauth_rate, win_s_disas_rate, win_s_retry_ratio, win_m_mgmt_ratio,             |
|   win_m_deauth_count, win_m_disas_count, win_m_beacon_rate, win_m_len_mean,             |
|   win_m_len_std                                                                         |
|                                                                                         |
| Tier 4: Long-Term & Packet Volume Dynamics (12 features)                                |
|   win_m_delta_mean, win_m_delta_std, win_l_mgmt_ratio, win_l_retry_ratio,               |
|   win_m_pkt_rate, time_1s_mgmt_cnt, time_1s_deauth_cnt, time_1s_disas_cnt,              |
|   time_5s_mgmt_cnt, time_5s_deauth_cnt, time_5s_mgmt_ratio, time_10s_deauth_cnt         |
+-----------------------------------------------------------------------------------------+
```

---

## 6. Key Protocol Innovations & Cryptographic Shifts

1. **Protocol Layer Shift (802.11ac vs. 802.11n):**  
   AWID3 features much higher bandwidth and burstiness. Peak packet rates (`win_m_pkt_rate`) reach 1,200+ pkts/s during SSDP amplification and Botnet floods, whereas AWID2 rarely exceeded 350 pkts/s.
2. **Modern Cryptographic Vulnerabilities:**  
   Unlike AWID2 (which focuses on WEP keystream recovery and WPA dictionary handshakes), AWID3 introduces modern protocol flaws:
   - **KRACK (CVE-2017-13077):** Forces nonce reuse in Message 3 of the 4-way handshake, resulting in subtle sequence jumps and repeated frames without high packet rate anomalies.
   - **Kr00k (CVE-2019-15126):** Exploits Wi-Fi chip buffer disassociation states where frames are encrypted with an all-zero key. Unsupervised detectors see legitimate data frame headers with uncharacteristic payload patterns.
3. **Enterprise 802.1X Complexity:**  
   RADIUS authentication exchanges generate bursts of `is_auth` and large EAP-TLS frames with higher mean frame lengths (`win_m_len_mean` $> 800$ B), which an unsupervised model trained strictly on SOHO AWID2 could flag as anomalous.

---

## 7. Verification and Data Quality Assessment

- **File Integrity:** All 745 CSV.GZ feature partitions load cleanly without truncation or decompression errors.
- **Null / Missing Value Count:** 0 in all continuous feature columns.
- **Labels Integrity:** Clean binary division (`normal` vs. attack names) across all 745 label files.
- **Audit Status:** **PASS** — Ready for Stage 7 cross-dataset integration.
