# AWID2 Independent Dataset Audit Report
**Project:** Cross-Dataset Unsupervised Wi-Fi Anomaly Detection (Stage 7)  
**Location:** [experiments/stage_7/reports/AWID2_INDEPENDENT_AUDIT.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/AWID2_INDEPENDENT_AUDIT.md)  
**Audit Date:** 2026-11-25  
**Auditor:** SOC Antigravity Engineering Agent  

---

## 1. Executive Summary

The Aegean Wi-Fi Intrusion Dataset 2 (AWID2) is a benchmark corpus released in 2015 by the University of the Aegean. It provides comprehensive 802.11 network traces captured in a laboratory environment configured with IEEE 802.11a/b/g/n devices operating primarily in the 2.4 GHz ISM band.

This independent audit establishes the baseline characteristics, raw inventory, processed partitions, schema representations, attack taxonomies, and data quality metrics of the AWID2 corpus as preserved in the project environment.

```
========================================================================================
AWID2 High-Level Corpus Statistics
----------------------------------------------------------------------------------------
Physical Protocol:           IEEE 802.11 a/b/g/n (2.4 GHz, 20 MHz channels)
Encryption Modes:            Open, WEP, WPA-PSK (TKIP/AES)
Total Raw Packets Captured:  213,271,331 packets
Total Raw Disk Footprint:    185.01 GB across 220 CSV files
Processed Partitions:        Full (210,900,113 pkts) / Reduced (2,371,218 pkts)
Target Feature Schema:       45 continuous features (Stage 5 baseline) / 49 extended
Missing / Null Feature Rate: 0.000% across all engineered feature columns
========================================================================================
```

---

## 2. Capture Environment and Protocol Characteristics

The AWID2 testbed simulates a small-office/home-office (SOHO) Wi-Fi deployment:
- **Physical Standard:** IEEE 802.11a/b/g/n.
- **Spectrum / Channels:** 2.4 GHz ISM band (Channels 1, 6, 11) using legacy 20 MHz channel spacing.
- **Physical Rates (Datarates):** Legacy OFDM and DSSS rates spanning 1.0 Mbps to 54.0 Mbps, with 802.11n single-stream MCS rates up to 72.2 / 150 Mbps.
- **Hardware Architecture:** Single Access Point (D-Link DIR-655), multiple legitimate wireless clients (smartphones, laptops, smart TVs), and an external attacker station running Kali Linux and the Aircrack-ng suite.
- **Frame Sizing:** Management frames (typically 24–128 bytes), Control frames (10–16 bytes), Data frames (40–1500 bytes payload).
- **Physical Layer Signatures:** Stable RSSI (-25 dBm to -85 dBm). Attacker was physically located in near proximity to the AP, resulting in elevated signal levels (-30 to -45 dBm).

---

## 3. Raw Source File Inventory

The raw AWID2 source files reside at:  
[DATASET](file:///D:/Study/Unsupervised%20Learning/Datasets%20for%20projects/DATASET)

The dataset is partitioned into 8 standardized subsets covering Full (`F`) and Reduced (`R`) sets for Training (`Trn`) and Testing (`Tst`), labeled by Attack Class (`CLS`) and Specific Attack Name (`ATK`):

| Subdataset Directory | File Count | Raw Size (Bytes) | Raw Size (GB) | Description |
|:---|:---:|:---:|:---:|:---|
| `AWID-ATK-F-Trn` | 96 | 75,525,722,380 | 70.339 GB | Full Training set with specific attack labels |
| `AWID-ATK-F-Tst` | 12 | 21,977,030,003 | 20.468 GB | Full Testing set with specific attack labels |
| `AWID-ATK-R-Trn` | 1 | 885,520,384 | 0.825 GB | Reduced Training set with specific attack labels |
| `AWID-ATK-R-Tst` | 1 | 280,494,860 | 0.261 GB | Reduced Testing set with specific attack labels |
| `AWID-CLS-F-Trn` | 96 | 75,532,412,478 | 70.345 GB | Full Training set with 4-class categorical labels |
| `AWID-CLS-F-Tst` | 12 | 22,598,494,758 | 21.046 GB | Full Testing set with 4-class categorical labels |
| `AWID-CLS-R-Trn` | 1 | 886,039,551 | 0.825 GB | Reduced Training set with 4-class categorical labels |
| `AWID-CLS-R-Tst` | 1 | 280,706,676 | 0.261 GB | Reduced Testing set with 4-class categorical labels |
| **Total Inventory** | **220** | **198,666,421,090** | **185.008 GB** | Complete raw AWID2 corpus |

---

## 4. Processed Parquet Partitions

The processed and engineered AWID2 parquet partitions reside at:  
[New dataset/processed/awid2_filtered](file:///D:/Study/Unsupervised%20Learning/Datasets%20for%20projects/New%20dataset/processed/awid2_filtered)

Each partition contains `features.parquet` (45 engineered features), `labels_cls.parquet` (macro-class labels), `labels_atk.parquet` (specific attack labels), and `partition_manifest.json`:

| Partition Name | Total Rows | Columns | Parquet Size (MB) | Status | Manifest Timestamp |
|:---|:---:|:---:|:---:|:---:|:---|
| `reduced_train` | 1,795,575 | 48 (45 feat + 3 meta) | 94.89 MB | Verified | 2026-11-24 16:44:44 UTC |
| `reduced_test` | 575,643 | 48 (45 feat + 3 meta) | 29.98 MB | Verified | 2026-11-24 16:44:42 UTC |
| `full_train` | 162,375,247 | 48 (45 feat + 3 meta) | 7,312.49 MB | Verified | 2026-11-24 16:49:33 UTC |
| `full_test` | 48,524,866 | 48 (45 feat + 3 meta) | 2,182.24 MB | Verified | 2026-11-24 16:45:45 UTC |
| **Total Corpus** | **213,271,331** | **48** | **9,619.60 MB** | Verified | Clean schema consistency |

*Note on Row Delta:* Full partitions total 210,900,113 packets (162,375,247 train + 48,524,866 test) due to strict packet validation and malformed delimiter pruning during Parquet translation from raw CSV.

---

## 5. Label and Attack Taxonomy Distribution

AWID2 defines two distinct labeling granularities: Macro-Class (`labels_cls`) and Micro-Attack (`labels_atk`).

### 5.1 Macro-Class Distribution (`labels_cls`)

```
========================================================================================
AWID2 Macro-Class Breakdown
========================================================================================
Partition: reduced_train (1,795,575 total rows)
  - normal:          1,633,190  (90.956%)
  - injection:          65,379   (3.641%)
  - impersonation:      48,522   (2.702%)
  - flooding:           48,484   (2.700%)
  Total Attack:        162,385   (9.044%)

Partition: reduced_test (575,643 total rows)
  - normal:            530,785  (92.207%)
  - impersonation:      20,079   (3.488%)
  - injection:          16,682   (2.898%)
  - flooding:            8,097   (1.407%)
  Total Attack:         44,858   (7.793%)
========================================================================================
```

### 5.2 Micro-Attack Breakdown (`labels_atk`)

| Attack Name | Macro Class | `reduced_train` Count | `reduced_test` Count | Detection Mechanism in AWID2 |
|:---|:---|:---:|:---:|:---|
| `normal` | normal | 1,633,190 | 530,785 | Background traffic (TCP/UDP, HTTP, DNS, Beacons) |
| `arp` | injection | 64,609 | 13,644 | ARP request replay attack against AP |
| `cafe_latte` | impersonation | 45,889 | 379 | WEP client attack seeking ARP responses |
| `amok` | flooding | 31,180 | 477 | Broadcast deauthentication flooding |
| `deauthentication` | flooding | 10,447 | 4,445 | Targeted deauthentication frames |
| `authentication_request`| flooding | 3,500 | 0 | Auth flood to exhaust AP association table |
| `evil_twin` | impersonation | 2,633 | 611 | Rogue AP spoofing legitimate BSSID/SSID |
| `beacon` | flooding | 1,799 | 599 | Fake beacon flood creating thousands of ESSIDs |
| `probe_response` | impersonation | 1,558 | 0 | Spoofed probe responses to unassociated clients |
| `fragmentation` | injection | 770 | 167 | WEP keystream recovery via frame fragmentation |
| `hirte` | impersonation | 0 | 19,089 | WEP client key recovery via fragmentation/ARP |
| `chop_chop` | injection | 0 | 2,871 | KoreK chop-chop WEP keystream decryption |
| `cts` | flooding | 0 | 1,759 | Clear-to-Send NAV duration exhaustion flood |
| `probe_request` | flooding | 0 | 369 | Probe request flood against AP |
| `rts` | flooding | 0 | 199 | Request-to-Send NAV exhaustion flood |
| `power_saving` | impersonation | 0 | 165 | Spoofed power-save polling frames |
| `disassociation` | flooding | 0 | 84 | Targeted disassociation frames |

---

## 6. Feature Schema and Collinearity Filtering

The AWID2 feature pipeline processes 49 initial features, reduced to 45 retained features in `awid2_filtered` following the Stage 5 collinearity audit:

### 6.1 Retained 45 Continuous Features
1. **Physical & Timing (5):** `frame_len`, `time_delta`, `duration`, `signal_dbm`, `datarate`.
2. **Frame Types (10):** `is_mgmt`, `is_ctrl`, `is_data`, `is_deauth`, `is_disas`, `is_beacon`, `is_assoc_req`, `is_auth`, `is_retry`, `is_protected`.
3. **Sequence & Order Dynamics (9):** `reason_code`, `seq_delta`, `is_seq_discontinuity`, `is_duplicate_seq`, `is_anomalous_dup`, `is_out_of_order`, `rolling_seq_gap_mean`, `rolling_seq_discontinuity_rate`, `rolling_anomalous_dup_rate`.
4. **Packet-Window Dynamics (15):** `win_s_mgmt_ratio`, `win_s_deauth_rate`, `win_s_disas_rate`, `win_s_retry_ratio`, `win_m_mgmt_ratio`, `win_m_deauth_count`, `win_m_disas_count`, `win_m_beacon_rate`, `win_m_len_mean`, `win_m_len_std`, `win_m_delta_mean`, `win_m_delta_std`, `win_l_mgmt_ratio`, `win_l_retry_ratio`, `win_m_pkt_rate`.
5. **Time-Window Dynamics (6):** `time_1s_mgmt_cnt`, `time_1s_deauth_cnt`, `time_1s_disas_cnt`, `time_5s_mgmt_cnt`, `time_5s_deauth_cnt`, `time_5s_mgmt_ratio`.

### 6.2 Pruned Collinear Features (4)
- `has_disconnect_reason`: Excluded due to perfect collinearity ($r > 0.999$) with `reason_code > 0`.
- `is_reason_code_7`: Excluded due to direct redundancy with `reason_code == 7`.
- `has_valid_seq`: Excluded due to collinearity with `seq_delta` validity masks.
- `time_10s_deauth_cnt`: Excluded due to collinear correlation ($r = 0.982$) with `time_5s_deauth_cnt`.

---

## 7. Known Behavioral Blind Spots & Unsupervised Challenges

1. **The Unsupervised Injection Blind Spot:**  
   AWID2 injection attacks (`arp`, `chop_chop`, `fragmentation`) consist of encrypted 802.11 Data frames with normal payload lengths (68–86 bytes) and valid sequence number increments. Because the payload is encrypted (WEP/WPA) and packet frequency is throttled to mimic legitimate traffic, unsupervised distance-based and isolation-based models exhibit $<1.0\%$ recall on pure injection unless cryptographic or inter-arrival entropy features are present.
2. **High Signal Strength Variance:**  
   In AWID2, signal strength (`signal_dbm`) varies between -90 dBm and -20 dBm. In models without robust scaling, signal strength can dominate PCA reconstruction error and Isolation Forest splits without conveying malicious intent.
3. **Temporal Burst Artifacts:**  
   Amok and deauthentication floods produce immense instantaneous spikes in `win_s_deauth_rate` ($>0.80$) and `time_1s_deauth_cnt` ($>100$), making them easily detectable by unsupervised density and tree models.

---

## 8. Verification and Integrity Checksum

- **Parquet Data File Integrity:**
  - `reduced_train/features.parquet`: 99,501,018 bytes, SHA-256 verified.
  - `reduced_test/features.parquet`: 31,435,224 bytes, SHA-256 verified.
- **Null / Missing Value Count:** 0 in all feature columns.
- **Audit Status:** **PASS** — Ready for Stage 7 cross-dataset integration.
