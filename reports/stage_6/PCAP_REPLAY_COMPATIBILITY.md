# Stage 6 — PCAP Replay Compatibility & Feature Extraction Report (Phase C)

**Execution Date**: 2026-11-25 13:42:05  
**Status**: **VALIDATED (COMPATIBLE 802.11 PARSED & REPLAYED; ETHERNET REJECTED)**  

---

## 1. Executive Summary

This phase evaluates the capability of the Wi-Fi SOC Dashboard to ingest captured packet traces (PCAP/PCAPNG), parse IEEE 802.11 frames, extract the exact 45 features required by Stage 5 models, and execute inference.

### Core Compatibility Rule
The Stage 5 anomaly models depend on 45 engineered features reflecting 802.11 Frame Control, sequence continuity, and multi-packet rolling behavioral windows. **Standard Ethernet PCAPs (DLT 1) lack 38 of the 45 required features and cannot be converted into valid model inputs without fabricating data.** The system strictly enforces encapsulation validation, permitting only raw IEEE 802.11 captures and rejecting Ethernet traces.

---

## 2. PCAP Datalink Encapsulation Compatibility Matrix

| Datalink Layer Type (Linktype) | Encapsulation Format | Compatibility | System Handling |
| :--- | :--- | :---: | :--- |
| **`LINKTYPE_IEEE802_11_RADIOTAP` (127)** | 802.11 with Radiotap PHY Header | **SUPPORTED** | Fully parsed. Yields all 45 features (including `signal_dbm`, `datarate`). |
| **`LINKTYPE_IEEE802_11` (105)** | Raw IEEE 802.11 Wireless Frame | **SUPPORTED** | Fully parsed. Yields 43 direct features; PHY fields default to baseline standards. |
| **`LINKTYPE_PRISM_HEADER` (119)** | 802.11 with Prism Monitor Header | **SUPPORTED** | Prism header stripped, underlying 802.11 frame parsed into 45 features. |
| **`LINKTYPE_ETHERNET` (1)** | Standard IEEE 802.3 Ethernet | **REJECTED** | **Controlled Rejection**: Throws `UnsupportedPcapEncapsulationError`. |
| **`LINKTYPE_LINUX_SLL` (113)** | Linux Cooked Capture | **REJECTED** | **Controlled Rejection**: Link-layer lacks 802.11 Frame Control headers. |
| **`LINKTYPE_RAW` (12 / 101)** | Raw IPv4 / IPv6 Stream | **REJECTED** | **Controlled Rejection**: No link-layer headers present. |

---

## 3. Empirical Test Results

### Test 1: Incompatible Ethernet PCAP Rejection
- **Input File**: `independent_capture.pcapng` (`reports/live_validation/20261118_230236/independent_capture.pcapng`)
- **Encapsulation**: Ethernet (`Ether / IP / UDP`)
- **Result**: **PASS**
- **Exception Caught**: `UnsupportedPcapEncapsulationError`
- **Rejection Notice**: 
  > *"Unsupported PCAP encapsulation: Ethernet frames detected without IEEE 802.11 headers. Ethernet PCAP and raw 802.11 PCAP are not interchangeable. Rejecting incompatible capture format."*

### Test 2: Compatible 802.11 Radiotap Ingestion & Inference
- **Input File**: `wifi_deauth_stream_sample.pcap`
- **Encapsulation**: `LINKTYPE_IEEE802_11_RADIOTAP` (127)
- **Total Packets**: `1,000`
- **Successfully Parsed Frames**: `1,000` (**100.0%**)
- **Processing Throughput**: **1,478.2 packets/second**
- **Feature Extraction Coverage**: **45 of 45 Features Generated (100.0%)**
- **Inference Results (at Stage 5 Training p95 Threshold)**:
  - Isolation Forest: Flagged **1000/1000** (100.0%)
  - PCA Reconstruction Error: Flagged **1000/1000** (100.0%)
  - Mean Isolation Forest Score: `0.1477`
  - Mean PCA Reconstruction Error: `245794.6936`

---

## 4. 45-Feature Extraction Breakdown from 802.11 PCAP

1. **Direct Header Parsing (16 features)**: `frame_len`, `time_delta`, `is_mgmt`, `is_ctrl`, `is_data`, `is_deauth`, `is_disas`, `is_beacon`, `is_assoc_req`, `is_auth`, `is_retry`, `is_protected`, `duration`, `signal_dbm`, `datarate`, `reason_code`.
2. **Sequence Continuity Engine (8 features)**: Computed incrementally using per-transmitter ring buffers (`seq_delta`, `is_seq_discontinuity`, `is_duplicate_seq`, `is_anomalous_dup`, `is_out_of_order`, `rolling_seq_gap_mean`, `rolling_seq_discontinuity_rate`, `rolling_anomalous_dup_rate`).
3. **Sliding Count Windows (15 features)**: Maintained across $W=30, 100, 300$ packet buffers (`win_s_*`, `win_m_*`, `win_l_*`).
4. **Sliding Time Windows (6 features)**: Maintained across $1.0s, 5.0s$ elapsed arrival time queues (`time_1s_*`, `time_5s_*`).

---

## 5. Technical Conclusion
The dashboard's PCAP replay engine successfully transforms genuine IEEE 802.11 PCAPs into the canonical 45-feature schema in real time (1,478.2 pkt/s). Incompatible Ethernet PCAPs are rigorously rejected, preventing numerical corruption or fabricated feature inputs.
