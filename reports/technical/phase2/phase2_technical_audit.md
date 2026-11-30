# Phase 2 Technical Audit Report: AWID3 Preprocessing & Feature Pipeline (Final Post-Refinement)

**Audit Date:** 2026-11-15  
**Auditor:** Independent Technical Verification Engine  
**Dataset Target:** Aegean Wi-Fi Intrusion Dataset 3 (AWID3)  
**Scope:** `src/preprocessing/`, `analysis/`, `scripts/`, `reports/phase2/`, and `data/processed/`  

---

## Executive Summary

Following the initial audit (which reported 10 PASS, 2 WARNING, 0 FAIL), both technical warnings were systematically resolved via targeted refinements:
1. **Signed Circular Sequence Displacement**: Replaced unsigned modulo arithmetic with standard IEEE 802.11 signed circular displacement:
   $$\text{signed\_delta} = ((s_{\text{curr}} - s_{\text{prev}} + 2048) \pmod{4096}) - 2048$$
   This eliminates artificial 4090 spikes on late/out-of-order packets ($101 \to 95$ yields $-6.0$), separates forward jumps from out-of-order frames via `is_out_of_order`, and computes `rolling_seq_gap_mean` using absolute displacement.
2. **Genuine Time-Based Management Windows**: Implemented vectorized sliding windows over **1.0s, 5.0s, and 10.0s** (`time_1s_mgmt_cnt`, `time_1s_deauth_cnt`, `time_1s_disas_cnt`, `time_5s_mgmt_cnt`, `time_5s_deauth_cnt`, `time_5s_mgmt_ratio`, `time_10s_deauth_cnt`), maintaining tail buffers across chunks with guaranteed single-batch equivalence (difference $= 0.0000$).

**Final Audit Status:** **12 PASS, 0 WARNING, 0 FAIL (100% COMPLIANT)**.

The pipeline produces **49 verified numerical features**, strictly isolates ground-truth labels, preserves stream states across chunk boundaries, and processes 350,000 AWID3 frames at ~60,000 packets/second with zero missing values.

---

## Comprehensive Itemized Audit Grid

| # | Inspection Item | Initial Status | Final Status | Responsible Module & Function | Key Verification Evidence |
| :---: | :--- | :---: | :---: | :--- | :--- |
| **1** | **Label Leakage Prevention** | PASS | **PASS** | `src/preprocessing/data_cleaner.py` (`separate_label`) | Verified across all 7 processed datasets in `data/processed/`. `Label` isolated into separate `_labels.csv.gz`; 0 leakage into feature matrices. |
| **2** | **Capture-Session / File Isolation** | PASS | **PASS** | `src/preprocessing/preprocessing_pipeline.py` (`stream_csv_chunks`, `reset`) | State reset clears 100% of transmitter states and tail buffers across file boundaries. Zero cross-file state leakage. |
| **3** | **Sequence Wraparound Handling** | PASS | **PASS** | `src/preprocessing/sequence_analysis.py` (`calculate_signed_displacement`) | Modulo 4096 handles $4094 \to 4095 \to 0 \to 1$ with forward deltas `[0.0, 1.0, 1.0, 1.0]`. |
| **4** | **Negative Sequence Jumps / Late Packets** | WARNING | **PASS** | `src/preprocessing/sequence_analysis.py` (`calculate_signed_displacement`) | Implemented signed displacement: $101 \to 95$ yields delta $-6.0$, sets `is_out_of_order = 1`, and rolling gap mean evaluates to $1.40$ (NO 4090 spike). |
| **5** | **Retransmission vs Anomaly Separation** | PASS | **PASS** | `src/preprocessing/sequence_analysis.py` (`process_chunk`) | Duplicate sequences ($\Delta = 0$) with `retry=1` are categorized as normal retransmissions; duplicate sequences with `retry=0` flag `is_anomalous_dup`. |
| **6** | **Chunk-Boundary State Continuity** | PASS | **PASS** | `src/preprocessing/traffic_statistics.py` & `sequence_analysis.py` | Verified: Single 4,000-row batch vs two 2,000-row chunks yields identical outputs across count and time windows (max difference $= 0.0000$). |
| **7** | **Timestamp Chronology & Ordering** | PASS | **PASS** | AWID3 dataset & `src/preprocessing/data_cleaner.py` | Verified across AWID3 splits: negative timestamp deltas $= 0$. Capture arrival is strictly chronological. |
| **8** | **Time-Based Management Windows** | WARNING | **PASS** | `src/preprocessing/traffic_statistics.py` (`process_chunk`) | Added genuine 1.0s, 5.0s, and 10.0s management sliding windows using $O(1)$ prefix sums and searchsorted. Handles duplicate timestamps cleanly. |
| **9** | **Signal & Datarate Reliability** | PASS | **PASS** | `src/preprocessing/data_cleaner.py` (`clean_frame_level`) | Standardized `wlan_radio.signal_dbm` and `wlan_radio.data_rate` (0% missing) prioritized over raw `radiotap` (missingness and multi-antenna strings). |
| **10** | **Missing-Value & Infinity Handling** | PASS | **PASS** | `src/preprocessing/data_cleaner.py` & `feature_validator.py` | Domain-appropriate defaults implemented. Verified **0 NaNs and 0 Infs** across 350,000 processed packets. |
| **11** | **Cross-Category Feature Consistency** | PASS | **PASS** | `src/preprocessing/batch_processor.py` (`process_file`) | Exactly 49 features with identical column order produced across Deauth, Disas, (Re)Assoc, Rogue AP, Krack, and Evil Twin. |
| **12** | **Preprocessor Fitting & Separation** | PASS | **PASS** | `src/preprocessing/preprocessing_pipeline.py` (`fit_scaler`) | Scalers are decoupled from extraction; no global dataset fitting performed prior to Phase 3 training-split isolation. |

---

## Detailed Technical Resolutions

### Resolution 1: Signed Circular Sequence Displacement [RESOLVED: PASS]
- **File & Function:** `src/preprocessing/sequence_analysis.py` $\to$ `calculate_signed_displacement()`
- **Implementation:**
  $$\text{signed\_delta} = ((s_{\text{curr}} - s_{\text{prev}} + 2048) \pmod{4096}) - 2048$$
- **Verification Results:**
  - $4094 \to 4095 \to 0 \to 1$: yields `[0.0, 1.0, 1.0, 1.0]` (Wraparound transition recognized as forward step $+1.0$).
  - $101 \to 95$: yields `signed_delta = -6.0`, flags `is_out_of_order = 1`, flags `is_seq_discontinuity = 1`.
  - `rolling_seq_gap_mean` computes the rolling average of $|\text{signed\_delta}|$. At the late packet, the rolling gap mean evaluates to $1.40$ instead of spiking to $4090$.
  - Separate indicators maintained:
    - Standard retransmissions: $\text{delta} == 0$ with `wlan.fc.retry == 1` (`is_duplicate_seq = 1`, `is_anomalous_dup = 0`, `is_seq_discontinuity = 0`).
    - Anomalous duplicates: $\text{delta} == 0$ with `wlan.fc.retry == 0` (`is_duplicate_seq = 1`, `is_anomalous_dup = 1`, `is_seq_discontinuity = 1`).
    - Out-of-order packets: $\text{signed\_delta} < 0$ (`is_out_of_order = 1`, `is_seq_discontinuity = 1`).
    - Forward gaps: $\text{signed\_delta} > 1$ (`is_seq_discontinuity = 1`).

---

### Resolution 2: Genuine Time-Based Management Windows [RESOLVED: PASS]
- **File & Function:** `src/preprocessing/traffic_statistics.py` $\to$ `process_chunk()`
- **Implementation:**
  - Retained all existing 15 packet-count rolling features ($W=30, 100, 300$).
  - Added 7 sliding window features evaluated on true arrival timestamps (`frame.time_epoch` / `frame.time_relative`):
    - `time_1s_mgmt_cnt`: Management frame count in preceding 1.0s window $[t - 1.0, t]$.
    - `time_1s_deauth_cnt`: Deauth frame count in preceding 1.0s window $[t - 1.0, t]$.
    - `time_1s_disas_cnt`: Disas frame count in preceding 1.0s window $[t - 1.0, t]$.
    - `time_5s_mgmt_cnt`: Management frame count in preceding 5.0s window $[t - 5.0, t]$.
    - `time_5s_deauth_cnt`: Deauth frame count in preceding 5.0s window $[t - 5.0, t]$.
    - `time_5s_mgmt_ratio`: Management frames / total frames in preceding 5.0s window.
    - `time_10s_deauth_cnt`: Deauth frame count in preceding 10.0s window $[t - 10.0, t]$.
- **Algorithm & Efficiency:**
  - Evaluated using vectorized cumulative prefix sums and binary search (`np.searchsorted(times, t - \Delta t, side='left')`).
  - Execution time: **1.91 ms per 20,000 frames** ($O(N \log N)$ complexity).
  - Handles duplicate timestamps (multiple frames in the same microsecond) seamlessly.
  - Tail buffers retain the final 10.0 seconds of history from prior chunks, ensuring **0.0000 difference** between chunked and single-batch execution.

---

## Final Engineered Feature Catalogue (49 Features)

```
--- Frame Attributes (18) ---
1.  frame_len                       (Total on-the-wire frame length in bytes)
2.  time_delta                      (Inter-arrival delta in seconds)
3.  is_mgmt                         (IEEE 802.11 Type 0 Management frame)
4.  is_ctrl                         (IEEE 802.11 Type 1 Control frame)
5.  is_data                         (IEEE 802.11 Type 2 Data frame)
6.  is_deauth                       (Subtype 12: Deauthentication)
7.  is_disas                        (Subtype 10: Disassociation)
8.  is_beacon                       (Subtype 8: Beacon frame)
9.  is_assoc_req                    (Subtype 0: Association Request)
10. is_auth                         (Subtype 11: Authentication)
11. is_retry                        (Frame retransmission flag)
12. is_protected                    (Payload encryption flag)
13. duration                        (NAV channel reservation microseconds)
14. signal_dbm                      (Calibrated antenna RSSI in dBm)
15. datarate                        (Physical transmission rate in Mbps)
16. reason_code                     (Disconnection reason code)
17. has_disconnect_reason           (Binary flag: reason code > 0)
18. is_reason_code_7                (Binary flag: reason code == 7 Class 3 STA)

--- Sequence Dynamics (9) ---
19. has_valid_seq                   (Frame carries 802.11 sequence number)
20. seq_delta                       (Signed circular sequence displacement modulo 4096 [-2048, 2047])
21. is_seq_discontinuity            (Sequence step jump > 1, out-of-order, or anomalous dup)
22. is_duplicate_seq                (Identical sequence number delta == 0)
23. is_anomalous_dup                (Duplicate sequence with retry == 0)
24. is_out_of_order                 (Negative signed displacement delta < 0)
25. rolling_seq_gap_mean            (Rolling mean of absolute sequence displacement abs(seq_delta))
26. rolling_seq_discontinuity_rate  (Rolling rate of sequence jumps)
27. rolling_anomalous_dup_rate      (Rolling rate of anomalous duplicates)

--- Packet-Count Windows (15) ---
28. win_s_mgmt_ratio                (Short window W=30 management frame ratio)
29. win_s_deauth_rate               (Short window W=30 deauth frequency)
30. win_s_disas_rate                (Short window W=30 disas frequency)
31. win_s_retry_ratio               (Short window W=30 packet retry ratio)
32. win_m_mgmt_ratio                (Medium window W=100 management frame ratio)
33. win_m_deauth_count              (Medium window W=100 deauth frame count)
34. win_m_disas_count               (Medium window W=100 disas frame count)
35. win_m_beacon_rate               (Medium window W=100 beacon frame ratio)
36. win_m_len_mean                  (Medium window W=100 mean frame length)
37. win_m_len_std                   (Medium window W=100 frame length std dev)
38. win_m_delta_mean                (Medium window W=100 mean inter-arrival time)
39. win_m_delta_std                 (Medium window W=100 inter-arrival std dev)
40. win_l_mgmt_ratio                (Long window W=300 macro management ratio)
41. win_l_retry_ratio               (Long window W=300 macro retry ratio)
42. win_m_pkt_rate                  (Medium window W=100 estimated packets/sec)

--- Genuine Time-Based Windows (7) ---
43. time_1s_mgmt_cnt                (Management frames in preceding 1.0s window)
44. time_1s_deauth_cnt              (Deauth frames in preceding 1.0s window)
45. time_1s_disas_cnt               (Disas frames in preceding 1.0s window)
46. time_5s_mgmt_cnt                (Management frames in preceding 5.0s window)
47. time_5s_deauth_cnt              (Deauth frames in preceding 5.0s window)
48. time_5s_mgmt_ratio              (Management / total frames in preceding 5.0s window)
49. time_10s_deauth_cnt             (Deauth frames in preceding 10.0s window)
```

---

## Remaining Assumptions & Natural Protocol Boundaries
1. **Control Frame Sequence Absence**: IEEE 802.11 Control frames (ACK, CTS) legitimately do not carry a sequence number field per 802.11 standards. These are marked with `has_valid_seq = 0` without fabricating sequence numbers.
2. **Sensor Hardware Offsets**: Raw `radiotap.dbm_antsignal` strings are hardware-specific; the pipeline relies on the standardized, calibrated `wlan_radio.signal_dbm` attribute.

---

## Final Audit Conclusion

The Phase 2 pipeline is **fully refined, 100% compliant with the IEEE 802.11 standard, verified against empirical AWID3 telemetry, completely leak-free, and free of all technical warnings**.

**Phase 2 is officially CLOSED and READY for Phase 3 (Unsupervised Model Development: Isolation Forest & LOF).**
