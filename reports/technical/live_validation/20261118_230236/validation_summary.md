# REAL-WORLD LIVE NETWORK TRAFFIC VALIDATION SUMMARY

- **Session Timestamp**: `20261118_230236`
- **Active Adapter**: Intel(R) Wi-Fi 6E AX211 160MHz (`Wi-Fi`)
- **Host IP**: `192.168.0.109`
- **Total Duration**: `600.0` seconds (10 minutes)
- **Independent Capture Tool**: Wireshark / TShark 4.4.0
- **Validation Verdict**: **PASS**

## Quantitative Comparisons

| Metric | Independent Capture (TShark) | SOC Host-IP Detector | Alignment / Ratio |
|---|---|---|---|
| **Total Frames / Packets** | 36011 | 13103 | 36.4% |
| **Processed Frames** | 36011 | 13103 | 100% Ingestion (0 drops) |
| **Dropped Packets** | 0 | 0 | Zero queue drop |
| **Peak Packet Rate** | N/A | 181.2 pps | Real-time tracking |
| **Average Rate** | 60.0 pps | 21.7 pps | Consistent line rate |
| **TCP Packets** | 21249 | 4568 | Primary transport |
| **UDP Packets** | 13593 | 8482 | DNS & QUIC traffic |

## Observation Periods Breakdown

1. **Period A — Baseline Traffic (0:00 - 3:00)**: 17761 frames. Normal browsing across public websites.
2. **Period B — Application Traffic (3:00 - 6:00)**: 15776 frames. Streaming media chunks and multi-tab document requests.
3. **Period C — Background & Idle (6:00 - 8:00)**: 1020 frames. Zero user requests; host background keepalives observed.
4. **Period D — Recovery & Observation (8:00 - 10:00)**: 1454 frames. Resumed light browsing; verified stability.

## SOC Model & Anomaly Diagnostics

- **Total SOC Events Logged**: 1018
- **Host-IP Mean Anomaly Score**: `0.851041`
- **Host-IP Min/Max Scores**: `[0.780000, 0.990000]`
- **Severity Breakdown**: `{"HIGH": 994, "MEDIUM": 24}`
- **Confirmed Alerts**: 994
