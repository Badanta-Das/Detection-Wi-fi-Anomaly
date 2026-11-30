# Stage 6 — Live Capture Hardware & Capability Report (Phase D)

**Host Platform**: Windows 11 (NT 10.0.26100)  
**Evaluated Adapter**: `Intel(R) Wi-Fi 6E AX211 160MHz`  
**Npcap Driver**: Installed (Version `1.88`)  
**Operational Status**: **`NPCAP_RAW_80211_NOT_ENABLED`**  
**Live 802.11 Monitor Mode Eligibility**: **INELIGIBLE ON BUILT-IN ADAPTER**  

---

## 1. Executive Summary

A hardware capability discovery and packet capture audit was executed to determine what traffic can genuinely be captured on this host and whether live 802.11 wireless anomaly detection is possible.

### Key Finding
**The host machine's built-in wireless adapter (Intel(R) Wi-Fi 6E AX211 160MHz) cannot capture live raw 802.11 wireless frames under Windows.** 
While Npcap is installed and can capture host Ethernet/IP packets, the Intel Windows NDIS driver strips all 802.11 management frames (beacons, deauthentications, disassociations) at the kernel level and only delivers synthetic 802.3 Ethernet frames. Consequently, **38 out of the 45 Stage 5 model features cannot be measured live on this machine.** 

To prevent false claims, the dashboard strictly labels this source as `LIVE_CAPTURE_ETHERNET` and marks raw 802.11 monitoring as `CAPTURE_UNAVAILABLE`.

---

## 2. Host Hardware & Driver Architecture Analysis

```
+-------------------------------------------------------------+
|                Host Hardware & Capture Stack                |
+-------------------------------------------------------------+
                               |
            [Intel Wi-Fi 6E AX211 160MHz Adapter]
                               |
         [Intel Windows NDIS 6.8x Driver (Managed BSS)]
          - Discards 802.11 Management Frames
          - Discards 802.11 Control Frames
          - Translates 802.11 Data into Synthetic 802.3 Ethernet
                               |
                               v
                     [Npcap Packet Driver]
          - dot11_support_enabled: False
          - Datalink Type Provided: DLT 1 (LINKTYPE_ETHERNET)
                               |
                               v
         [Dashboard Live Capture Interface: LIVE_CAPTURE_ETHERNET]
```

### Constraints Imposed by the Intel AX211 Windows Driver
1. **No Promiscuous 802.11 Monitor Mode**: Intel does not implement native Wi-Fi promiscuous frame capture in its Windows drivers. The adapter operates strictly as a managed client (Station Mode).
2. **Management Frame Filtering**: 802.11 Deauthentication, Disassociation, and Beacon frames never reach user-space applications (such as Npcap or Scapy). They are processed internally by the Wi-Fi firmware and NDIS stack and immediately discarded.
3. **Npcap Configuration**: Npcap was installed without raw 802.11 support enabled (`dot11_support_enabled: False`). Even if enabled, Intel chipsets lack the required NDIS promiscuous miniport callbacks.

---

## 3. 45-Feature Availability Matrix for Live Host Capture

An audit of the 45 model features against what is exposed by the live capture interface reveals that live 802.11 inference is mathematically impossible on this host adapter:

| Feature Category | Count | Status in Live Capture | Explanation |
| :--- | :---: | :---: | :--- |
| **802.11 Frame Control Flags** | 12 | **MISSING** | `is_mgmt`, `is_ctrl`, `is_data`, `is_deauth`, `is_disas`, `is_beacon`, `is_auth`, `is_retry`, `is_protected`, etc., do not exist in Ethernet frames. |
| **802.11 Sequence Number Tracking** | 8 | **MISSING** | `seq_delta`, `is_seq_discontinuity`, `is_duplicate_seq`, `is_anomalous_dup`, etc., require 12-bit 802.11 sequence numbers (absent in Ethernet). |
| **Radiotap PHY Layer Metrics** | 2 | **MISSING** | `signal_dbm` and `datarate` are not reported by the Ethernet emulation driver. |
| **Management Behavioral Windows** | 16 | **MISSING** | All sliding count and time windows tracking management ratios (`win_s_mgmt_ratio`, `win_s_deauth_rate`, `time_1s_mgmt_cnt`, etc.) are zeroed/undefined. |
| **Generic Packet Sizing & Rates** | 7 | **APPROXIMABLE** | `frame_len`, `time_delta`, `win_m_len_mean`, `win_m_len_std`, `win_m_pkt_rate` reflect IP packet volume only. |
| **Total Available Features** | **7 / 45** | **INELIGIBLE** | **38 of 45 features (84.4%) are completely missing.** |

---

## 4. Live Capture Sample Metadata
A 2.0-second local packet capture probe was executed via Npcap:
- **Packets Captured**: `0`
- **Protocol Distribution**: TCP=0, UDP=0, ICMP=0, DNS=0, Other=0
- **Encapsulation Delivered**: `LINKTYPE_ETHERNET` (DLT 1)

---

## 5. Enforcement of Source Labels & Dashboard Status

To ensure zero technical misrepresentation:
1. The dashboard source badge displays **`LIVE_CAPTURE_ETHERNET`** when host IP packet sniffing is active.
2. The wireless monitoring state displays **`CAPTURE_UNAVAILABLE`** for raw 802.11, explaining the Intel driver limitation.
3. The dashboard **strictly refuses to run the 45-feature AWID2 Stage 5 model on live Ethernet traffic**, returning an explicit warning to the analyst.
4. Genuine 802.11 attack evaluation is conducted exclusively via **`PCAP_REPLAY`** and **`AWID2_REPLAY`**.
