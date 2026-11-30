# Phase 5 — Traffic Acquisition & Hardware Feasibility Audit

## Executive Summary

A comprehensive diagnostic audit was conducted on the host system to determine the exact capabilities and limitations regarding real-time Wi-Fi packet capture versus replayed and simulated traffic.

### Key Finding
**Native live raw 802.11 packet capture (specifically capturing 802.11 management, control, and deauthentication frames) is physically and driver-restricted on this host under Windows.** 

While the Npcap packet capture driver is installed and operational for host IP/Ethernet traffic, the host wireless adapter (**Intel(R) Wi-Fi 6E AX211 160MHz**) and its Windows NDIS driver do not support native 802.11 monitor mode. 

To prevent misrepresentation, the application strictly distinguishes between real live capture (`LIVE_CAPTURE`), PCAP replay (`PCAP_REPLAY`), AWID2 dataset replay (`AWID2_REPLAY`), and synthetic test flows (`SIMULATION`).

---

## 1. Host Hardware & Driver Inspection

The diagnostic module (`src/capture/windows_wifi_capabilities.py`) evaluated the system's live wireless capabilities:

```
[+] Host Inspection Results:
  - Operating System: Windows (NT 10.0.26100)
  - Process Privilege Level: Standard User (Elevated Admin: False)
  - Primary Wireless Hardware: Intel(R) Wi-Fi 6E AX211 160MHz
  - Adapter Architecture: PCI-e Integrated (Vendor: Intel Corporation)
  - Virtual Adapters Detected:
      * Microsoft Wi-Fi Direct Virtual Adapter #1
      * Microsoft Wi-Fi Direct Virtual Adapter #2
  - Npcap Driver Installed: True
  - Npcap dot11 (Raw 802.11) Mode Enabled: False
  - Npcap AdminOnly Mode: False
  - Overall Wireless Status: NPCAP_RAW_80211_NOT_ENABLED
```

### Windows NDIS & Intel Wi-Fi Driver Architectural Constraints

1. **Intel Wireless Driver Policy**: Intel's official Windows drivers for Wi-Fi 6/6E/7 chipsets (including the AX200, AX201, AX210, and AX211 series) do not expose an 802.11 promiscuous or monitor mode interface to the NDIS 6.x driver stack. 
2. **Ethernet Emulation Layer**: Under Windows, the Intel driver operates strictly in Managed Station mode (BSS / Infrastructure). The driver receives raw 802.11 frames, translates valid data frames into synthetic 802.3 Ethernet frames for the Windows TCP/IP stack, and completely drops 802.11 management frames (Beacons, Probe Requests, Authentications, Deauthentications, Disassociations) and control frames (RTS, CTS, ACK).
3. **Npcap Raw 802.11 Support**: Npcap supports raw 802.11 capture only when installed with the optional "Support raw 802.11 traffic" checkbox enabled **and** when paired with a Wi-Fi chipset/driver that implements the native Wi-Fi capture API. On this system, `dot11_support_enabled` is `False`.
4. **Feasibility of Real-Time 802.11 Capture**: To perform genuine live 802.11 monitoring on this host, one of the following hardware setups would be required:
   - An external USB wireless adapter based on an Atheros (AR9271) or MediaTek (MT7612U/RT3070) chipset paired with compatible monitor-mode drivers.
   - Booting a Linux environment (where the `iwlwifi` driver natively supports monitor mode on the AX211).

---

## 2. Traffic Source Taxonomies & Labeling Policy

To guarantee technical accuracy and eliminate any ambiguity in SOC telemetry, the system defines four mutually exclusive traffic sources:

```
                      +------------------------------------------+
                      |         Traffic Source Taxonomy          |
                      +------------------------------------------+
                                           |
         +-----------------+---------------+----------------+-----------------+
         |                 |                                |                 |
         v                 v                                v                 v
   LIVE_CAPTURE       PCAP_REPLAY                      AWID2_REPLAY       SIMULATION
  (Live Host IP      (Deterministic                  (Deterministic     (Synthetic
   via Npcap)         PCAP Replay)                    Parquet Replay)    Test Data)
```

| Source Identifier | Definition & Data Origin | Hardware Requirements | Realistic Operational Use |
| :--- | :--- | :--- | :--- |
| `LIVE_CAPTURE` | Real-time packet acquisition via Npcap from active physical host interfaces. | Npcap driver installed; administrator rights if AdminOnly is enabled. | Live host network anomaly detection (TCP/UDP/ICMP traffic). |
| `PCAP_REPLAY` | Sequential, deterministic replay of previously recorded IEEE 802.11 or Ethernet PCAP/PCAPNG capture files. | None (software parsing). | Validating detection pipelines against real-world Wi-Fi attack captures. |
| `AWID2_REPLAY` | High-throughput streaming replay of prepared AWID2 feature partitions (Full Train, Reduced Test). | None (PyArrow parquet stream). | Benchmark model evaluation and sensitivity sweeps. |
| `SIMULATION` | Statistically or procedurally generated traffic and synthetic flow vectors. | None. | Unit testing, stress testing, and dashboard frontend demonstration. |

---

## 3. Implementation of the Zero-Misrepresentation Policy

Prior to Phase 5, certain parts of the dashboard telemetry used generic or legacy labels such as `WIFI_80211` or `HOST_IP_LIVE`, which could create the false impression that raw 802.11 packets were being sniffed out of the air.

The following repairs were executed:

1. **`UnifiedCaptureSource` Enum Extension** (`src/storage/unified_event.py`):
   ```python
   class UnifiedCaptureSource(str, Enum):
       LIVE_CAPTURE = "LIVE_CAPTURE"
       PCAP_REPLAY = "PCAP_REPLAY"
       AWID2_REPLAY = "AWID2_REPLAY"
       SIMULATION = "SIMULATION"
       # Backward compatibility aliases
       WIFI_80211 = "LIVE_CAPTURE"
       HOST_IP = "LIVE_CAPTURE"
   ```

2. **Telemetry Tracking** (`src/dashboard/state_manager.py`):
   - `SystemTelemetry` now carries an explicit `traffic_source` field:
     - Default: `"IDLE"`
     - On live host sniffing: `"LIVE_CAPTURE"`
     - On PCAP replay: `"PCAP_REPLAY"`
     - On synthetic generation: `"SIMULATION"`

3. **Topbar Labeling in the Frontend** (`src/dashboard/static/js/pages/overview.js`):
   - The UI topbar element `#topbar-capture-source` dynamically displays the verified traffic source:
     - `LIVE_CAPTURE`: Displayed in green/blue badge when live host capture is running.
     - `PCAP_REPLAY`: Displayed in yellow/purple badge with filename when offline PCAP replay is active.
     - `IDLE`: Displayed in subdued gray when ingestion is stopped.

4. **Safety and Permission Check**:
   - Live capture execution calls `inspect_npcap()` and `check_is_admin()`. If elevated rights are needed, it returns `PERMISSION_REQUIRED` rather than falling back silently to fake data.
   - Synthetic traffic is never introduced into live monitoring sessions without explicit `"SIMULATION"` tagging.

---

## 4. Operational Recommendations

1. **For Wireless 802.11 Research & Attack Evaluation**: Use `PCAP_REPLAY` or `AWID2_REPLAY`. Uploading genuine 802.11 capture files via the Dataset Laboratory or PCAP Analyzer provides 100% faithful testing of deauthentication, disassociation, and beacon flood attacks without requiring hardware modifications.
2. **For Live Host Sniffing**: The system can capture live IP packets via Npcap on the Intel AX211 interface (`LIVE_CAPTURE`), feeding the 19-feature Host-IP Flow detector.
3. **For Field Deployment**: If real-time 802.11 air monitoring is required, connect an external Alfa AWUS036ACM / AWUS036ACH USB adapter and install the WinPcap/Npcap monitor-mode compatible driver package.
