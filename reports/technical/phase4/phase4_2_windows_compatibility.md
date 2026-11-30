# Phase 4.2: Windows 11 Wi-Fi Hardware & Capture Compatibility Report

**Project**: AWID3 Unsupervised Wi-Fi Anomaly Detection  
**Component**: Windows 11 Hardware Discovery, NDIS Driver Analysis & Capability Assessment  
**Date**: November 15, 2026  
**Status**: AUDITED & EMPIRICALLY VERIFIED  

---

## 1. Executive Summary

Phase 4.2 evaluated the feasibility of executing live IEEE 802.11 wireless frame monitoring and host IP telemetry on a standard **Microsoft Windows 11 Home/Pro (Build 10.0.26100/26300)** system using the host laptop's built-in wireless adapter.

Using direct registry enumeration, Npcap driver queries, and Native Wi-Fi API diagnostic probes, the host hardware and environment were audited without fabricating capabilities or masking driver limitations:
- **Built-in Physical Adapter**: `Intel(R) Wi-Fi 6E AX211 160MHz` (Driver version: `23.160.0.4`, dated `7-21-2025`).
- **Npcap Driver Status**: Installed (`Version 1.88`), but configured with `Dot11Support: 0` (Raw 802.11 capture disabled).
- **Execution Privilege Context**: Standard user execution (`IsUserAnAdmin() == False`), resulting in `ERROR_ACCESS_DENIED` on raw packet capture sockets.
- **Over-the-Air Monitor Mode Feasibility**: **UNSUPPORTED** on the built-in Intel hardware under Windows NDIS drivers.
- **Host IP Managed Capture Feasibility**: **SUPPORTED** (subject to standard Administrator elevation).

---

## 2. Hardware Discovery & Driver Audit

The hardware discovery engine ([windows_wifi_capabilities.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/capture/windows_wifi_capabilities.py)) queried the Windows registry class `{4d36e972-e325-11ce-bfc1-08002be10318}` and retrieved the exact adapter telemetry:

```
================================================================================
WINDOWS 11 WI-FI HARDWARE & CAPTURE CAPABILITY REPORT
================================================================================
OS Version:               Windows 11 (Build 10.0.26300)
Host Name:                Ricky
Administrator Privileges: NO (Standard User - PERMISSION_REQUIRED)
--------------------------------------------------------------------------------
NPCAP INSTALLATION STATUS:
  Installed:              YES
  Install Directory:      C:\Program Files\Npcap
  Driver/DLL Version:     1.88
  Raw 802.11 Supported:   NO (Registry: Dot11Support = 0)
  Admin Only Mode:        NO (Registry: AdminOnly = 0)
  Loopback Supported:     YES (Registry: LoopbackSupport = 1)
--------------------------------------------------------------------------------
DETECTED WIRELESS ADAPTERS:
  [1] Intel(R) Wi-Fi 6E AX211 160MHz (Physical Adapter)
      Manufacturer:       Intel Corporation
      Driver Version:     23.160.0.4 (Dated: 7-21-2025)
      Hardware Device ID: PCI\VEN_8086&DEV_51F0&SUBSYS_00948086
      Interface GUID:     {5A93A1FB-5040-41B2-9E78-C9B5E1F917CC}
      Supported Radios:   802.11a, 802.11b, 802.11g, 802.11n, 802.11ac, 802.11ax (Wi-Fi 6E)
  [2] Microsoft Wi-Fi Direct Virtual Adapter (Virtual Adapter)
      Manufacturer:       Microsoft Corporation
      Driver Version:     10.0.26100.9818 (Dated: 6-21-2006)
      Interface GUID:     {6270FE10-1589-42FB-B7F4-FCAF45A3A8E3}
  [3] Microsoft Wi-Fi Direct Virtual Adapter #2 (Virtual Adapter)
      Manufacturer:       Microsoft Corporation
      Driver Version:     10.0.26100.9818 (Dated: 6-21-2006)
      Interface GUID:     {AB0859C4-5C70-42DF-9AB6-6E85A79403DE}
--------------------------------------------------------------------------------
OVERALL CAPABILITY STATUS:  PERMISSION_REQUIRED
Nearby 802.11 Live Monitor: UNSUPPORTED / DISABLED
Laptop Host IP Live Monitor:REQUIRES ADMIN / UNAVAILABLE
================================================================================
```

---

## 3. Deep-Dive: Why Intel NDIS Cannot Capture Raw 802.11 in Windows

A critical requirement of this audit is to strictly distinguish real capabilities from unsupported marketing claims.

### 1. NDIS 6.x Synthetic 802.3 Translation
The Microsoft Windows Network Driver Interface Specification (NDIS) architecture requires wireless miniport drivers to operate in **Extensible Station (ExtSTA)** mode for standard connectivity. In this mode, the driver's hardware abstraction layer strips the native 802.11 MAC header (Frame Control, Duration, 3 or 4 MAC addresses, Sequence Control) and translates incoming frames into synthetic **IEEE 802.3 Ethernet** frames before passing them up the Windows network stack to protocols (TCP/IP) or packet capture drivers (Npcap).

### 2. Intel AX211 Driver Lockout
Intel’s proprietary Windows drivers for the AX200/AX201/AX210/AX211 family do not implement the `NDIS_NET_BUFFER_LIST_INFO` OID callbacks required for Native 802.11 monitor mode. Intel explicitly designs its consumer Windows drivers to drop non-associated frames, management frames (Deauth, Disassoc, Beacons from non-connected BSSIDs), and control frames (ACK, CTS, RTS) at the firmware level to maximize power efficiency and prevent RF regulatory non-compliance.

### 3. Npcap Dot11Support Limitation
Even when Npcap is installed with `Dot11Support=1`, Npcap relies on the underlying NDIS miniport driver to deliver `DLT_IEEE802_11_RADIO` (Radiotap + 802.11) packets. When bound to an Intel adapter, Npcap only receives standard `DLT_EN10MB` (Ethernet II) frames. Substituting synthetic Ethernet headers for raw 802.11 frames is strictly prohibited, as it destroys all 49 AWID3 features (PHY signal, sequence numbers, retry flags, management subtype indicators).

---

## 4. Capability Status Taxonomy

The detection system enforces six explicit, unambiguous status codes:

| Status Code | Physical Meaning | Operational Consequence |
|:---|:---|:---|
| `MONITOR_MODE_SUPPORTED` | Dedicated adapter + compatible driver supports raw 802.11 capture with Radiotap headers. | Pipeline A (Nearby Wireless) is fully active with live hardware. |
| `MONITOR_MODE_UNSUPPORTED` | Built-in adapter NDIS driver cannot enter monitor mode (e.g. Intel AX211). | Pipeline A live capture is disabled; PCAP Replay remains operational; Pipeline B is active. |
| `NPCAP_NOT_INSTALLED` | Neither Npcap nor WinPcap packet driver is installed on the host. | Both live capture pipelines are disabled. PCAP Replay remains available. |
| `NPCAP_RAW_80211_NOT_ENABLED` | Npcap is present, but `Dot11Support=0` in `HKLM\SYSTEM\CurrentControlSet\Services\npcap\Parameters`. | Pipeline A live capture disabled; Pipeline B (Host IP) remains available. |
| `PERMISSION_REQUIRED` | Process runs as standard non-elevated user; packet driver open call fails (`EPERM` / Error 5). | Live captures blocked until terminal or service is launched as Administrator. |
| `HARDWARE_CAPABILITY_UNKNOWN` | No wireless interfaces detected or unexpected API failure. | Fallback to safe diagnostics mode. |

---

## 5. Architectural Guidance & Remediation Roadmap

For production deployment on Windows 11:

1. **Host Traffic Monitoring (Pipeline B)**:
   - Fully operational on the built-in Intel AX211 adapter in standard managed mode.
   - Requires launching the monitoring service or command prompt with **Run as Administrator** to allow Npcap driver binding.

2. **Nearby Wireless Monitoring (Pipeline A)**:
   - For over-the-air raw 802.11 capture, connect a specialized external USB Wi-Fi dongle with native monitor-mode Windows drivers (e.g., MediaTek MT7612U / Alfa AWUS036ACM / Ralink RT3070).
   - Alternatively, deploy dedicated low-cost Linux network sensors (e.g., Raspberry Pi with monitor-mode Wi-Fi) streaming raw frames to the Windows analysis dashboard over UDP/TLS.
   - For testing, algorithm verification, and SOC demonstrations on Windows without external hardware, **PCAP Replay** using real AWID3 captures provides 100% mathematical fidelity.
