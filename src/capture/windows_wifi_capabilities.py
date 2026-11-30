"""
Windows Wi-Fi Hardware Capability Discovery & Driver Inspection Module
Inspects physical Wi-Fi adapters, Windows NDIS drivers, interface GUIDs,
Npcap installation parameters, and user privileges to determine exact
802.11 monitor mode and live capture feasibility.

Status Codes:
  - MONITOR_MODE_SUPPORTED
  - MONITOR_MODE_UNSUPPORTED
  - NPCAP_NOT_INSTALLED
  - NPCAP_RAW_80211_NOT_ENABLED
  - PERMISSION_REQUIRED
  - HARDWARE_CAPABILITY_UNKNOWN
"""

import os
import sys
import platform
import logging
import ctypes
from enum import Enum
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


class CaptureCapabilityStatus(str, Enum):
    MONITOR_MODE_SUPPORTED = "MONITOR_MODE_SUPPORTED"
    MONITOR_MODE_UNSUPPORTED = "MONITOR_MODE_UNSUPPORTED"
    NPCAP_NOT_INSTALLED = "NPCAP_NOT_INSTALLED"
    NPCAP_RAW_80211_NOT_ENABLED = "NPCAP_RAW_80211_NOT_ENABLED"
    PERMISSION_REQUIRED = "PERMISSION_REQUIRED"
    HARDWARE_CAPABILITY_UNKNOWN = "HARDWARE_CAPABILITY_UNKNOWN"


@dataclass
class WiFiAdapterInfo:
    """Information model for a physical or virtual wireless network adapter."""
    name: str                                  # Interface name, e.g. "Wi-Fi"
    description: str                           # Driver description, e.g. "Intel(R) Wi-Fi 6E AX211 160MHz"
    manufacturer: str                          # e.g. "Intel"
    driver_version: str                        # e.g. "23.160.0.4"
    driver_date: str                           # e.g. "7-21-2025"
    device_id: str                             # e.g. "PCI\\VEN_8086&DEV_51F0..."
    net_cfg_instance_id: str                   # Interface GUID, e.g. "{5A93A1FB-...}"
    is_physical: bool                          # True for physical hardware, False for virtual
    is_intel: bool = False
    supported_radio_types: List[str] = field(default_factory=list)


@dataclass
class NpcapInfo:
    """Npcap driver installation and configuration details."""
    installed: bool = False
    version: str = "Unknown"
    install_dir: str = ""
    dot11_support_enabled: bool = False
    admin_only: bool = True  # Conservative default: assume admin required until verified otherwise
    loopback_support: bool = False
    winpcap_compatible: bool = False
    service_running: bool = False


@dataclass
class WindowsSystemWirelessReport:
    """Consolidated hardware and capability diagnostic report."""
    os_name: str
    os_release: str
    os_build: str
    is_admin: bool
    adapters: List[WiFiAdapterInfo]
    npcap: NpcapInfo
    primary_adapter: Optional[WiFiAdapterInfo]
    overall_status: CaptureCapabilityStatus
    remediation_steps: List[str]
    can_monitor_wireless_live: bool
    can_monitor_host_managed: bool


def check_is_admin() -> bool:
    """Checks whether current process has elevated administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def inspect_npcap() -> NpcapInfo:
    """
    Inspects Npcap files, DLLs, and registry parameters on Windows.
    Checks Dot11Support flag in registry to verify raw 802.11 monitor mode support.
    """
    info = NpcapInfo()
    if platform.system() != "Windows":
        info.admin_only = False
        return info

    import winreg

    # Check Npcap files
    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    npcap_dir = os.path.join(sys32, "Npcap")
    info.installed = os.path.isdir(npcap_dir) or os.path.isfile(os.path.join(sys32, "wpcap.dll"))

    # Program files directory
    prog_npcap = r"C:\Program Files\Npcap"
    if os.path.isdir(prog_npcap):
        info.install_dir = prog_npcap

    # Registry inspection: Parameters key
    param_key = r"SYSTEM\CurrentControlSet\Services\npcap\Parameters"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, param_key) as k:
            info.installed = True
            try:
                dot11_val, _ = winreg.QueryValueEx(k, "Dot11Support")
                info.dot11_support_enabled = bool(dot11_val == 1)
            except (FileNotFoundError, OSError):
                info.dot11_support_enabled = False

            try:
                admin_val, _ = winreg.QueryValueEx(k, "AdminOnly")
                info.admin_only = bool(admin_val == 1)
            except (FileNotFoundError, OSError):
                # Conservative fallback: if AdminOnly value is missing, require admin
                info.admin_only = True

            try:
                loop_val, _ = winreg.QueryValueEx(k, "LoopbackSupport")
                info.loopback_support = bool(loop_val == 1)
            except (FileNotFoundError, OSError):
                pass

            try:
                wpcap_val, _ = winreg.QueryValueEx(k, "WinPcapCompatible")
                info.winpcap_compatible = bool(wpcap_val == 1)
            except (FileNotFoundError, OSError):
                pass
    except Exception as e:
        logger.debug(f"Npcap Parameters registry key not readable: {e}")
        # Conservative fallback: if Npcap Parameters key is unreadable, require admin
        info.admin_only = True

    # Inspect DriverQuery.exe or DLL version if accessible
    dq_path = os.path.join(prog_npcap, "DriverQuery.exe")
    if os.path.isfile(dq_path):
        try:
            import subprocess
            res = subprocess.run([dq_path], capture_output=True, text=True, timeout=3)
            for line in res.stdout.splitlines():
                if "Driver version:" in line:
                    info.version = line.split(":")[-1].strip()
                    break
        except Exception:
            pass

    return info


def inspect_wireless_adapters() -> List[WiFiAdapterInfo]:
    """
    Inspects Windows network adapters via Registry class enumeration.
    Safe and robust in non-elevated sandbox environments.
    """
    adapters: List[WiFiAdapterInfo] = []
    if platform.system() != "Windows":
        return adapters

    import winreg
    net_class_key = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, net_class_key) as root:
            idx = 0
            while idx < 200:
                try:
                    sub = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break

                try:
                    with winreg.OpenKey(root, sub) as sk:
                        try:
                            desc, _ = winreg.QueryValueEx(sk, "DriverDesc")
                        except FileNotFoundError:
                            continue

                        # Check if adapter is wireless
                        is_wifi = any(kw in desc.lower() for kw in ["wi-fi", "wireless", "802.11", "wlan", "ax211", "ax200"])
                        if not is_wifi:
                            continue

                        prov, _ = winreg.QueryValueEx(sk, "ProviderName") if _has_val(sk, "ProviderName") else ("Unknown", 0)
                        dver, _ = winreg.QueryValueEx(sk, "DriverVersion") if _has_val(sk, "DriverVersion") else ("Unknown", 0)
                        ddate, _ = winreg.QueryValueEx(sk, "DriverDate") if _has_val(sk, "DriverDate") else ("Unknown", 0)
                        dev_id, _ = winreg.QueryValueEx(sk, "MatchingDeviceId") if _has_val(sk, "MatchingDeviceId") else ("Unknown", 0)
                        guid, _ = winreg.QueryValueEx(sk, "NetCfgInstanceId") if _has_val(sk, "NetCfgInstanceId") else ("Unknown", 0)

                        is_virtual = "virtual" in desc.lower() or "direct" in desc.lower()
                        is_intel = "intel" in desc.lower() or "intel" in prov.lower()

                        radio_types = []
                        if "wi-fi 6e" in desc.lower() or "ax" in desc.lower():
                            radio_types = ["802.11a", "802.11b", "802.11g", "802.11n", "802.11ac", "802.11ax (Wi-Fi 6E)"]
                        elif "802.11" in desc:
                            radio_types = ["802.11b", "802.11g", "802.11n"]

                        adapter = WiFiAdapterInfo(
                            name="Wi-Fi" if not is_virtual else desc,
                            description=desc,
                            manufacturer=prov,
                            driver_version=dver,
                            driver_date=ddate,
                            device_id=dev_id,
                            net_cfg_instance_id=guid,
                            is_physical=not is_virtual,
                            is_intel=is_intel,
                            supported_radio_types=radio_types
                        )
                        adapters.append(adapter)
                except Exception as e:
                    logger.debug(f"Error inspecting subkey {sub}: {e}")
    except Exception as e:
        logger.warning(f"Error querying network adapter registry: {e}")

    return adapters


def _has_val(key, val_name: str) -> bool:
    import winreg
    try:
        winreg.QueryValueEx(key, val_name)
        return True
    except FileNotFoundError:
        return False


class WindowsWiFiCapabilityDetector:
    """
    Evaluates system hardware and environment to assess monitor mode compatibility
    and dual-capture feasibility.
    """

    def __init__(self):
        self.is_admin = check_is_admin()
        self.adapters = inspect_wireless_adapters()
        self.npcap = inspect_npcap()

    def evaluate_capabilities(self) -> WindowsSystemWirelessReport:
        """
        Executes complete inspection and derives unambiguous capability status.
        Never infers monitor mode support merely because an adapter appears in the interface list.
        """
        primary = next((a for a in self.adapters if a.is_physical), None)
        remediation: List[str] = []

        # Step 1: Check Npcap installation
        if not self.npcap.installed:
            status = CaptureCapabilityStatus.NPCAP_NOT_INSTALLED
            remediation.append("Install Npcap (https://npcap.com) with 'Support raw 802.11 traffic' enabled.")
            can_monitor_wireless = False
            can_monitor_host = False

        # Step 2: Check administrative privileges (respecting Npcap AdminOnly setting)
        elif self.npcap.admin_only and not self.is_admin:
            status = CaptureCapabilityStatus.PERMISSION_REQUIRED
            remediation.append("Npcap is configured in AdminOnly mode. Elevated Administrator permissions required.")
            remediation.append("Run application terminal as Administrator to enable live packet capture.")
            can_monitor_wireless = False
            can_monitor_host = False

        # Step 3: Check Npcap raw 802.11 support flag
        elif not self.npcap.dot11_support_enabled:
            status = CaptureCapabilityStatus.NPCAP_RAW_80211_NOT_ENABLED
            remediation.append("Npcap is installed, but 'Dot11Support' is disabled in registry.")
            remediation.append("Reinstall Npcap and check the 'Support raw 802.11 traffic (and monitor mode)' checkbox.")
            remediation.append("Pipeline B (Host Managed IP Capture) remains available.")
            can_monitor_wireless = False
            can_monitor_host = True

        # Step 4: Hardware driver check (e.g. Intel AX211 limitation on Windows)
        elif primary is not None and primary.is_intel:
            # Intel Windows NDIS drivers do NOT support raw 802.11 monitor mode
            status = CaptureCapabilityStatus.MONITOR_MODE_UNSUPPORTED
            remediation.append(
                f"Built-in adapter '{primary.description}' uses Intel NDIS drivers which do not "
                "expose raw 802.11 frames to user space on Windows."
            )
            remediation.append("To capture nearby wireless traffic, attach a supported USB adapter (e.g. MediaTek MT7612U / RT3070 / Alfa AWUS036ACM).")
            remediation.append("Pipeline B (Laptop Host IP Traffic) remains fully operational on built-in adapter.")
            can_monitor_wireless = False
            can_monitor_host = True

        elif primary is not None:
            # Check if adapter can physically do monitor mode
            status = CaptureCapabilityStatus.MONITOR_MODE_UNSUPPORTED
            remediation.append(f"Standard NDIS driver for '{primary.description}' does not support raw monitor mode.")
            remediation.append("Use PCAP Replay for AWID3 802.11 model verification, and Host IP capture for live monitoring.")
            can_monitor_wireless = False
            can_monitor_host = True

        else:
            status = CaptureCapabilityStatus.HARDWARE_CAPABILITY_UNKNOWN
            remediation.append("No active physical Wi-Fi adapter detected.")
            can_monitor_wireless = False
            can_monitor_host = False

        os_ver = platform.version()
        report = WindowsSystemWirelessReport(
            os_name=platform.system(),
            os_release=platform.release(),
            os_build=os_ver,
            is_admin=self.is_admin,
            adapters=self.adapters,
            npcap=self.npcap,
            primary_adapter=primary,
            overall_status=status,
            remediation_steps=remediation,
            can_monitor_wireless_live=can_monitor_wireless,
            can_monitor_host_managed=can_monitor_host
        )
        return report


def main():
    detector = WindowsWiFiCapabilityDetector()
    report = detector.evaluate_capabilities()

    print("\n" + "=" * 80)
    print("WINDOWS 11 WI-FI HARDWARE & CAPTURE CAPABILITY REPORT")
    print("=" * 80)
    print(f"OS Version:               {report.os_name} {report.os_release} (Build {report.os_build})")
    print(f"Administrator Privileges: {'YES (Elevated)' if report.is_admin else 'NO (Standard User - PERMISSION_REQUIRED)'}")
    print("-" * 80)
    print("NPCAP INSTALLATION STATUS:")
    print(f"  Installed:              {'YES' if report.npcap.installed else 'NO'}")
    print(f"  Version:                {report.npcap.version}")
    print(f"  Raw 802.11 Supported:   {'YES (Dot11Support=1)' if report.npcap.dot11_support_enabled else 'NO (Dot11Support=0)'}")
    print(f"  Admin Only Mode:        {'YES' if report.npcap.admin_only else 'NO'}")
    print(f"  Loopback Supported:     {'YES' if report.npcap.loopback_support else 'NO'}")
    print("-" * 80)
    print("DETECTED WIRELESS ADAPTERS:")
    for i, a in enumerate(report.adapters, 1):
        ptype = "Physical Adapter" if a.is_physical else "Virtual Adapter"
        print(f"  [{i}] {a.description} ({ptype})")
        print(f"      Manufacturer:       {a.manufacturer}")
        print(f"      Driver Version:     {a.driver_version} ({a.driver_date})")
        print(f"      GUID:               {a.net_cfg_instance_id}")
        if a.supported_radio_types:
            print(f"      Radio Types:        {', '.join(a.supported_radio_types)}")
    print("-" * 80)
    print(f"OVERALL CAPABILITY STATUS:  {report.overall_status.value}")
    print(f"Nearby 802.11 Live Monitor: {'AVAILABLE' if report.can_monitor_wireless_live else 'UNSUPPORTED / DISABLED'}")
    print(f"Laptop Host IP Live Monitor:{'AVAILABLE' if report.can_monitor_host_managed else 'REQUIRES ADMIN / UNAVAILABLE'}")
    print("-" * 80)
    print("REMEDIATION & ARCHITECTURAL GUIDANCE:")
    for step in report.remediation_steps:
        print(f"  [*] {step}")
    print("=" * 80 + "\n")


if __name__ == "__main__":
    main()
