"""
Phase 4.2: Standalone Windows Wi-Fi Adapter Capability Inspection Script
Outputs hardware specifications, Npcap driver configuration, permission status,
and detection feasibility for Pipeline A (Nearby 802.11) and Pipeline B (Host IP).
"""

import os
import sys
import json
import argparse

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.capture.windows_wifi_capabilities import (
    WindowsWiFiCapabilityDetector,
    CaptureCapabilityStatus
)


def main():
    parser = argparse.ArgumentParser(description="Windows Wi-Fi Adapter Capability Inspector")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON format")
    args = parser.parse_args()

    detector = WindowsWiFiCapabilityDetector()
    report = detector.evaluate_capabilities()

    if args.json:
        output_dict = {
            "os": {
                "name": report.os_name,
                "release": report.os_release,
                "build": report.os_build,
                "is_admin": report.is_admin
            },
            "npcap": {
                "installed": report.npcap.installed,
                "version": report.npcap.version,
                "dot11_support": report.npcap.dot11_support_enabled,
                "admin_only": report.npcap.admin_only,
                "loopback": report.npcap.loopback_support
            },
            "primary_adapter": {
                "description": report.primary_adapter.description if report.primary_adapter else None,
                "manufacturer": report.primary_adapter.manufacturer if report.primary_adapter else None,
                "driver_version": report.primary_adapter.driver_version if report.primary_adapter else None,
                "guid": report.primary_adapter.net_cfg_instance_id if report.primary_adapter else None,
                "is_intel": report.primary_adapter.is_intel if report.primary_adapter else False,
                "radio_types": report.primary_adapter.supported_radio_types if report.primary_adapter else []
            } if report.primary_adapter else None,
            "overall_status": report.overall_status.value,
            "can_monitor_wireless_live": report.can_monitor_wireless_live,
            "can_monitor_host_managed": report.can_monitor_host_managed,
            "remediation_steps": report.remediation_steps
        }
        print(json.dumps(output_dict, indent=2))
        return

    print("\n" + "=" * 80)
    print("PHASE 4.2 — WINDOWS 11 WI-FI HARDWARE & CAPTURE CAPABILITY INSPECTOR")
    print("=" * 80)
    print(f"OS Version:               {report.os_name} {report.os_release} (Build {report.os_build})")
    print(f"Elevated Privileges:      {'YES (Administrator)' if report.is_admin else 'NO (Standard User / Sandbox)'}")
    print("-" * 80)
    print("NPCAP PACKET CAPTURE DRIVER:")
    print(f"  Installed:              {'YES' if report.npcap.installed else 'NO'}")
    print(f"  Version:                {report.npcap.version}")
    print(f"  Dot11 Raw Support:      {'ENABLED (Dot11Support=1)' if report.npcap.dot11_support_enabled else 'DISABLED (Dot11Support=0)'}")
    print(f"  Loopback Driver:        {'AVAILABLE' if report.npcap.loopback_support else 'UNAVAILABLE'}")
    print("-" * 80)
    print("WIRELESS ADAPTER HARDWARE:")
    if report.primary_adapter:
        p = report.primary_adapter
        print(f"  Device Name:            {p.description}")
        print(f"  Manufacturer:           {p.manufacturer}")
        print(f"  Driver Version:         {p.driver_version} (Dated {p.driver_date})")
        print(f"  Interface GUID:         {p.net_cfg_instance_id}")
        print(f"  Supported Radios:       {', '.join(p.supported_radio_types)}")
    else:
        print("  No physical wireless adapter identified.")
    print("-" * 80)
    print(f"CAPABILITY VERDICT:       {report.overall_status.value}")
    print(f"Pipeline A (Nearby 802.11 Monitor):  {'AVAILABLE' if report.can_monitor_wireless_live else 'UNSUPPORTED ON THIS HARDWARE'}")
    print(f"Pipeline B (Laptop Host IP Traffic): {'AVAILABLE' if report.can_monitor_host_managed else 'REQUIRES ELEVATION / CURRENTLY BLOCKED'}")
    print("-" * 80)
    print("ARCHITECTURAL GUIDANCE:")
    for step in report.remediation_steps:
        print(f"  [>] {step}")
    print("=" * 80 + "\n")


if __name__ == "__main__":
    main()
