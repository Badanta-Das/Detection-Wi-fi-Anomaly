"""
Phase 4 Executable Script: Live Wi-Fi Monitor Mode Sniffer
Inspects host operating system, network interfaces, and monitor-mode capabilities.
Runs live packet sniffing when compatible hardware is present, or provides clean diagnostics.
"""

import os
import sys
import argparse
import logging
import platform

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.capture.packet_capture import LiveWiFiCapture, check_monitor_mode_capabilities
from src.streaming.stream_manager import StreamManager

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("live_monitor")


def main():
    parser = argparse.ArgumentParser(description="Real-Time Wi-Fi Streaming Pipeline: Live Monitor")
    parser.add_argument("--interface", type=str, default=None, help="Name or GUID of Wi-Fi interface in monitor mode.")
    parser.add_argument("--bpf", type=str, default="", help="Optional Berkeley Packet Filter (e.g. 'wlan').")
    parser.add_argument("--output-dir", type=str, default="reports/phase4/logs", help="Directory for event logs.")
    parser.add_argument("--force", action="store_true", help="Attempt live capture even if monitor mode is not confirmed.")
    args = parser.parse_args()

    print("\n" + "=" * 80)
    print("LIVE WI-FI MONITOR MODE HARDWARE & DRIVER DIAGNOSTIC")
    print("=" * 80)

    caps = check_monitor_mode_capabilities()
    print(f"Host Operating System:       {caps['os']} ({caps['os_release']})")
    print(f"Monitor Mode Supported:      {caps['monitor_mode_supported']}")
    print(f"Recommended Driver:          {caps['recommended_driver']}")
    print(f"Hardware Guidance:           {caps['notes']}")
    print("-" * 80)
    print("Available Network Interfaces on Host:")
    for iface in caps.get("available_interfaces", []):
        print(f"  - {iface}")
    print("=" * 80)

    if not caps.get("monitor_mode_supported", False) and not args.force:
        print("\n[!] LIVE CAPTURE STATUS: MONITOR MODE NOT DETECTED ON CURRENT HARDWARE.")
        print("    In accordance with Phase 4 specifications, live monitoring cannot be claimed as functional")
        print("    without hardware testing on a monitor-mode-capable wireless adapter (e.g. Linux with mac80211,")
        print("    or Windows with specialized AirPcap / CommView drivers).")
        print("\n[*] Recommended next step for testing and evaluation:")
        print("    Run offline PCAP replay instead:")
        print("    python scripts/run_offline_replay.py --speed 0.0")
        print("\n    To force an attempt on a specific interface anyway, run:")
        print("    python scripts/run_live_monitor.py --interface <IFACE> --force\n")
        return

    # If supported or forced
    if args.interface is None:
        if caps.get("available_interfaces"):
            args.interface = caps["available_interfaces"][0]
            logger.info(f"Defaulting to interface: {args.interface}")
        else:
            logger.error("No network interfaces detected on host.")
            return

    logger.info(f"Opening live Wi-Fi capture on interface: {args.interface}...")
    capture = LiveWiFiCapture(interface=args.interface, bpf_filter=args.bpf)
    manager = StreamManager(output_dir=args.output_dir)

    try:
        metrics = manager.run_stream(capture, progress_interval=1000)
        print(f"\n[✓] Live capture finished. Processed: {metrics['total_processed']} frames.")
    except KeyboardInterrupt:
        print("\n[!] Live capture stopped by user.")
    except Exception as e:
        logger.error(f"Live capture error: {e}")


if __name__ == "__main__":
    main()
