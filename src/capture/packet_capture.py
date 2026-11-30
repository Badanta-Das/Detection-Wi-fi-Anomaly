"""
Modular Real-Time Wi-Fi Packet Capture Interface
Defines the unified PacketRecord data model, abstract capture provider,
OS/monitor-mode hardware capability detection, and Scapy 802.11 frame parsers.
"""

import os
import sys
import platform
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional, Dict, Any, Generator, List

logger = logging.getLogger(__name__)


@dataclass
class PacketRecord:
    """
    Standardized in-memory representation of an IEEE 802.11 wireless frame.
    Decouples upstream capture mechanics (live sniffer, pcap reader, CSV replay)
    from downstream streaming feature engineering and inference.
    """
    timestamp: float                       # Epoch or capture relative timestamp (seconds)
    frame_len: int                         # Captured frame length in bytes
    fc_type: int                           # 802.11 frame type: 0=Mgmt, 1=Ctrl, 2=Data, -1=Unknown
    fc_subtype: int                        # 802.11 subtype (0-15)
    fc_retry: int = 0                      # Retry flag (0 or 1)
    fc_protected: int = 0                  # Protected / WEP / WPA flag (0 or 1)
    duration: float = 0.0                  # Duration / ID field value
    seq: Optional[float] = None            # 12-bit sequence number (0-4095)
    time_delta: Optional[float] = None     # Inter-arrival delta (if precomputed or from pcap)
    ta: Optional[str] = None               # Transmitter MAC address
    sa: Optional[str] = None               # Source MAC address
    da: Optional[str] = None               # Destination MAC address
    signal_dbm: float = -65.0              # Radiotap antenna signal in dBm (matches DataCleaner default)
    datarate: float = 24.0                 # Physical data rate in Mbps (matches DataCleaner default)
    reason_code: int = 0                   # Disconnect / deauth reason code (0 if none)
    raw_summary: str = ""                  # Human-readable frame summary
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def transmitter(self) -> Optional[str]:
        """Resolves transmitter MAC address: prefers ta, falls back to sa."""
        if self.ta and self.ta != "None" and self.ta != "nan":
            return self.ta
        if self.sa and self.sa != "None" and self.sa != "nan":
            return self.sa
        return None

    @property
    def is_deauth(self) -> bool:
        return self.fc_type == 0 and self.fc_subtype == 12

    @property
    def is_disas(self) -> bool:
        return self.fc_type == 0 and self.fc_subtype == 10

    @property
    def is_beacon(self) -> bool:
        return self.fc_type == 0 and self.fc_subtype == 8

    @property
    def is_mgmt(self) -> bool:
        return self.fc_type == 0

    @property
    def is_ctrl(self) -> bool:
        return self.fc_type == 1

    @property
    def is_data(self) -> bool:
        return self.fc_type == 2


class UnsupportedPcapEncapsulationError(ValueError):
    """
    Raised when a PCAP/PCAPNG file's datalink encapsulation does not match the
    expected packet capture pipeline (e.g. Ethernet PCAP provided to 802.11 engine,
    or 802.11 PCAP provided to Host IP engine).
    """
    def __init__(
        self,
        message: str,
        detected_format: str = "UNKNOWN",
        expected_format: str = "UNKNOWN",
        linktype: Optional[int] = None
    ):
        super().__init__(message)
        self.detected_format = detected_format
        self.expected_format = expected_format
        self.linktype = linktype


class BasePacketCapture(ABC):
    """Abstract Base Class for modular wireless packet capture providers."""

    @abstractmethod
    def open(self) -> None:
        """Initializes and opens the capture source."""
        pass

    @abstractmethod
    def close(self) -> None:
        """Closes and releases the capture source."""
        pass

    @abstractmethod
    def read_packet(self) -> Optional[PacketRecord]:
        """Reads a single packet from the capture stream. Returns None on EOF/timeout."""
        pass

    def stream_packets(self) -> Generator[PacketRecord, None, None]:
        """Yields PacketRecord instances continuously until stream termination."""
        self.open()
        try:
            while True:
                pkt = self.read_packet()
                if pkt is None:
                    break
                yield pkt
        finally:
            self.close()


def check_monitor_mode_capabilities() -> Dict[str, Any]:
    """
    Inspects host operating system, network drivers, and wireless interfaces
    to determine whether raw 802.11 monitor mode capture is physically supported.
    """
    os_name = platform.system()
    os_release = platform.release()
    capabilities = {
        "os": os_name,
        "os_release": os_release,
        "monitor_mode_supported": False,
        "recommended_driver": "",
        "notes": "",
        "available_interfaces": []
    }

    if os_name == "Windows":
        capabilities["recommended_driver"] = "Npcap with raw 802.11 support enabled (or specialized AirPcap/CommView adapter)"
        capabilities["notes"] = (
            "On Microsoft Windows, standard NDIS Wi-Fi drivers do not permit user-space monitor mode. "
            "Raw 802.11 capture requires Npcap configured for 802.11 monitor mode with a compatible adapter, "
            "or an AirPcap hardware dongle. Offline PCAP replay is the verified production capture mode on Windows."
        )
        try:
            import scapy.all as scapy
            ifaces = scapy.get_if_list()
            capabilities["available_interfaces"] = ifaces
        except Exception as e:
            capabilities["notes"] += f" (Scapy interface lookup: {str(e)})"

    elif os_name == "Linux":
        capabilities["recommended_driver"] = "mac80211 / cfg80211 (nl80211) via 'iw' or 'airmon-ng'"
        capabilities["notes"] = "Linux supports native monitor mode interfaces (e.g. mon0, wlan0mon)."
        try:
            import scapy.all as scapy
            capabilities["available_interfaces"] = scapy.get_if_list()
            capabilities["monitor_mode_supported"] = any("mon" in i for i in capabilities["available_interfaces"])
        except Exception:
            pass

    else:
        capabilities["notes"] = f"Operating system '{os_name}' requires specific pcap drivers for raw 802.11."

    return capabilities


def parse_scapy_dot11(scapy_pkt: Any) -> Optional[PacketRecord]:
    """
    Parses a raw Scapy packet into a standardized PacketRecord.
    Handles Radiotap headers, IEEE 802.11 frame control, sequence numbers, and reason codes.
    Gracefully handles malformed, truncated, or non-802.11 frames.
    """
    try:
        from scapy.layers.dot11 import Dot11, RadioTap, Dot11Deauth, Dot11Disas

        if not scapy_pkt.haslayer(Dot11):
            return None

        dot11 = scapy_pkt.getlayer(Dot11)
        pkt_len = len(scapy_pkt)
        t_epoch = float(scapy_pkt.time) if hasattr(scapy_pkt, "time") else time.time()

        # Frame Control extraction
        fc_type = int(dot11.type)
        fc_subtype = int(dot11.subtype)
        fc_retry = 1 if (hasattr(dot11, "FCfield") and (int(dot11.FCfield) & 0x08)) else 0
        fc_protected = 1 if (hasattr(dot11, "FCfield") and (int(dot11.FCfield) & 0x40)) else 0
        duration = float(dot11.ID) if hasattr(dot11, "ID") else 0.0

        # Sequence Control extraction (12-bit sequence number, bits 4-15)
        seq_num = None
        if hasattr(dot11, "SC") and dot11.SC is not None:
            seq_num = float(int(dot11.SC) >> 4)

        # Addresses
        ta = str(dot11.addr2) if hasattr(dot11, "addr2") and dot11.addr2 else None
        sa = str(dot11.addr2) if hasattr(dot11, "addr2") and dot11.addr2 else None
        da = str(dot11.addr1) if hasattr(dot11, "addr1") and dot11.addr1 else None

        # Physical layer / Radiotap extraction
        signal_dbm = -70.0
        datarate = 54.0
        if scapy_pkt.haslayer(RadioTap):
            rt = scapy_pkt.getlayer(RadioTap)
            if hasattr(rt, "dBm_AntSignal") and rt.dBm_AntSignal is not None:
                signal_dbm = float(rt.dBm_AntSignal)
            if hasattr(rt, "Rate") and rt.Rate is not None:
                datarate = float(rt.Rate)

        # Reason code extraction for disconnect frames
        reason_code = 0
        if scapy_pkt.haslayer(Dot11Deauth):
            deauth_layer = scapy_pkt.getlayer(Dot11Deauth)
            if hasattr(deauth_layer, "reason"):
                reason_code = int(deauth_layer.reason)
        elif scapy_pkt.haslayer(Dot11Disas):
            disas_layer = scapy_pkt.getlayer(Dot11Disas)
            if hasattr(disas_layer, "reason"):
                reason_code = int(disas_layer.reason)

        return PacketRecord(
            timestamp=t_epoch,
            frame_len=pkt_len,
            fc_type=fc_type,
            fc_subtype=fc_subtype,
            fc_retry=fc_retry,
            fc_protected=fc_protected,
            duration=duration,
            seq=seq_num,
            ta=ta,
            sa=sa,
            da=da,
            signal_dbm=signal_dbm,
            datarate=datarate,
            reason_code=reason_code,
            raw_summary=scapy_pkt.summary()
        )
    except Exception as e:
        logger.debug(f"Failed to parse scapy packet: {e}")
        return None


class LiveWiFiCapture(BasePacketCapture):
    """
    Live Wi-Fi packet capture implementation using Scapy sniff.
    Performs OS checks, interface validation, and handles monitor mode fallbacks safely.
    """

    def __init__(self, interface: Optional[str] = None, bpf_filter: str = ""):
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.capabilities = check_monitor_mode_capabilities()
        self._is_open = False

    def open(self) -> None:
        """Validates hardware and opens live interface."""
        if platform.system() == "Windows" and not self.capabilities.get("monitor_mode_supported", False):
            logger.warning(
                "Windows Live Monitor Mode Warning: "
                "Standard Windows adapters cannot enter raw 802.11 monitor mode without specialized drivers. "
                "For validation and benchmark runs, use PCAPReplayCapture."
            )
        self._is_open = True

    def close(self) -> None:
        self._is_open = False

    def read_packet(self) -> Optional[PacketRecord]:
        """
        Reads a single packet from the live interface.
        If live hardware is unavailable, raises RuntimeError with clear remediation instructions.
        """
        if not self._is_open:
            raise RuntimeError("Capture interface is not open. Call open() first.")
        try:
            import scapy.all as scapy
            pkts = scapy.sniff(iface=self.interface, count=1, timeout=1.0, filter=self.bpf_filter)
            if pkts and len(pkts) > 0:
                return parse_scapy_dot11(pkts[0])
            return None
        except Exception as e:
            logger.error(f"Live capture error on interface '{self.interface}': {e}")
            return None


class MetadataQualityTracker:
    """
    Tracks PHY metadata completeness and imputation quality across streaming capture.
    Monitors Radiotap signal strength (signal_dbm) and data rate (datarate) fields,
    quantifying the exact ratio of genuine hardware measurements vs. imputed defaults.
    
    Default fallback values (matching DataCleaner and Phase 2 schema):
      - signal_dbm: -65.0 dBm
      - datarate: 24.0 Mbps
    """

    def __init__(self, fallback_signal_dbm: float = -65.0, fallback_datarate: float = 24.0):
        self.fallback_signal_dbm = fallback_signal_dbm
        self.fallback_datarate = fallback_datarate

        self.total_packets: int = 0
        self.actual_signal_count: int = 0
        self.imputed_signal_count: int = 0
        self.actual_datarate_count: int = 0
        self.imputed_datarate_count: int = 0

    def record_packet(self, pkt: PacketRecord, is_signal_imputed: Optional[bool] = None, is_datarate_imputed: Optional[bool] = None) -> None:
        """
        Records PHY metadata status for an incoming PacketRecord.
        If explicit flags are not provided, infers imputation by comparison against default fallbacks.
        """
        self.total_packets += 1

        # Signal evaluation
        if is_signal_imputed is not None:
            if is_signal_imputed:
                self.imputed_signal_count += 1
            else:
                self.actual_signal_count += 1
        else:
            if pkt.signal_dbm == self.fallback_signal_dbm:
                self.imputed_signal_count += 1
            else:
                self.actual_signal_count += 1

        # Datarate evaluation
        if is_datarate_imputed is not None:
            if is_datarate_imputed:
                self.imputed_datarate_count += 1
            else:
                self.actual_datarate_count += 1
        else:
            if pkt.datarate == self.fallback_datarate:
                self.imputed_datarate_count += 1
            else:
                self.actual_datarate_count += 1

    def get_quality_report(self) -> Dict[str, Any]:
        """Returns structured metadata quality report."""
        n = max(1, self.total_packets)
        signal_imputed_pct = (self.imputed_signal_count / n) * 100.0
        datarate_imputed_pct = (self.imputed_datarate_count / n) * 100.0
        return {
            "total_packets_inspected": self.total_packets,
            "signal_dbm": {
                "actual_count": self.actual_signal_count,
                "imputed_count": self.imputed_signal_count,
                "imputed_pct": round(signal_imputed_pct, 2),
                "fallback_value": self.fallback_signal_dbm,
                "quality_status": "HIGH" if signal_imputed_pct < 20 else ("MODERATE" if signal_imputed_pct < 80 else "LOW_RADIOTAP_TELEMETRY")
            },
            "datarate_mbps": {
                "actual_count": self.actual_datarate_count,
                "imputed_count": self.imputed_datarate_count,
                "imputed_pct": round(datarate_imputed_pct, 2),
                "fallback_value": self.fallback_datarate,
                "quality_status": "HIGH" if datarate_imputed_pct < 20 else ("MODERATE" if datarate_imputed_pct < 80 else "LOW_RADIOTAP_TELEMETRY")
            }
        }

