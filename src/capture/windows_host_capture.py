"""
Pipeline B: Windows Host IP Traffic Capture Module
Captures laptop-originated and laptop-received network traffic at the IP layer.
Extracts network flow metadata while strictly excluding application payloads (privacy-preserving).

Supported Sources:
  1. LiveWindowsHostCapture: Captures live host IP traffic via Npcap / Scapy in managed mode.
  2. PCAPHostCapture: Replays IP-layer traffic from standard Ethernet .pcap files.
  3. SimulatedHostTrafficCapture: Deterministic synthetic generator for testing and evaluation.
"""

import os
import sys
import time
import ipaddress
import platform
import logging
from abc import ABC, abstractmethod
from typing import Optional, Dict, Any, Generator, List, Tuple
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class HostPacketRecord:
    """Standardized representation of a host-level IP packet (Pipeline B)."""
    timestamp: float                       # Epoch arrival time
    src_ip: str                            # Source IPv4 or IPv6 address
    dst_ip: str                            # Destination IPv4 or IPv6 address
    protocol: str                          # "TCP", "UDP", "ICMP", "OTHER"
    packet_len: int                        # Total IP packet length in bytes
    src_port: Optional[int] = None         # Source port (TCP/UDP)
    dst_port: Optional[int] = None         # Destination port (TCP/UDP)
    tcp_flags: Dict[str, int] = field(default_factory=lambda: {
        "SYN": 0, "ACK": 0, "FIN": 0, "RST": 0, "PSH": 0, "URG": 0
    })
    is_outbound: bool = True               # True if packet originates from local host
    raw_summary: str = ""                  # Header summary (zero payload)

    @property
    def flow_key(self) -> Tuple[str, str, int, int, str]:
        """Bidirectional canonical 5-tuple key for flow tracking."""
        ip1, ip2 = sorted([self.src_ip, self.dst_ip])
        p1, p2 = sorted([self.src_port or 0, self.dst_port or 0])
        return (ip1, ip2, p1, p2, self.protocol)


def parse_scapy_ip(scapy_pkt: Any, local_ips: Optional[List[str]] = None) -> Optional[HostPacketRecord]:
    """
    Parses a raw Scapy packet into a HostPacketRecord.
    Extracts purely IP, transport headers, and flags; strips application payload.
    """
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.inet6 import IPv6

        t_epoch = float(scapy_pkt.time)
        pkt_len = len(scapy_pkt)

        src_ip = None
        dst_ip = None
        protocol = "OTHER"

        if scapy_pkt.haslayer(IP):
            ip_layer = scapy_pkt.getlayer(IP)
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            proto_num = int(ip_layer.proto)
            if proto_num == 6:
                protocol = "TCP"
            elif proto_num == 17:
                protocol = "UDP"
            elif proto_num == 1:
                protocol = "ICMP"
        elif scapy_pkt.haslayer(IPv6):
            ipv6_layer = scapy_pkt.getlayer(IPv6)
            src_ip = str(ipv6_layer.src)
            dst_ip = str(ipv6_layer.dst)
            protocol = "IPv6"
        else:
            return None

        src_port = None
        dst_port = None
        tcp_flags = {"SYN": 0, "ACK": 0, "FIN": 0, "RST": 0, "PSH": 0, "URG": 0}

        if scapy_pkt.haslayer(TCP):
            tcp_layer = scapy_pkt.getlayer(TCP)
            protocol = "TCP"
            src_port = int(tcp_layer.sport)
            dst_port = int(tcp_layer.dport)
            flags = str(tcp_layer.flags)
            tcp_flags["SYN"] = 1 if "S" in flags else 0
            tcp_flags["ACK"] = 1 if "A" in flags else 0
            tcp_flags["FIN"] = 1 if "F" in flags else 0
            tcp_flags["RST"] = 1 if "R" in flags else 0
            tcp_flags["PSH"] = 1 if "P" in flags else 0
            tcp_flags["URG"] = 1 if "U" in flags else 0

        elif scapy_pkt.haslayer(UDP):
            udp_layer = scapy_pkt.getlayer(UDP)
            protocol = "UDP"
            src_port = int(udp_layer.sport)
            dst_port = int(udp_layer.dport)

        elif scapy_pkt.haslayer(ICMP):
            protocol = "ICMP"

        # Determine direction
        is_outbound = True
        if local_ips and src_ip:
            is_outbound = src_ip in local_ips

        summary = f"{protocol} {src_ip}:{src_port or 0} -> {dst_ip}:{dst_port or 0} (Len={pkt_len})"

        return HostPacketRecord(
            timestamp=t_epoch,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            packet_len=pkt_len,
            src_port=src_port,
            dst_port=dst_port,
            tcp_flags=tcp_flags,
            is_outbound=is_outbound,
            raw_summary=summary
        )
    except Exception as e:
        logger.debug(f"Failed to parse host IP frame: {e}")
        return None


EXCLUDED_INTERFACE_KEYWORDS = [
    "virtual",
    "wi-fi direct",
    "direct virtual",
    "loopback",
    "bluetooth",
    "wan miniport",
    "filter",
    "qos",
    "lightweight",
    "teredo",
    "6to4",
    "ip-https",
    "npcap packet driver",
    "native wifi filter driver",
    "wfp"
]


def is_valid_routable_ipv4(ip_str: str) -> bool:
    """Returns True if ip_str is a valid, configured, non-loopback, non-APIPA IPv4 address."""
    try:
        ip = ipaddress.IPv4Address(ip_str.strip())
        return not (
            ip.is_loopback
            or ip.is_link_local
            or ip.is_unspecified
            or ip.is_multicast
            or ip.is_reserved
        )
    except Exception:
        return False


def is_interface_excluded(name: str, description: str) -> Tuple[bool, Optional[str]]:
    """Checks whether an interface should be excluded from host IP capture candidates."""
    name_l = name.lower()
    desc_l = description.lower()
    for kw in EXCLUDED_INTERFACE_KEYWORDS:
        if kw in name_l or kw in desc_l:
            return True, kw
    return False, None


def list_available_host_interfaces(interfaces: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """
    Lists all candidate physical network interfaces that meet host capture criteria:
      1. Physical adapter (Type 71/Wi-Fi or Type 6/Ethernet, non-empty MAC).
      2. Excluded virtual/filter/loopback/WAN devices are omitted.
      3. Has at least one valid routable IPv4 address.
    """
    if interfaces is None:
        try:
            from scapy.arch.windows import get_windows_if_list
            interfaces = get_windows_if_list()
        except Exception as e:
            logger.warning(f"Failed to enumerate Windows network interfaces: {e}")
            return []

    candidates = []
    for iface in interfaces:
        name = iface.get("name", "")
        desc = iface.get("description", "")
        guid = iface.get("guid", "")
        mac = iface.get("mac", "")
        itype = iface.get("type", 0)
        ips = iface.get("ips", [])

        # Exclusion check
        excluded, _ = is_interface_excluded(name, desc)
        if excluded:
            continue

        # Physical MAC and Type check
        if not mac or not str(mac).strip():
            continue
        if itype not in (6, 71) and not any(k in desc.lower() for k in ("intel", "wi-fi", "wireless", "ethernet")):
            continue

        # Dynamic IPv4 check
        valid_ips = [ip for ip in ips if is_valid_routable_ipv4(ip)]
        if not valid_ips:
            continue

        # Format Npcap device identifier from interface GUID
        clean_guid = guid.strip() if guid else ""
        if clean_guid and not clean_guid.startswith("{"):
            clean_guid = f"{{{clean_guid}}}"
        pcap_device = rf"\Device\NPF_{clean_guid}" if clean_guid else ""

        candidates.append({
            "name": name,
            "description": desc,
            "guid": guid,
            "pcap_device": pcap_device,
            "mac": mac,
            "valid_ips": valid_ips,
            "type": itype,
            "raw_dict": iface
        })
    return candidates


def select_active_host_interface(
    interfaces: Optional[List[Dict[str, Any]]] = None,
    explicit_selection: Optional[str] = None
) -> Dict[str, Any]:
    """
    Selects the active physical network interface (e.g. Intel Wi-Fi 6E AX211) using reliable criteria.
    """
    candidates = list_available_host_interfaces(interfaces=interfaces)

    if len(candidates) == 0:
        raise RuntimeError("No active physical network interface with a valid routable IPv4 address was found.")

    if explicit_selection:
        sel_lower = explicit_selection.lower().strip()
        matched = []
        for c in candidates:
            c_guid = c.get("guid", "").lower().strip()
            c_pcap = c.get("pcap_device", "").lower().strip()
            if (
                sel_lower == c["name"].lower().strip()
                or sel_lower in c["description"].lower()
                or (c_guid and (sel_lower == c_guid or sel_lower.strip("{}") == c_guid.strip("{}")))
                or (c_pcap and sel_lower == c_pcap)
                or any(sel_lower == ip.lower() for ip in c["valid_ips"])
            ):
                matched.append(c)

        if len(matched) == 1:
            return matched[0]
        elif len(matched) == 0:
            raise ValueError(
                f"Explicit selection '{explicit_selection}' did not match any active physical interface. "
                f"Available active interfaces: {[c['name'] + ' (' + c['description'] + ')' for c in candidates]}"
            )
        else:
            raise ValueError(
                f"Explicit selection '{explicit_selection}' is ambiguous and matched multiple interfaces: "
                f"{[c['name'] + ' (' + c['description'] + ')' for c in matched]}"
            )

    # When no explicit selection is provided:
    if len(candidates) == 1:
        return candidates[0]
    else:
        raise RuntimeError(
            f"Multiple active physical interfaces found: {[c['name'] + ' (' + c['description'] + ')' for c in candidates]}. "
            "Explicit selection is required to prevent accidental capture on the wrong interface."
        )


class BaseHostCapture(ABC):
    """Abstract Base Class for Pipeline B host packet capture providers."""

    @abstractmethod
    def open(self) -> None:
        pass

    @abstractmethod
    def close(self) -> None:
        pass

    @abstractmethod
    def read_packet(self) -> Optional[HostPacketRecord]:
        pass

    def stream_packets(self) -> Generator[HostPacketRecord, None, None]:
        self.open()
        try:
            while True:
                pkt = self.read_packet()
                if pkt is None:
                    break
                yield pkt
        finally:
            self.close()


class PCAPHostCapture(BaseHostCapture):
    """Replays IP traffic from an Ethernet .pcap file through Pipeline B."""

    def __init__(self, pcap_path: str, max_packets: Optional[int] = None, local_ips: Optional[List[str]] = None):
        self.pcap_path = pcap_path
        self.max_packets = max_packets
        self.local_ips = local_ips or ["192.168.0.102", "127.0.0.1"]
        self._reader = None
        self._packets_read = 0
        self._stashed_first_pkt = None

    def open(self) -> None:
        if not os.path.isfile(self.pcap_path):
            raise FileNotFoundError(f"PCAP file not found: {self.pcap_path}")
        from scapy.all import PcapReader
        from scapy.layers.dot11 import Dot11, RadioTap
        from scapy.layers.l2 import Ether
        from scapy.layers.inet import IP
        from scapy.layers.inet6 import IPv6
        from src.capture.packet_capture import UnsupportedPcapEncapsulationError

        self._reader = PcapReader(self.pcap_path)
        self._packets_read = 0
        self._stashed_first_pkt = None

        linktype = getattr(self._reader, "linktype", None)
        # 802.11 link types (105=Dot11, 127=RadioTap, 119=Prism, 801=PPI) are incompatible with Host IP pipeline
        if linktype in (105, 119, 127, 801):
            self.close()
            raise UnsupportedPcapEncapsulationError(
                f"Unsupported PCAP encapsulation: IEEE 802.11 / Radiotap (DLT {linktype}). "
                f"Host IP analysis requires Ethernet (DLT 1) or raw IP encapsulation. "
                f"Ethernet PCAP and raw 802.11 PCAP are not interchangeable. "
                f"Use the 802.11 Wi-Fi pipeline to analyze wireless PCAPs.",
                detected_format="IEEE_802_11",
                expected_format="ETHERNET",
                linktype=linktype
            )

        # Non-Ethernet / Non-IP link types
        if linktype is not None and linktype not in (1, 12, 101, 113, 0):
            self.close()
            raise UnsupportedPcapEncapsulationError(
                f"Unsupported PCAP encapsulation: linktype={linktype}. "
                f"Host IP analysis requires Ethernet (DLT 1) or IP encapsulation. "
                f"Ethernet PCAP and raw 802.11 PCAP are not interchangeable.",
                detected_format=f"DLT_{linktype}",
                expected_format="ETHERNET",
                linktype=linktype
            )

        # If linktype was not pre-populated (e.g. pcapng), inspect the first frame
        if linktype is None:
            try:
                first_pkt = self._reader.read_packet()
            except Exception:
                first_pkt = None

            if first_pkt is not None:
                if first_pkt.haslayer(Dot11) or first_pkt.haslayer(RadioTap):
                    self.close()
                    raise UnsupportedPcapEncapsulationError(
                        "Unsupported PCAP encapsulation: IEEE 802.11 wireless frames detected. "
                        "Host IP analysis requires Ethernet or raw IP encapsulation. "
                        "Ethernet PCAP and raw 802.11 PCAP are not interchangeable.",
                        detected_format="IEEE_802_11",
                        expected_format="ETHERNET"
                    )
                if not (first_pkt.haslayer(Ether) or first_pkt.haslayer(IP) or first_pkt.haslayer(IPv6)):
                    self.close()
                    raise UnsupportedPcapEncapsulationError(
                        f"Unsupported PCAP encapsulation: Frame layer '{first_pkt.__class__.__name__}' lacks Ethernet/IP headers. "
                        f"Ethernet PCAP and raw 802.11 PCAP are not interchangeable.",
                        detected_format=first_pkt.__class__.__name__,
                        expected_format="ETHERNET"
                    )
                self._stashed_first_pkt = first_pkt

        logger.info(f"Opened PCAP host replay: {self.pcap_path} (linktype={linktype})")

    def close(self) -> None:
        self._stashed_first_pkt = None
        if self._reader is not None:
            try:
                self._reader.close()
            except Exception:
                pass
            self._reader = None

    def read_packet(self) -> Optional[HostPacketRecord]:
        if self._reader is None:
            raise RuntimeError("Capture is not open.")
        if self.max_packets is not None and self._packets_read >= self.max_packets:
            return None

        while True:
            if self._stashed_first_pkt is not None:
                raw_pkt = self._stashed_first_pkt
                self._stashed_first_pkt = None
            else:
                try:
                    raw_pkt = self._reader.read_packet()
                    if raw_pkt is None:
                        return None
                except (EOFError, StopIteration):
                    return None
                except Exception as e:
                    logger.warning(f"Error reading frame from PCAP: {e}")
                    return None

            record = parse_scapy_ip(raw_pkt, self.local_ips)
            if record is not None:
                self._packets_read += 1
                return record


class LiveWindowsHostCapture(BaseHostCapture):
    """
    Captures live IP traffic on a Windows managed interface using Npcap.
    Requires elevated privileges; gracefully raises PermissionError with remediation steps.
    """

    def __init__(self, interface_name: Optional[str] = None, bpf_filter: str = "ip"):
        self.interface_name = interface_name
        self.bpf_filter = bpf_filter
        self._is_open = False
        self._local_ips: List[str] = ["127.0.0.1"]
        self.selected_iface_info: Optional[Dict[str, Any]] = None
        self.packets_received = 0
        self.packets_processed = 0
        self.packets_dropped = 0

    def open(self) -> None:
        from src.capture.windows_wifi_capabilities import check_is_admin, inspect_npcap
        npcap = inspect_npcap()
        if not npcap.installed:
            raise RuntimeError("Npcap is not installed. Install Npcap from https://npcap.com to enable live capture.")
        if npcap.admin_only and not check_is_admin():
            raise PermissionError(
                "LiveWindowsHostCapture requires elevated Administrator privileges on Windows because Npcap is configured in AdminOnly mode. "
                "Run the terminal or service as Administrator, or use PCAPHostCapture / SimulatedHostTrafficCapture."
            )

        # Dynamically resolve active physical interface if not explicitly provided
        if self.interface_name is None:
            iface_info = select_active_host_interface()
            self.selected_iface_info = iface_info
            self.interface_name = iface_info.get("pcap_device") or iface_info.get("name")
            self._local_ips = iface_info.get("valid_ips", ["127.0.0.1"])
        else:
            try:
                iface_info = select_active_host_interface(explicit_selection=self.interface_name)
                self.selected_iface_info = iface_info
                self._local_ips = iface_info.get("valid_ips", ["127.0.0.1"])
                if iface_info.get("pcap_device"):
                    self.interface_name = iface_info["pcap_device"]
            except Exception:
                pass

        if platform.system() == "Windows":
            if not self.interface_name or not self.interface_name.startswith(r"\Device\NPF_"):
                raise ValueError(
                    f"Interface configuration error: Windows live capture requires a valid Npcap device identifier "
                    f"(starting with r'\\Device\\NPF_'), got: '{self.interface_name}'"
                )

            # Probe physical handle to capture driver access errors immediately
            try:
                from scapy.arch.libpcap import pcap_open_live, PCAP_ERRBUF_SIZE, pcap_close
                from ctypes import create_string_buffer
                err_buf = create_string_buffer(PCAP_ERRBUF_SIZE)
                dev_bytes = self.interface_name.encode("ascii", errors="ignore")
                test_handle = pcap_open_live(dev_bytes, 65535, 1, 100, err_buf)
                if not test_handle:
                    err_msg = err_buf.value.decode("utf-8", errors="ignore")
                    if "permission" in err_msg.lower() or "admin" in err_msg.lower() or "access is denied" in err_msg.lower():
                        raise PermissionError(f"Npcap permission denied on '{self.interface_name}': {err_msg}")
                    else:
                        raise ValueError(f"Npcap failed to open '{self.interface_name}': {err_msg}")
                else:
                    pcap_close(test_handle)
            except (ImportError, AttributeError):
                pass

        self._is_open = True
        self.packets_received = 0
        self.packets_processed = 0
        self.packets_dropped = 0

    def close(self) -> None:
        self._is_open = False

    def read_packet(self) -> Optional[HostPacketRecord]:
        if not self._is_open:
            raise RuntimeError("Capture interface not open.")
        try:
            import scapy.all as scapy
            pkts = scapy.sniff(iface=self.interface_name, count=1, timeout=0.5, filter=self.bpf_filter)
            if pkts and len(pkts) > 0:
                self.packets_received += 1
                rec = parse_scapy_ip(pkts[0], self._local_ips)
                if rec is not None:
                    self.packets_processed += 1
                    return rec
                else:
                    self.packets_dropped += 1
                    return None
            return None
        except PermissionError:
            raise
        except OSError as oe:
            if getattr(oe, "winerror", None) == 5 or "access is denied" in str(oe).lower() or "permission denied" in str(oe).lower():
                raise PermissionError(f"Operating system denied access to capture interface '{self.interface_name}': {oe}")
            logger.error(f"Error sniffing on host interface: {oe}")
            return None
        except Exception as e:
            if "permission denied" in str(e).lower() or "access is denied" in str(e).lower():
                raise PermissionError(f"Access denied to capture interface '{self.interface_name}': {e}")
            logger.error(f"Error sniffing on host interface: {e}")
            return None


class SimulatedHostTrafficCapture(BaseHostCapture):
    """
    Generates realistic synthetic host IP traffic for offline testing,
    benchmarking, and non-elevated environments.
    Simulates:
      - Normal HTTPS browsing (port 443)
      - DNS queries (port 53)
      - Background NTP (port 123)
      - Optional attack bursts (SYN flood, port scan)
    """

    def __init__(
        self,
        total_packets: int = 1000,
        local_ip: str = "192.168.0.102",
        include_port_scan: bool = True,
        include_syn_flood: bool = True,
        pacing_sleep_sec: float = 0.0
    ):
        self.total_packets = total_packets
        self.local_ip = local_ip
        self.include_port_scan = include_port_scan
        self.include_syn_flood = include_syn_flood
        self.pacing_sleep_sec = pacing_sleep_sec
        self.generated_count = 0
        self.base_time = time.time()
        self._is_open = False

    def open(self) -> None:
        self._is_open = True
        self.generated_count = 0
        self.base_time = time.time()

    def close(self) -> None:
        self._is_open = False

    def read_packet(self) -> Optional[HostPacketRecord]:
        if not self._is_open or self.generated_count >= self.total_packets:
            return None

        if self.pacing_sleep_sec > 0.0:
            time.sleep(self.pacing_sleep_sec)

        i = self.generated_count
        self.generated_count += 1
        t = time.time() if self.pacing_sleep_sec > 0.0 else (self.base_time + (i * 0.005))

        # Inject periodic attack patterns for detector testing
        # Packets 300..340: Port scan (scanning many distinct ports on a remote host)
        if self.include_port_scan and 300 <= i < 350:
            target_ip = "192.168.0.50"
            scan_port = 20 + (i - 300)
            return HostPacketRecord(
                timestamp=t,
                src_ip=self.local_ip,
                dst_ip=target_ip,
                protocol="TCP",
                packet_len=60,
                src_port=49152 + (i % 1000),
                dst_port=scan_port,
                tcp_flags={"SYN": 1, "ACK": 0, "FIN": 0, "RST": 0, "PSH": 0, "URG": 0},
                is_outbound=True,
                raw_summary=f"TCP PortScan {self.local_ip} -> {target_ip}:{scan_port} (SYN)"
            )

        # Packets 600..680: SYN flood burst from external IP towards local host
        if self.include_syn_flood and 600 <= i < 680:
            attacker_ip = f"203.0.113.{10 + (i % 20)}"
            return HostPacketRecord(
                timestamp=t,
                src_ip=attacker_ip,
                dst_ip=self.local_ip,
                protocol="TCP",
                packet_len=60,
                src_port=30000 + i,
                dst_port=80,
                tcp_flags={"SYN": 1, "ACK": 0, "FIN": 0, "RST": 0, "PSH": 0, "URG": 0},
                is_outbound=False,
                raw_summary=f"TCP SYN Flood {attacker_ip} -> {self.local_ip}:80"
            )

        # Normal background traffic
        if i % 10 == 0:
            # DNS query
            return HostPacketRecord(
                timestamp=t,
                src_ip=self.local_ip,
                dst_ip="8.8.8.8",
                protocol="UDP",
                packet_len=75,
                src_port=52341,
                dst_port=53,
                is_outbound=True,
                raw_summary=f"UDP DNS Query {self.local_ip} -> 8.8.8.8:53"
            )
        elif i % 10 == 1:
            # DNS response
            return HostPacketRecord(
                timestamp=t,
                src_ip="8.8.8.8",
                dst_ip=self.local_ip,
                protocol="UDP",
                packet_len=142,
                src_port=53,
                dst_port=52341,
                is_outbound=False,
                raw_summary=f"UDP DNS Response 8.8.8.8:53 -> {self.local_ip}"
            )
        else:
            # Normal HTTPS flow (bidirectional)
            remote_ip = "142.250.190.46"  # Google
            is_out = (i % 2 == 0)
            return HostPacketRecord(
                timestamp=t,
                src_ip=self.local_ip if is_out else remote_ip,
                dst_ip=remote_ip if is_out else self.local_ip,
                protocol="TCP",
                packet_len=1200 if not is_out else 128,
                src_port=55432 if is_out else 443,
                dst_port=443 if is_out else 55432,
                tcp_flags={"SYN": 0, "ACK": 1, "FIN": 0, "RST": 0, "PSH": 1 if not is_out else 0, "URG": 0},
                is_outbound=is_out,
                raw_summary=f"TCP HTTPS {'Out' if is_out else 'In'} (Len={1200 if not is_out else 128})"
            )
