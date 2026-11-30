"""
Offline Wi-Fi Packet Replay Interface
Enables deterministic, reproducible replay of Wi-Fi traffic from standard .pcap files
or raw AWID3 CSV capture files with configurable playback speeds and timestamp pacing.
"""

import os
import sys
import time
import logging
from typing import Optional, Generator, Dict, Any, List
import pandas as pd

from .packet_capture import (
    BasePacketCapture,
    PacketRecord,
    parse_scapy_dot11,
    UnsupportedPcapEncapsulationError
)

logger = logging.getLogger(__name__)


class PCAPReplayCapture(BasePacketCapture):
    """
    Replays 802.11 frames from standard .pcap or .pcapng files.
    Optionally paces packet delivery to simulate real-time live arrival.
    Rejects incompatible PCAP encapsulations (e.g. Ethernet DLT 1).
    """

    def __init__(self, pcap_path: str, speed_multiplier: float = 0.0, max_packets: Optional[int] = None):
        """
        Args:
            pcap_path: Path to the .pcap or .pcapng file.
            speed_multiplier: 1.0 for real-time playback, 2.0 for 2x, 0.0 for unlimited as-fast-as-possible.
            max_packets: Maximum frames to yield before stopping (None for all).
        """
        self.pcap_path = pcap_path
        self.speed_multiplier = speed_multiplier
        self.max_packets = max_packets
        self._reader = None
        self._last_pkt_time: Optional[float] = None
        self._packets_read = 0
        self._stashed_first_pkt = None

    def open(self) -> None:
        if not os.path.isfile(self.pcap_path):
            raise FileNotFoundError(f"PCAP file not found: {self.pcap_path}")
        from scapy.all import PcapReader
        from scapy.layers.dot11 import Dot11, RadioTap
        from scapy.layers.l2 import Ether

        self._reader = PcapReader(self.pcap_path)
        self._last_pkt_time = None
        self._packets_read = 0
        self._stashed_first_pkt = None

        linktype = getattr(self._reader, "linktype", None)
        # Ethernet DLT 1 / LINKTYPE_ETHERNET is strictly unsupported for raw 802.11 replay
        if linktype == 1:
            self.close()
            raise UnsupportedPcapEncapsulationError(
                f"Unsupported PCAP encapsulation: Ethernet (DLT 1 / LINKTYPE_ETHERNET). "
                f"The 802.11 wireless analysis engine requires raw IEEE 802.11 or Radiotap frames (DLT 105 or 127). "
                f"Ethernet PCAP and raw 802.11 PCAP are not interchangeable. Rejecting incompatible capture format.",
                detected_format="ETHERNET",
                expected_format="IEEE_802_11",
                linktype=1
            )

        # Non-802.11 link types (e.g., Linux Cooked SLL 113, Loopback, Raw IP)
        if linktype is not None and linktype not in (105, 119, 127, 801):
            self.close()
            raise UnsupportedPcapEncapsulationError(
                f"Unsupported PCAP encapsulation: linktype={linktype}. "
                f"Raw 802.11 replay requires IEEE 802.11 (DLT 105) or Radiotap (DLT 127). "
                f"Ethernet PCAP and raw 802.11 PCAP are not interchangeable. Rejecting incompatible capture format.",
                detected_format=f"DLT_{linktype}",
                expected_format="IEEE_802_11",
                linktype=linktype
            )

        # If linktype was not pre-populated (e.g. pcapng), inspect the first frame
        if linktype is None:
            try:
                first_pkt = self._reader.read_packet()
            except Exception:
                first_pkt = None

            if first_pkt is not None:
                if first_pkt.haslayer(Ether) and not first_pkt.haslayer(Dot11):
                    self.close()
                    raise UnsupportedPcapEncapsulationError(
                        "Unsupported PCAP encapsulation: Ethernet frames detected without IEEE 802.11 headers. "
                        "Ethernet PCAP and raw 802.11 PCAP are not interchangeable. "
                        "Rejecting incompatible capture format.",
                        detected_format="ETHERNET",
                        expected_format="IEEE_802_11"
                    )
                if not (first_pkt.haslayer(Dot11) or first_pkt.haslayer(RadioTap)):
                    self.close()
                    raise UnsupportedPcapEncapsulationError(
                        f"Unsupported PCAP encapsulation: Frame layer '{first_pkt.__class__.__name__}' lacks 802.11 headers. "
                        f"Ethernet PCAP and raw 802.11 PCAP are not interchangeable. Rejecting incompatible capture format.",
                        detected_format=first_pkt.__class__.__name__,
                        expected_format="IEEE_802_11"
                    )
                self._stashed_first_pkt = first_pkt

        logger.info(f"Opened PCAP file: {self.pcap_path} (linktype={linktype})")

    def close(self) -> None:
        self._stashed_first_pkt = None
        if self._reader is not None:
            try:
                self._reader.close()
            except Exception:
                pass
            self._reader = None
        logger.info(f"Closed PCAP replay. Total packets read: {self._packets_read}")

    def read_packet(self) -> Optional[PacketRecord]:
        if self._reader is None:
            raise RuntimeError("Capture is not open. Call open() first.")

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
                except EOFError:
                    return None
                except StopIteration:
                    return None
                except Exception as e:
                    logger.warning(f"Error reading frame from PCAP: {e}")
                    return None

            record = parse_scapy_dot11(raw_pkt)
            if record is not None:
                self._packets_read += 1
                # Timestamp pacing if speed_multiplier > 0
                if self.speed_multiplier > 0 and self._last_pkt_time is not None:
                    delta_t = record.timestamp - self._last_pkt_time
                    if 0 < delta_t < 5.0:  # Avoid stalling on large gaps
                        sleep_time = delta_t / self.speed_multiplier
                        time.sleep(sleep_time)
                self._last_pkt_time = record.timestamp
                return record


class AWID3CSVReplayCapture(BasePacketCapture):
    """
    Replays packets directly from raw AWID3 CSV files or processed splits.
    Translates tabular 802.11 columns into standardized PacketRecord objects.
    Enables line-rate high-throughput streaming evaluation without pcap parsing overhead.
    """

    def __init__(
        self,
        csv_path: str,
        chunk_size: int = 10000,
        speed_multiplier: float = 0.0,
        max_packets: Optional[int] = None
    ):
        self.csv_path = csv_path
        self.chunk_size = chunk_size
        self.speed_multiplier = speed_multiplier
        self.max_packets = max_packets

        self._reader = None
        self._current_chunk_iter = None
        self._last_pkt_time: Optional[float] = None
        self._packets_read = 0

    def open(self) -> None:
        if not os.path.isfile(self.csv_path):
            raise FileNotFoundError(f"CSV file not found: {self.csv_path}")

        # Chunked iterator for memory efficiency
        self._reader = pd.read_csv(self.csv_path, chunksize=self.chunk_size, low_memory=False)
        self._current_chunk_iter = None
        self._last_pkt_time = None
        self._packets_read = 0
        logger.info(f"Opened CSV replay source: {self.csv_path}")

    def close(self) -> None:
        self._reader = None
        self._current_chunk_iter = None
        logger.info(f"Closed CSV replay. Total packets read: {self._packets_read}")

    def _get_next_row(self) -> Optional[pd.Series]:
        while True:
            if self._current_chunk_iter is not None:
                try:
                    return next(self._current_chunk_iter)
                except StopIteration:
                    self._current_chunk_iter = None

            if self._reader is None:
                return None

            try:
                chunk = next(self._reader)
                self._current_chunk_iter = iter(chunk.to_dict('records'))
            except StopIteration:
                return None
            except Exception as e:
                logger.error(f"Error reading chunk from CSV: {e}")
                return None

    def read_packet(self) -> Optional[PacketRecord]:
        if self.max_packets is not None and self._packets_read >= self.max_packets:
            return None

        row = self._get_next_row()
        if row is None:
            return None

        self._packets_read += 1

        # Extract fields from row (supporting both raw AWID3 CSV and preprocessed formats)
        t_epoch = float(row.get("frame.time_epoch", row.get("timestamp", time.time())))
        frame_len = int(float(row.get("frame.len", row.get("frame_len", 0))))
        fc_type = int(float(row.get("wlan.fc.type", -1)))
        fc_subtype = int(float(row.get("wlan.fc.subtype", -1)))
        fc_retry = int(float(row.get("wlan.fc.retry", row.get("is_retry", 0))))
        fc_protected = int(float(row.get("wlan.fc.protected", row.get("is_protected", 0))))
        duration = float(row.get("wlan.duration", row.get("duration", 0.0)))

        seq_raw = row.get("wlan.seq", None)
        seq = float(seq_raw) if (seq_raw is not None and not pd.isna(seq_raw)) else None

        ta = str(row.get("wlan.ta", "")) if not pd.isna(row.get("wlan.ta", None)) else None
        sa = str(row.get("wlan.sa", "")) if not pd.isna(row.get("wlan.sa", None)) else None
        da = str(row.get("wlan.da", "")) if not pd.isna(row.get("wlan.da", None)) else None

        # Radiotap signal parsing (handles multi-antenna concatenated strings like '-34-37-34')
        sig_raw = row.get("wlan_radio.signal_dbm", row.get("radiotap.dbm_antsignal", row.get("signal_dbm", -65.0)))
        if pd.isna(sig_raw):
            signal_dbm = -65.0
        else:
            sig_str = str(sig_raw).strip()
            if '-' in sig_str:
                parts = sig_str.split('-')
                val_part = parts[1] if len(parts) > 1 and parts[1] else parts[0]
                try:
                    signal_dbm = float(f"-{val_part}")
                except Exception:
                    signal_dbm = -65.0
            else:
                try:
                    signal_dbm = float(sig_str)
                except Exception:
                    signal_dbm = -65.0

        rate_raw = row.get("wlan_radio.data_rate", row.get("radiotap.datarate", row.get("datarate", 24.0)))
        try:
            datarate = float(rate_raw) if not pd.isna(rate_raw) else 24.0
        except Exception:
            datarate = 24.0

        reason_code_raw = row.get("wlan.fixed.reason_code", row.get("reason_code", 0))
        try:
            reason_code = int(float(reason_code_raw)) if not pd.isna(reason_code_raw) else 0
        except Exception:
            reason_code = 0

        t_delta_raw = row.get("frame.time_delta", row.get("time_delta", None))
        time_delta = float(t_delta_raw) if (t_delta_raw is not None and not pd.isna(t_delta_raw)) else None

        record = PacketRecord(
            timestamp=t_epoch,
            frame_len=frame_len,
            fc_type=fc_type,
            fc_subtype=fc_subtype,
            fc_retry=fc_retry,
            fc_protected=fc_protected,
            duration=duration,
            seq=seq,
            time_delta=time_delta,
            ta=ta,
            sa=sa,
            da=da,
            signal_dbm=signal_dbm,
            datarate=datarate,
            reason_code=reason_code,
            raw_summary=f"Type={fc_type}:{fc_subtype} Seq={seq} Len={frame_len}"
        )

        # Real-time pacing if configured
        if self.speed_multiplier > 0 and self._last_pkt_time is not None:
            delta_t = t_epoch - self._last_pkt_time
            if 0 < delta_t < 5.0:
                time.sleep(delta_t / self.speed_multiplier)
        self._last_pkt_time = t_epoch

        return record


def create_sample_dot11_pcap(filepath: str, num_packets: int = 500) -> str:
    """
    Synthesizes a standards-compliant IEEE 802.11 .pcap file for unit and integration testing.
    Contains realistic Beacons, Data frames with sequential sequences, sequence wraparound,
    retransmissions, and deauthentication attack bursts with Reason Code 7.
    """
    from scapy.all import wrpcap, Raw
    from scapy.layers.dot11 import Dot11, RadioTap, Dot11Beacon, Dot11Deauth, Dot11Disas

    pkts = []
    ap_mac = "00:14:bf:b1:7c:54"
    client_mac = "a0:20:a6:13:e2:f8"
    attacker_mac = "00:14:bf:b1:7c:54"  # Spoofed AP

    t_start = 1600000000.0

    for i in range(num_packets):
        t = t_start + i * 0.002  # 500 packets/sec
        seq = i % 4096

        if i < 350:
            # Normal mix: Beacons and Data frames
            if i % 10 == 0:
                p = RadioTap(dBm_AntSignal=-65, Rate=54.0) / Dot11(
                    type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=ap_mac, addr3=ap_mac, SC=seq << 4
                ) / Dot11Beacon()
            else:
                p = RadioTap(dBm_AntSignal=-50, Rate=144.0) / Dot11(
                    type=2, subtype=0, addr1=ap_mac, addr2=client_mac, addr3=ap_mac, SC=seq << 4
                ) / Raw(load=b"X" * (64 + (i % 500)))
        elif 350 <= i < 450:
            # Attack burst: Spoofed Deauthentication frames (Reason 7)
            p = RadioTap(dBm_AntSignal=-40, Rate=6.0) / Dot11(
                type=0, subtype=12, addr1=client_mac, addr2=attacker_mac, addr3=ap_mac, SC=((4000 + (i - 350)) % 4096) << 4
            ) / Dot11Deauth(reason=7)
        else:
            # Post-attack recovery traffic
            p = RadioTap(dBm_AntSignal=-52, Rate=144.0) / Dot11(
                type=2, subtype=0, addr1=ap_mac, addr2=client_mac, addr3=ap_mac, SC=seq << 4
            ) / Raw(load=b"Y" * 128)

        p.time = t
        pkts.append(p)

    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
    wrpcap(filepath, pkts)
    logger.info(f"Created sample 802.11 pcap at: {filepath} ({len(pkts)} packets)")
    return filepath
