"""
Pipeline B: Streaming Host Network Flow Feature Engine
Aggregates host IP packets into bidirectional flows (5-tuple) and tracks
rolling temporal burst statistics, connection indicators, and fan-out metrics.

Feature Schema:
  1. timestamp                       - Current epoch timestamp
  2. src_ip                          - Source IP string
  3. dst_ip                          - Destination IP string
  4. src_port                        - Source port (int)
  5. dst_port                        - Destination port (int)
  6. protocol                        - Protocol string ("TCP", "UDP", "ICMP", "OTHER")
  7. packet_len                      - Current packet length in bytes
  8. flow_duration                   - Total duration of this flow in seconds
  9. flow_packets                    - Cumulative packets in this flow
 10. flow_bytes                      - Cumulative bytes in this flow
 11. flow_pkt_rate                   - Instantaneous flow packet rate (pps)
 12. flow_byte_rate                  - Instantaneous flow byte rate (Bps)
 13. is_outbound                     - Direction indicator (1.0 = outbound, 0.0 = inbound)
 14. is_tcp_syn                      - TCP SYN flag active (1.0 or 0.0)
 15. is_tcp_rst                      - TCP RST flag active (1.0 or 0.0)
 16. is_tcp_fin                      - TCP FIN flag active (1.0 or 0.0)
 17. rolling_10s_distinct_dst_ips    - Distinct remote destinations contacted in past 10s
 18. rolling_10s_distinct_dst_ports  - Distinct remote ports contacted in past 10s
 19. rolling_10s_host_pkt_rate       - Rolling aggregate packet rate of host (pps)
"""

import time
from collections import deque
from typing import Dict, Any, Tuple, Optional, List, Set
from dataclasses import dataclass, asdict

from src.capture.windows_host_capture import HostPacketRecord


@dataclass
class HostFlowFeatures:
    """Standardized feature record emitted for host traffic anomaly detection."""
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packet_len: int
    flow_duration: float
    flow_packets: int
    flow_bytes: int
    flow_pkt_rate: float
    flow_byte_rate: float
    is_outbound: float
    is_tcp_syn: float
    is_tcp_rst: float
    is_tcp_fin: float
    rolling_10s_distinct_dst_ips: int
    rolling_10s_distinct_dst_ports: int
    rolling_10s_host_pkt_rate: float
    rolling_10s_inbound_syn_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class HostFlowState:
    """Internal state maintained per bidirectional 5-tuple flow."""
    def __init__(self, first_seen: float):
        self.first_seen = first_seen
        self.last_seen = first_seen
        self.packet_count = 0
        self.byte_count = 0
        self.syn_count = 0
        self.fin_count = 0
        self.rst_count = 0

    def update(self, pkt: HostPacketRecord) -> None:
        self.last_seen = pkt.timestamp
        self.packet_count += 1
        self.byte_count += pkt.packet_len
        if pkt.tcp_flags:
            if isinstance(pkt.tcp_flags, dict):
                if pkt.tcp_flags.get("SYN", 0) == 1:
                    self.syn_count += 1
                if pkt.tcp_flags.get("FIN", 0) == 1:
                    self.fin_count += 1
                if pkt.tcp_flags.get("RST", 0) == 1:
                    self.rst_count += 1
            elif isinstance(pkt.tcp_flags, str):
                if "S" in pkt.tcp_flags:
                    self.syn_count += 1
                if "F" in pkt.tcp_flags:
                    self.fin_count += 1
                if "R" in pkt.tcp_flags:
                    self.rst_count += 1


class StreamingHostFlowEngine:
    """
    Streaming Flow Feature Engine for Pipeline B.
    Maintains active flow table with TTL expiry and rolling 10-second host activity deques.
    """

    def __init__(self, flow_ttl_seconds: float = 60.0, rolling_window_sec: float = 10.0):
        self.flow_ttl_seconds = flow_ttl_seconds
        self.rolling_window_sec = rolling_window_sec

        # Flow table: flow_key -> HostFlowState
        self._flows: Dict[Tuple[str, str, int, int, str], HostFlowState] = {}

        # Rolling 10-second history deques for host burst statistics
        # Each item: (timestamp, dst_ip, dst_port, packet_len)
        self._rolling_history = deque()

        self.total_packets_processed = 0

    def process_packet(self, pkt: HostPacketRecord) -> HostFlowFeatures:
        """
        Updates flow state incrementally with incoming host packet,
        cleans expired flows, and returns a HostFlowFeatures record.
        """
        self.total_packets_processed += 1
        t_curr = pkt.timestamp
        fkey = pkt.flow_key

        # Update or create flow state
        if fkey not in self._flows:
            self._flows[fkey] = HostFlowState(first_seen=t_curr)
        flow = self._flows[fkey]
        flow.update(pkt)

        duration = max(0.0, t_curr - flow.first_seen)
        safe_dur = max(duration, 0.001)
        pkt_rate = flow.packet_count / safe_dur
        byte_rate = flow.byte_count / safe_dur

        # Append to rolling 10-second window
        is_syn_flag = 1 if pkt.tcp_flags.get("SYN", 0) == 1 else 0
        is_out_flag = 1 if pkt.is_outbound else 0
        self._rolling_history.append((t_curr, pkt.dst_ip, pkt.dst_port or 0, pkt.packet_len, is_syn_flag, is_out_flag))

        # Evict records older than rolling_window_sec
        cutoff_10s = t_curr - self.rolling_window_sec
        while self._rolling_history and self._rolling_history[0][0] < cutoff_10s:
            self._rolling_history.popleft()

        # Compute rolling 10-second metrics
        distinct_dst_ips = len(set(item[1] for item in self._rolling_history))
        distinct_dst_ports = len(set(item[2] for item in self._rolling_history))
        rolling_pkt_count = len(self._rolling_history)
        rolling_host_rate = rolling_pkt_count / self.rolling_window_sec
        inbound_syn_count = sum(1 for item in self._rolling_history if item[4] == 1 and item[5] == 0)

        # Periodic flow TTL cleanup every 100 packets
        if self.total_packets_processed % 100 == 0:
            self._cleanup_expired_flows(t_curr)

        features = HostFlowFeatures(
            timestamp=t_curr,
            src_ip=pkt.src_ip,
            dst_ip=pkt.dst_ip,
            src_port=pkt.src_port or 0,
            dst_port=pkt.dst_port or 0,
            protocol=pkt.protocol,
            packet_len=pkt.packet_len,
            flow_duration=round(duration, 4),
            flow_packets=flow.packet_count,
            flow_bytes=flow.byte_count,
            flow_pkt_rate=round(pkt_rate, 2),
            flow_byte_rate=round(byte_rate, 2),
            is_outbound=1.0 if pkt.is_outbound else 0.0,
            is_tcp_syn=float(pkt.tcp_flags.get("SYN", 0)),
            is_tcp_rst=float(pkt.tcp_flags.get("RST", 0)),
            is_tcp_fin=float(pkt.tcp_flags.get("FIN", 0)),
            rolling_10s_distinct_dst_ips=distinct_dst_ips,
            rolling_10s_distinct_dst_ports=distinct_dst_ports,
            rolling_10s_host_pkt_rate=round(rolling_host_rate, 2),
            rolling_10s_inbound_syn_count=inbound_syn_count
        )
        return features

    def _cleanup_expired_flows(self, current_time: float) -> None:
        """Evicts flows inactive for longer than flow_ttl_seconds."""
        cutoff = current_time - self.flow_ttl_seconds
        expired = [k for k, flow in self._flows.items() if flow.last_seen < cutoff]
        for k in expired:
            del self._flows[k]

    def reset(self) -> None:
        """Clears all in-memory flow and rolling state."""
        self._flows.clear()
        self._rolling_history.clear()
        self.total_packets_processed = 0
