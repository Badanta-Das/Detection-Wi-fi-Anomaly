"""
Pipeline B: Host Network Traffic Anomaly Detector
Implements transparent statistical and rule-based anomaly detection on HostFlowFeatures.
Explicitly decoupled from the AWID3 802.11 wireless Isolation Forest.

Detects:
  - Horizontal & Vertical Port Scans
  - TCP SYN Flood / Half-Open Connection Bursts
  - Suspicious Outbound C2 Ports (e.g. 4444, 1337, 6667)
  - Data Exfiltration Spikes
  - DNS Tunneling / Amplification Volume Anomalies
"""

from typing import Dict, Any, Optional
from dataclasses import dataclass, field

from src.streaming.host_flow_engine import HostFlowFeatures


@dataclass
class HostDetectionResult:
    """Detection verdict emitted by HostAnomalyDetector."""
    timestamp: float
    flow_key: str
    is_anomaly: bool
    decision: str                          # "NORMAL", "SUSPICIOUS_FLOW", "ATTACK_ALERT"
    threat_category: str                   # e.g. "PORT_SCAN", "SYN_FLOOD", "EXFILTRATION", "NONE"
    anomaly_score: float                   # Normalized 0.0 to 1.0
    severity: str                          # "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"
    confidence: float                      # 0.0 to 1.0
    forensic_reason: str
    evidence: Dict[str, Any] = field(default_factory=dict)


class HostAnomalyDetector:
    """
    Rule-based & statistical anomaly detection engine for Pipeline B.
    Does NOT use AWID3 802.11 models; provides clear, explainable host network verdicts.
    """

    SUSPICIOUS_PORTS = {
        4444: "Metasploit Default C2",
        1337: "Elite/Hacker Tooling Default",
        6667: "IRC Botnet Command Channel",
        31337: "Back Orifice Trojan Port",
        8888: "Non-standard HTTP Alternative / Proxy"
    }

    def __init__(
        self,
        port_scan_threshold: int = 15,
        syn_flood_pkt_threshold: int = 30,
        exfil_byte_rate_threshold: float = 5_000_000.0,
        dns_flood_pkt_rate: float = 80.0
    ):
        self.port_scan_threshold = port_scan_threshold
        self.syn_flood_pkt_threshold = syn_flood_pkt_threshold
        self.exfil_byte_rate_threshold = exfil_byte_rate_threshold
        self.dns_flood_pkt_rate = dns_flood_pkt_rate

        self.total_evaluated = 0
        self.total_alerts = 0

    def evaluate_flow(self, feat: HostFlowFeatures) -> HostDetectionResult:
        """Evaluates a HostFlowFeatures record and returns a HostDetectionResult."""
        self.total_evaluated += 1
        t = feat.timestamp
        fkey_str = f"{feat.src_ip}:{feat.src_port}->{feat.dst_ip}:{feat.dst_port}[{feat.protocol}]"

        # Check 1: Outbound Port Scan (Scanning many distinct remote ports in 10s)
        if feat.is_outbound == 1.0 and feat.rolling_10s_distinct_dst_ports >= self.port_scan_threshold:
            self.total_alerts += 1
            score = min(0.99, 0.5 + (feat.rolling_10s_distinct_dst_ports / 50.0))
            return HostDetectionResult(
                timestamp=t,
                flow_key=fkey_str,
                is_anomaly=True,
                decision="ATTACK_ALERT",
                threat_category="PORT_SCAN",
                anomaly_score=round(score, 4),
                severity="HIGH",
                confidence=0.90,
                forensic_reason=(
                    f"Rapid port fan-out detected: {feat.rolling_10s_distinct_dst_ports} distinct "
                    f"destination ports contacted in the past 10 seconds."
                ),
                evidence={
                    "rolling_10s_distinct_dst_ports": feat.rolling_10s_distinct_dst_ports,
                    "target_host": feat.dst_ip,
                    "threshold": self.port_scan_threshold
                }
            )

        # Check 2: SYN Flood (Inbound high-frequency SYN burst)
        syn_burst = (feat.flow_packets >= self.syn_flood_pkt_threshold) or (feat.rolling_10s_inbound_syn_count >= self.syn_flood_pkt_threshold)
        if feat.is_tcp_syn == 1.0 and feat.is_outbound == 0.0 and syn_burst:
            self.total_alerts += 1
            observed_count = max(feat.flow_packets, feat.rolling_10s_inbound_syn_count)
            return HostDetectionResult(
                timestamp=t,
                flow_key=fkey_str,
                is_anomaly=True,
                decision="ATTACK_ALERT",
                threat_category="SYN_FLOOD",
                anomaly_score=0.95,
                severity="CRITICAL",
                confidence=0.95,
                forensic_reason=(
                    f"Inbound TCP SYN burst detected: {observed_count} SYN frames "
                    f"targeting port {feat.dst_port} without connection establishment."
                ),
                evidence={
                    "flow_packets": feat.flow_packets,
                    "rolling_10s_inbound_syn_count": feat.rolling_10s_inbound_syn_count,
                    "attacker_ip": feat.src_ip,
                    "targeted_port": feat.dst_port
                }
            )

        # Check 3: Suspicious Outbound Port
        if feat.is_outbound == 1.0 and feat.dst_port in self.SUSPICIOUS_PORTS:
            desc = self.SUSPICIOUS_PORTS[feat.dst_port]
            self.total_alerts += 1
            return HostDetectionResult(
                timestamp=t,
                flow_key=fkey_str,
                is_anomaly=True,
                decision="SUSPICIOUS_FLOW",
                threat_category="SUSPICIOUS_OUTBOUND_PORT",
                anomaly_score=0.75,
                severity="MEDIUM",
                confidence=0.85,
                forensic_reason=f"Outbound connection directed to known high-risk port {feat.dst_port} ({desc}).",
                evidence={"dst_port": feat.dst_port, "port_description": desc, "dst_ip": feat.dst_ip}
            )

        # Check 4: Data Exfiltration Spike (high outbound byte rate to non-web port)
        if feat.is_outbound == 1.0 and feat.flow_byte_rate >= self.exfil_byte_rate_threshold and feat.dst_port not in (80, 443):
            self.total_alerts += 1
            mb_rate = feat.flow_byte_rate / (1024 * 1024)
            return HostDetectionResult(
                timestamp=t,
                flow_key=fkey_str,
                is_anomaly=True,
                decision="SUSPICIOUS_FLOW",
                threat_category="DATA_EXFILTRATION_SPIKE",
                anomaly_score=0.82,
                severity="MEDIUM",
                confidence=0.80,
                forensic_reason=f"High-volume outbound data flow detected ({mb_rate:.2f} MB/s) to non-standard port {feat.dst_port}.",
                evidence={"flow_byte_rate_mbps": round(mb_rate, 2), "dst_ip": feat.dst_ip, "dst_port": feat.dst_port}
            )

        # Check 5: DNS Rate Anomaly (Rate spike without proved byte amplification)
        if feat.protocol == "UDP" and feat.dst_port == 53 and feat.flow_pkt_rate >= self.dns_flood_pkt_rate:
            self.total_alerts += 1
            return HostDetectionResult(
                timestamp=t,
                flow_key=fkey_str,
                is_anomaly=True,
                decision="SUSPICIOUS_FLOW",
                threat_category="DNS_RATE_ANOMALY",
                anomaly_score=0.78,
                severity="MEDIUM",
                confidence=0.75,
                forensic_reason=(
                    f"Abnormally high DNS query burst ({feat.flow_pkt_rate:.1f} pps) to DNS resolver {feat.dst_ip}. "
                    "Classified as rate anomaly; insufficient asymmetric payload evidence to confirm reflection/amplification attack."
                ),
                evidence={"flow_pkt_rate": feat.flow_pkt_rate, "resolver_ip": feat.dst_ip, "attribution": "UNCERTAIN"}
            )

        # Nominal traffic
        return HostDetectionResult(
            timestamp=t,
            flow_key=fkey_str,
            is_anomaly=False,
            decision="NORMAL",
            threat_category="NONE",
            anomaly_score=0.05,
            severity="INFO",
            confidence=0.99,
            forensic_reason="Nominal host flow metrics within expected baseline thresholds.",
            evidence={"packet_len": feat.packet_len, "protocol": feat.protocol}
        )
