# Phase 4.2: Laptop Host Traffic Monitoring Design (Pipeline B)

**Project**: AWID3 Unsupervised Wi-Fi Anomaly Detection  
**Component**: Pipeline B — Host IP Traffic Engine, Flow Feature Extraction & Anomaly Detection  
**Date**: November 15, 2026  
**Status**: DESIGNED & IMPLEMENTED  

---

## 1. Objective & Design Rationale

While Pipeline A protects the wireless physical and link layers (802.11 management/control frames), laptops also face threats at the network and transport layers:
- Outbound malware beaconing and Command & Control (C2) communication.
- External port scanning and reconnaissance.
- Denial of Service (SYN flooding, connection exhaustion).
- Sensitive data exfiltration over non-standard protocols.

**Pipeline B** is designed to run directly on the host laptop using standard managed Windows network interfaces without requiring monitor mode. It operates in tandem with Pipeline A while maintaining strict algorithmic independence.

---

## 2. Privacy-Preserving Architecture: Zero Payload Logging

To comply with enterprise security and data privacy mandates (GDPR, HIPAA, and internal compliance):
1. **Application Payload Stripping**: Only L3 (IPv4/IPv6) and L4 (TCP/UDP/ICMP) header fields are inspected. Application payloads (HTTP bodies, TLS encrypted application data, DNS payloads, raw file bytes) are never copied, logged, or serialized.
2. **Metadata-Only Flow Analysis**: All features are computed from packet arrival timing, byte lengths, port numbers, and TCP state flags.
3. **No Deep Packet Inspection (DPI) Intrusions**: Eliminates compliance liabilities and prevents sensitive user data (passwords, tokens, private browsing history) from entering forensic logs.

---

## 3. Host Flow Feature Schema

The `StreamingHostFlowEngine` ([host_flow_engine.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/streaming/host_flow_engine.py)) processes incoming packets into canonical bidirectional 5-tuple flows `(src_ip, dst_ip, src_port, dst_port, protocol)` and maintains a rolling 10-second host activity window:

| Feature Name | Type | Description | Unit | Threat Relevance |
|:---|:---:|:---|:---:|:---|
| `timestamp` | Float | UNIX epoch packet arrival time | Seconds | Event sequencing |
| `src_ip` | String | Source IPv4 or IPv6 address | IP string | Origin identification |
| `dst_ip` | String | Destination IPv4 or IPv6 address | IP string | Target identification |
| `src_port` | Int | Layer 4 source port | Port (0-65535) | Flow isolation |
| `dst_port` | Int | Layer 4 destination port | Port (0-65535) | Service identification |
| `protocol` | String | Transport protocol (`TCP`, `UDP`, `ICMP`, `OTHER`) | Category | Protocol abuse detection |
| `packet_len` | Int | Total IP packet length | Bytes | Volume & MTU analysis |
| `flow_duration` | Float | Elapsed time since first packet in flow | Seconds | Connection longevity |
| `flow_packets` | Int | Cumulative packets observed in this flow | Count | Flow size analysis |
| `flow_bytes` | Int | Cumulative bytes observed in this flow | Bytes | Volume tracking |
| `flow_pkt_rate` | Float | Instantaneous packet rate within flow | Packets/sec | Flooding indicator |
| `flow_byte_rate` | Float | Instantaneous byte throughput | Bytes/sec | Exfiltration indicator |
| `is_outbound` | Float | 1.0 if packet originated on host, 0.0 if inbound | Binary | Attack directionality |
| `is_tcp_syn` | Float | 1.0 if TCP SYN flag set | Binary | Connection initiation / scan |
| `is_tcp_rst` | Float | 1.0 if TCP RST flag set | Binary | Connection rejection |
| `is_tcp_fin` | Float | 1.0 if TCP FIN flag set | Binary | Graceful termination |
| `rolling_10s_distinct_dst_ips` | Int | Unique destination IPs contacted in last 10s | Count | Horizontal network scanning |
| `rolling_10s_distinct_dst_ports`| Int | Unique destination ports contacted in last 10s | Count | Vertical port scanning |
| `rolling_10s_host_pkt_rate` | Float | Aggregate packet arrival rate across host | Packets/sec | Host-level traffic spikes |
| `rolling_10s_inbound_syn_count`| Int | Cumulative inbound SYN frames in last 10s | Count | Inbound SYN flood burst |

---

## 4. Rule-Based & Statistical Detection Engine

Detection is executed by `HostAnomalyDetector` ([host_anomaly_detector.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/models/host_anomaly_detector.py)), explicitly avoiding black-box model opacity in favor of deterministic, explainable security alerts:

### Rule 1: Outbound Horizontal & Vertical Port Scan
- **Trigger**: $\text{is\_outbound} = 1.0 \land \text{rolling\_10s\_distinct\_dst\_ports} \ge 15$
- **Decision**: `ATTACK_ALERT` | **Threat**: `PORT_SCAN` | **Severity**: `HIGH`
- **Forensic Reasoning**: Identifies active internal recon or malware probing external network ranges.

### Rule 2: Inbound TCP SYN Flood
- **Trigger**: $\text{is\_tcp\_syn} = 1.0 \land \text{is\_outbound} = 0.0 \land (\text{flow\_packets} \ge 30 \lor \text{rolling\_10s\_inbound\_syn\_count} \ge 30)$
- **Decision**: `ATTACK_ALERT` | **Threat**: `SYN_FLOOD` | **Severity**: `CRITICAL`
- **Forensic Reasoning**: Detects half-open connection denial of service aimed at exhausting the host's TCP socket table.

### Rule 3: Suspicious Outbound C2 Port Communication
- **Trigger**: $\text{is\_outbound} = 1.0 \land \text{dst\_port} \in \{4444, 1337, 6667, 31337, 8888\}$
- **Decision**: `SUSPICIOUS_FLOW` | **Threat**: `SUSPICIOUS_OUTBOUND_PORT` | **Severity**: `MEDIUM`
- **Forensic Reasoning**: Alerts on connections to default ports used by Metasploit, Back Orifice, or IRC botnets.

### Rule 4: High-Volume Data Exfiltration Spike
- **Trigger**: $\text{is\_outbound} = 1.0 \land \text{flow\_byte\_rate} \ge 5\text{ MB/s} \land \text{dst\_port} \notin \{80, 443\}$
- **Decision**: `SUSPICIOUS_FLOW` | **Threat**: `DATA_EXFILTRATION_SPIKE` | **Severity**: `MEDIUM`
- **Forensic Reasoning**: Detects large outbound data transfers to non-standard ports that bypass web proxies.

### Rule 5: DNS Amplification / High-Volume UDP Tunnel
- **Trigger**: $\text{protocol} = \text{"UDP"} \land \text{dst\_port} = 53 \land \text{flow\_pkt\_rate} \ge 80\text{ pps}$
- **Decision**: `SUSPICIOUS_FLOW` | **Threat**: `DNS_AMPLIFICATION_OR_TUNNEL` | **Severity**: `MEDIUM`
- **Forensic Reasoning**: Identifies potential DNS-based data tunneling or UDP reflection participation.

---

## 5. False Positive Risks & Mitigation Strategies

| Detection Rule | Potential False Positive Source | Mitigation Strategy |
|:---|:---|:---|
| **Port Scan** | WebRTC video streaming, BitTorrent, P2P file sharing, online gaming connecting to multiple peer ports. | Exclude verified P2P/gaming application ports; require SYN flag correlation rather than purely UDP fan-out. |
| **SYN Flood** | Rapid browser tab opening (e.g. restoring session with 50 tabs simultaneously). | Browser requests are outbound ($\text{is\_outbound}=1.0$); rule strictly triggers only on inbound bursts ($\text{is\_outbound}=0.0$). |
| **Exfiltration** | Steam/Epic game updates, OneDrive/Dropbox bulk synchronization, local NAS backups. | White-list known cloud storage destination IP CIDRs; check port 80/443 exclusion. |
| **Suspicious Port**| Local development servers (e.g. debugging server on port 8888, custom local proxy). | Whitelist loopback (`127.0.0.1`, `::1`) and RFC 1918 private subnets for non-C2 ports. |
