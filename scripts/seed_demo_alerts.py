"""
scripts/seed_demo_alerts.py

Seeds synthetic demonstration events into investigation_events and backfills
eligible ATTACK_ALERT events into alert_management for live SOC triage demonstration.

Safety & Attribution Compliance (Phase 5.9.1 Stage D):
- Explicitly marked as synthetic demonstration records (provenance: SYNTHETIC_DEMO_SEEDER).
- Distinct synthetic session ID: SESS-SYNTHETIC-DEMO-SIMULATION.
- No unsupported rogue AP, spoofing, KRACK, or attack-family confirmation is claimed as proven fact.
- Unsupervised anomaly scores are explicitly recorded as uncalibrated model decision margins, not calibrated probabilities.
- Heuristic operational severity tiers are not represented as statistically independent probabilities.
- Preserves strict alert eligibility policy:
  * ATTACK_ALERT (unsuppressed) -> Eligible for operational alert queue.
  * VICTIM_DEGRADED, UNCERTAIN, NORMAL, and suppressed events -> Ineligible (preserved only in telemetry).
- NEVER automatically executed on normal application startup.
"""

import os
import sys
import time
import json

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.dashboard.database import DatabaseManager
from src.alerts.alert_manager import AlertManager


def seed_demo_data(db_path: str = "reports/phase5/dashboard.db"):
    db = DatabaseManager(db_path)
    alert_mgr = AlertManager(db)

    now = time.time()

    demo_events = [
        # 1. CRITICAL: High Sequence Delta + Channel Disruption + Level A Threshold Exceeded
        {
            "event_id": "EVT-SYNTH-DEAUTH-010",
            "session_id": "SESS-SYNTHETIC-DEMO-SIMULATION",
            "timestamp": now - 1800.0,
            "capture_source": "SYNTHETIC_DEMO",
            "detector_name": "Level_A_IsolationForest",
            "anomaly_score": -0.045210,
            "decision": "ATTACK_ALERT",
            "severity": "CRITICAL",
            "confidence": 0.0,
            "forensic_reason": "Synthetic simulation: High sequence delta with channel disruption (unverified candidate pattern)",
            "transmitter": "00:14:6c:7e:40:80",
            "src_ip": "192.168.1.105",
            "dst_ip": "192.168.1.1",
            "dst_port": 0,
            "protocol": "802.11 Deauth",
            "is_suppressed": 0,
            "evidence": {
                "channel_disrupted": True,
                "framing_vector": True,
                "score_a": -0.045210,
                "score_b": -0.061200,
                "threshold_a": -0.089914,
                "threshold_b": -0.112306,
                "delta_seq": 1420,
                "uncalibrated_score_note": "Score represents Isolation Forest decision margin; not a calibrated probability."
            },
            "capture_metadata": {
                "channel": 6,
                "signal_dbm": -42,
                "rate_mbps": 54,
                "provenance": "SYNTHETIC_DEMO_SEEDER",
                "synthetic_simulation": True
            }
        },
        # 2. HIGH: Framing vector present, Level A exceeded, channel disruption false
        {
            "event_id": "EVT-SYNTH-DISAS-011",
            "session_id": "SESS-SYNTHETIC-DEMO-SIMULATION",
            "timestamp": now - 1500.0,
            "capture_source": "SYNTHETIC_DEMO",
            "detector_name": "Level_A_IsolationForest",
            "anomaly_score": -0.062140,
            "decision": "ATTACK_ALERT",
            "severity": "HIGH",
            "confidence": 0.0,
            "forensic_reason": "Synthetic simulation: Disassociation burst pattern against AP BSSID (unverified candidate pattern)",
            "transmitter": "00:14:6c:7e:40:80",
            "src_ip": "192.168.1.105",
            "dst_ip": "192.168.1.254",
            "dst_port": 0,
            "protocol": "802.11 Disassoc",
            "is_suppressed": 0,
            "evidence": {
                "channel_disrupted": False,
                "framing_vector": True,
                "score_a": -0.062140,
                "score_b": -0.134000,
                "threshold_a": -0.089914,
                "threshold_b": -0.112306,
                "delta_seq": 880,
                "uncalibrated_score_note": "Score represents Isolation Forest decision margin; not a calibrated probability."
            },
            "capture_metadata": {
                "channel": 6,
                "signal_dbm": -48,
                "provenance": "SYNTHETIC_DEMO_SEEDER",
                "synthetic_simulation": True
            }
        },
        # 3. MEDIUM: General Level A anomaly, framing vector false
        {
            "event_id": "EVT-SYNTH-BEACON-012",
            "session_id": "SESS-SYNTHETIC-DEMO-SIMULATION",
            "timestamp": now - 1200.0,
            "capture_source": "SYNTHETIC_DEMO",
            "detector_name": "Level_A_IsolationForest",
            "anomaly_score": -0.075400,
            "decision": "ATTACK_ALERT",
            "severity": "MEDIUM",
            "confidence": 0.0,
            "forensic_reason": "Synthetic simulation: Beacon sequence anomaly pattern (unverified candidate pattern)",
            "transmitter": "28:c6:8e:31:02:19",
            "src_ip": None,
            "dst_ip": "ff:ff:ff:ff:ff:ff",
            "dst_port": 0,
            "protocol": "802.11 Beacon",
            "is_suppressed": 0,
            "evidence": {
                "channel_disrupted": False,
                "framing_vector": False,
                "score_a": -0.075400,
                "threshold_a": -0.089914,
                "uncalibrated_score_note": "Score represents Isolation Forest decision margin; not a calibrated probability."
            },
            "capture_metadata": {
                "channel": 11,
                "signal_dbm": -65,
                "provenance": "SYNTHETIC_DEMO_SEEDER",
                "synthetic_simulation": True
            }
        },
        # 4. CRITICAL: High Rate Clear-to-Send Duration Pattern
        {
            "event_id": "EVT-SYNTH-CTS-013",
            "session_id": "SESS-SYNTHETIC-DEMO-SIMULATION",
            "timestamp": now - 900.0,
            "capture_source": "SYNTHETIC_DEMO",
            "detector_name": "Level_A_IsolationForest",
            "anomaly_score": -0.038900,
            "decision": "ATTACK_ALERT",
            "severity": "CRITICAL",
            "confidence": 0.0,
            "forensic_reason": "Synthetic simulation: Clear-to-send duration anomaly pattern (unverified candidate pattern)",
            "transmitter": "00:14:6c:7e:40:80",
            "src_ip": None,
            "dst_ip": None,
            "dst_port": 0,
            "protocol": "802.11 CTS",
            "is_suppressed": 0,
            "evidence": {
                "channel_disrupted": True,
                "framing_vector": True,
                "score_a": -0.038900,
                "score_b": -0.052100,
                "threshold_a": -0.089914,
                "threshold_b": -0.112306,
                "uncalibrated_score_note": "Score represents Isolation Forest decision margin; not a calibrated probability."
            },
            "capture_metadata": {
                "channel": 6,
                "signal_dbm": -39,
                "provenance": "SYNTHETIC_DEMO_SEEDER",
                "synthetic_simulation": True
            }
        },
        # 5. HIGH: Probe Request Burst Pattern
        {
            "event_id": "EVT-SYNTH-PROBE-014",
            "session_id": "SESS-SYNTHETIC-DEMO-SIMULATION",
            "timestamp": now - 600.0,
            "capture_source": "SYNTHETIC_DEMO",
            "detector_name": "Level_A_IsolationForest",
            "anomaly_score": -0.058300,
            "decision": "ATTACK_ALERT",
            "severity": "HIGH",
            "confidence": 0.0,
            "forensic_reason": "Synthetic simulation: High-rate probe request burst pattern with randomized MAC (unverified candidate pattern)",
            "transmitter": "da:a1:19:88:51:02",
            "src_ip": None,
            "dst_ip": "ff:ff:ff:ff:ff:ff",
            "dst_port": 0,
            "protocol": "802.11 ProbeReq",
            "is_suppressed": 0,
            "evidence": {
                "channel_disrupted": False,
                "framing_vector": True,
                "score_a": -0.058300,
                "threshold_a": -0.089914,
                "uncalibrated_score_note": "Score represents Isolation Forest decision margin; not a calibrated probability."
            },
            "capture_metadata": {
                "channel": 1,
                "signal_dbm": -55,
                "provenance": "SYNTHETIC_DEMO_SEEDER",
                "synthetic_simulation": True
            }
        },
        # 6. INELIGIBLE EVENT: VICTIM_DEGRADED (Must NOT become an alert!)
        {
            "event_id": "EVT-SYNTH-VICTIM-015",
            "session_id": "SESS-SYNTHETIC-DEMO-SIMULATION",
            "timestamp": now - 500.0,
            "capture_source": "SYNTHETIC_DEMO",
            "detector_name": "Level_A_IsolationForest",
            "anomaly_score": -0.085000,
            "decision": "VICTIM_DEGRADED",
            "severity": "LOW",
            "confidence": 0.0,
            "forensic_reason": "Synthetic baseline: Simulated client retransmissions (telemetry only; ineligible for alert queue)",
            "transmitter": "40:4e:36:91:aa:12",
            "src_ip": "192.168.1.110",
            "dst_ip": "192.168.1.1",
            "dst_port": 443,
            "protocol": "TCP",
            "is_suppressed": 0,
            "evidence": {"retrans_rate": 0.42},
            "capture_metadata": {
                "channel": 6,
                "provenance": "SYNTHETIC_DEMO_SEEDER",
                "synthetic_simulation": True
            }
        },
        # 7. INELIGIBLE EVENT: UNCERTAIN (Must NOT become an alert!)
        {
            "event_id": "EVT-SYNTH-UNCERTAIN-016",
            "session_id": "SESS-SYNTHETIC-DEMO-SIMULATION",
            "timestamp": now - 400.0,
            "capture_source": "SYNTHETIC_DEMO",
            "detector_name": "Level_A_IsolationForest",
            "anomaly_score": -0.089100,
            "decision": "UNCERTAIN",
            "severity": "INFORMATIONAL",
            "confidence": 0.0,
            "forensic_reason": "Synthetic baseline: Score near decision boundary (telemetry only; ineligible for alert queue)",
            "transmitter": "28:c6:8e:31:02:19",
            "src_ip": None,
            "dst_ip": None,
            "dst_port": 0,
            "protocol": "802.11 Data",
            "is_suppressed": 0,
            "evidence": {"score_a": -0.089100},
            "capture_metadata": {
                "channel": 6,
                "provenance": "SYNTHETIC_DEMO_SEEDER",
                "synthetic_simulation": True
            }
        },
        # 8. INELIGIBLE EVENT: ATTACK_ALERT but is_suppressed = 1 (Must NOT become an alert!)
        {
            "event_id": "EVT-SYNTH-SUPPRESSED-017",
            "session_id": "SESS-SYNTHETIC-DEMO-SIMULATION",
            "timestamp": now - 300.0,
            "capture_source": "SYNTHETIC_DEMO",
            "detector_name": "Level_A_IsolationForest",
            "anomaly_score": -0.042000,
            "decision": "ATTACK_ALERT",
            "severity": "HIGH",
            "confidence": 0.0,
            "forensic_reason": "Synthetic baseline: Suppressed duplicate anomaly during maintenance window (telemetry only; ineligible for alert queue)",
            "transmitter": "00:14:6c:7e:40:80",
            "src_ip": None,
            "dst_ip": None,
            "dst_port": 0,
            "protocol": "802.11 Deauth",
            "is_suppressed": 1,
            "evidence": {"suppression_rule": "MAINT_WINDOW"},
            "capture_metadata": {
                "channel": 6,
                "provenance": "SYNTHETIC_DEMO_SEEDER",
                "synthetic_simulation": True
            }
        }
    ]

    print(f"[*] Inserting {len(demo_events)} synthetic test events into investigation_events...")
    db.bulk_insert_events(demo_events)

    print("[*] Running AlertManager backfill...")
    backfilled = alert_mgr.backfill(limit=500)
    print(f"[*] Backfilled {backfilled} eligible operational alerts.")

    alerts, _ = alert_mgr.list_alerts(limit=20)
    print(f"[*] Total active alerts in queue: {len(alerts)}")

    for alt in alerts:
        aid = alt["alert_id"]
        ev_id = alt["event_id"]

        if ev_id == "EVT-SYNTH-DEAUTH-010" and alt["status"] == "NEW":
            alert_mgr.assign_alert(aid, "Analyst Alice", assigned_by="Tier 2 Lead", notes="Synthetic demonstration: High sequence delta pattern assigned for triage")
            alert_mgr.update_status(aid, "ACKNOWLEDGED", changed_by="Analyst Alice", reason="Acknowledged synthetic candidate pattern")
            alert_mgr.update_status(aid, "INVESTIGATING", changed_by="Analyst Alice", reason="Synthetic capture inspection ongoing")
            alert_mgr.add_note(aid, author="Analyst Alice", content="Synthetic demo note: Correlated with test AP dropouts on Channel 6. Replaying capture in Wireshark.", is_pinned=True)
            alert_mgr.add_note(aid, author="Analyst Alice", content="Synthetic demo note: Transmitter MAC 00:14:6c:7e:40:80 observed with elevated deauth rate (unverified candidate pattern; not confirmed attack attribution).", is_pinned=False)

        elif ev_id == "EVT-SYNTH-DISAS-011" and alt["status"] == "NEW":
            alert_mgr.assign_alert(aid, "Analyst Bob", assigned_by="Tier 2 Lead", notes="Assigned for synthetic pattern verification")
            alert_mgr.update_status(aid, "ACKNOWLEDGED", changed_by="Analyst Bob", reason="Reviewing frame timestamps")
            alert_mgr.add_note(aid, author="Analyst Bob", content="Synthetic demo note: Burst lasted 3.4 seconds across 200 packets.")

        elif ev_id == "EVT-SYNTH-CTS-013" and alt["status"] == "NEW":
            alert_mgr.override_severity(aid, "LOW", changed_by="Tier 2 Lead", reason="Synthetic demo: Lab simulation activity confirmed - authorized demonstration without production impact")
            alert_mgr.update_status(aid, "ACKNOWLEDGED", changed_by="Tier 2 Lead", reason="Known simulation test")
            alert_mgr.update_status(aid, "RESOLVED", changed_by="Tier 2 Lead", reason="Authorized simulation completed without production impact", resolution_notes="Verified penetration test execution record")

    print("[+] Synthetic demo alert seeding complete!")


if __name__ == "__main__":
    seed_demo_data()
