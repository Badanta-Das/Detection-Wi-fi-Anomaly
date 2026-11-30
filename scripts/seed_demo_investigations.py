import os
import time
import hashlib
from src.dashboard.database import DatabaseManager
from src.forensics import (
    InvestigationManager,
    EvidenceManager,
    HypothesisEngine,
    ReportGenerator
)

db = DatabaseManager()
inv_mgr = InvestigationManager(db)
ev_mgr = EvidenceManager(db)
hyp_engine = HypothesisEngine(db)
rep_gen = ReportGenerator(db)

# Check if an investigation already exists
existing, count = inv_mgr.list_investigations(limit=5)
if count > 0:
    print(f"Investigations already exist ({count} found). Adding demo events if needed.")
else:
    print("Seeding demo investigation for SOC Investigation Centre...")
    now = time.time()

    # 1. Seed realistic events into investigation_events if needed
    events_to_seed = [
        {
            "event_id": "EVT-AWID3-DEAUTH-001",
            "session_id": "SESS-LIVE-DEMO",
            "timestamp": now - 3600.0,
            "capture_source": "WIFI_80211",
            "detector_name": "Level_A_IsolationForest",
            "anomaly_score": -0.048210,
            "decision": "CONFIRMED_ALERT",
            "severity": "HIGH",
            "confidence": 0.94,
            "forensic_reason": "High framing distortion: Delta sequence jump across management frames",
            "evidence": {"transmitter": "00:14:6c:7e:40:80", "top_feature": "seq_delta", "score": -0.0482},
            "capture_metadata": {"channel": 6, "signal_dbm": -45, "protocol": "802.11"}
        },
        {
            "event_id": "EVT-AWID3-DEAUTH-002",
            "session_id": "SESS-LIVE-DEMO",
            "timestamp": now - 3590.0,
            "capture_source": "WIFI_80211",
            "detector_name": "Level_B_ChannelDetector",
            "anomaly_score": -0.035410,
            "decision": "CONFIRMED_ALERT",
            "severity": "CRITICAL",
            "confidence": 0.98,
            "forensic_reason": "Macro spectrum disruption: Deauthentication frame rate exceeded 45 fps",
            "evidence": {"transmitter": "00:14:6c:7e:40:80", "channel_state": "DEAUTH_FLOOD"},
            "capture_metadata": {"channel": 6, "signal_dbm": -42, "protocol": "802.11"}
        },
        {
            "event_id": "EVT-AWID3-DEAUTH-003",
            "session_id": "SESS-LIVE-DEMO",
            "timestamp": now - 3580.0,
            "capture_source": "WIFI_80211",
            "detector_name": "ContextualArbitrator",
            "anomaly_score": -0.089120,
            "decision": "VICTIM_DEGRADED",
            "severity": "LOW",
            "confidence": 0.88,
            "forensic_reason": "Suppressed false alarm: Associated station degraded due to channel-wide flood",
            "evidence": {"transmitter": "d0:17:6a:33:11:ff", "is_suppressed": True},
            "capture_metadata": {"channel": 6, "signal_dbm": -68, "protocol": "802.11"}
        }
    ]
    for ev in events_to_seed:
        db.insert_event(ev)

    # 2. Create Master Investigation
    inv = inv_mgr.create_investigation(
        title="Active 802.11 Deauth Flood Disruption on Channel 6",
        description="Correlated multi-detector anomaly burst targeting AP BSSID 00:14:6c:7e:40:80. Level A frame score distortion verified alongside Level B macro flood status.",
        severity="HIGH",
        priority="HIGH",
        lead_analyst="Senior SOC Specialist",
        assigned_team="Wi-Fi Threat Response",
        tags=["AWID3", "Deauth Flood", "Channel 6", "DOS Attack"],
        event_ids=["EVT-AWID3-DEAUTH-001", "EVT-AWID3-DEAUTH-002", "EVT-AWID3-DEAUTH-003"],
        actor="Security Orchestrator"
    )
    inv_id = inv["investigation_id"]

    # Transition to IN_PROGRESS
    inv_mgr.transition_status(inv_id, "IN_PROGRESS", actor="Senior SOC Specialist", reason="Triaged and confirmed active channel disruption.")

    # 3. Ingest Verified Evidence
    pcap_data = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x69\x00\x00\x00" + b"DEAUTH_SAMPLE_PACKET_FRAMES_FORENSIC_CAPTURE_OCT2026"
    ev_item = ev_mgr.ingest_evidence(
        investigation_id=inv_id,
        evidence_type="PCAP_SAMPLE",
        title="Raw Packet Capture Extract (Frames 1-45)",
        file_bytes=pcap_data,
        original_filename="deauth_burst_ch6.pcap",
        description="AirPCAP capture containing burst of Reason Code 7 deauthentication frames targeting client stations.",
        uploaded_by="Forensic Triage Engineer"
    )

    # 4. Propose Structured Hypothesis & Link Evidence
    hyp = hyp_engine.create_hypothesis(
        investigation_id=inv_id,
        title="Rogue Station Deauthentication Injection",
        attack_family="DEAUTH_FLOOD",
        statement="Adversary utilizing raw 802.11 injection to broadcast spoofed deauthentication frames with BSSID 00:14:6c:7e:40:80, disconnecting authorized stations.",
        created_by="Senior SOC Specialist",
        initial_confidence="LOW"
    )
    hyp_id = hyp["hypothesis_id"]

    # Link evidence
    hyp_engine.link_evidence(
        hypothesis_id=hyp_id,
        evidence_id=ev_item["evidence_id"],
        relation_type="SUPPORTS",
        weight=2.0,
        reasoning="PCAP extract demonstrates repeated deauth subtype frames with spoofed sender address",
        actor="Senior SOC Specialist"
    )
    hyp_engine.link_evidence(
        hypothesis_id=hyp_id,
        event_id="EVT-AWID3-DEAUTH-002",
        relation_type="SUPPORTS",
        weight=1.5,
        reasoning="Level B multi-scale management detector confirmed macro flood status",
        actor="Senior SOC Specialist"
    )
    # Attribution evaluation
    hyp_engine.evaluate_attribution(hyp_id)

    # 5. Add Analyst Notes
    db.create_note({
        "investigation_id": inv_id,
        "author": "Senior SOC Specialist",
        "title": "Initial Triage & Spectrum Analysis",
        "content": "Observed rapid spike in management frames at t-3600s. Sequence numbering shows erratic jumps (delta > 200), indicating frame injection without sequence state synchronization.",
        "is_pinned": True
    })

    # 6. Add Incident Timeline Milestone
    db.add_timeline_entry({
        "investigation_id": inv_id,
        "entry_type": "CONTAINMENT",
        "title": "802.11w Protected Management Frames (PMF) Recommended",
        "description": "Recommended activating 802.11w PMF on AP to cryptographically authenticate deauth/disas management frames.",
        "actor": "Senior SOC Specialist"
    })

    # 7. Generate Demo Reports (JSON & CSV)
    rep_json = rep_gen.generate_report(
        investigation_id=inv_id,
        title="Incident Briefing Report - Deauth Flood Ch6",
        report_type="FULL_FORENSIC",
        file_format="JSON",
        generated_by="Senior SOC Specialist",
        notes="Automated forensic snapshot compiled for incident audit."
    )
    rep_csv = rep_gen.generate_report(
        investigation_id=inv_id,
        title="Event & Timeline Tabular Export",
        report_type="TECHNICAL_TIMELINE",
        file_format="CSV",
        generated_by="Senior SOC Specialist"
    )

    print(f"[SUCCESS] Demo investigation seeded: {inv_id}")
    print(f"  - Evidence: {ev_item['evidence_id']} (SHA-256: {ev_item['sha256_hash'][:12]}...)")
    print(f"  - Hypothesis: {hyp_id} ({hyp['attack_family']})")
    print(f"  - JSON Report: {rep_json['report_id']} ({rep_json['file_size_bytes']} bytes)")
    print(f"  - CSV Report: {rep_csv['report_id']} ({rep_csv['file_size_bytes']} bytes)")
