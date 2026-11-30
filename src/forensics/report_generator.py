"""
Forensic Report Generator for Wi-Fi Anomaly Detection SOC Dashboard.
Generates immutable, cryptographically hashed report snapshots in JSON and CSV formats.
Strictly zero PDF dependencies.
Guarantees report generation never mutates underlying evidence or investigation records.
"""

import os
import time
import json
import csv
import io
import hashlib
import logging
from typing import Dict, Any, List, Optional, Tuple
from src.dashboard.database import DatabaseManager

logger = logging.getLogger(__name__)

DEFAULT_REPORTS_ROOT = "data/reports"

VALID_REPORT_TYPES = {
    "EXECUTIVE_SUMMARY",
    "FULL_FORENSIC",
    "TECHNICAL_TIMELINE",
    "CHAIN_OF_CUSTODY"
}

VALID_FORMATS = {"JSON", "CSV"}


class ReportGenerator:
    """Compiles and exports immutable forensic investigation snapshots."""

    def __init__(self, db: Optional[DatabaseManager] = None, reports_root: str = DEFAULT_REPORTS_ROOT):
        self.db = db or DatabaseManager()
        self.reports_root = os.path.abspath(reports_root)
        os.makedirs(self.reports_root, exist_ok=True)

    def _calculate_bytes_sha256(self, data: bytes) -> str:
        """Computes SHA-256 checksum for byte content."""
        return hashlib.sha256(data).hexdigest()

    def generate_report(
        self,
        investigation_id: str,
        title: str,
        report_type: str = "EXECUTIVE_SUMMARY",
        file_format: str = "JSON",
        generated_by: str = "SOC Analyst",
        notes: str = ""
    ) -> Dict[str, Any]:
        """
        Compiles a complete snapshot of an investigation, serializes to JSON or CSV,
        saves to disk, computes SHA-256 hash, and registers in forensic_reports table.
        Does NOT modify any source investigation or evidence records.
        """
        report_type = report_type.strip().upper()
        if report_type not in VALID_REPORT_TYPES:
            raise ValueError(f"Invalid report_type '{report_type}'. Allowed: {VALID_REPORT_TYPES}")

        file_format = file_format.strip().upper()
        if file_format not in VALID_FORMATS:
            raise ValueError(f"Invalid file_format '{file_format}'. Allowed: {VALID_FORMATS}")

        inv = self.db.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")

        # 1. Compile Snapshot of all Investigation Subsystems
        events, event_count = self.db.get_investigation_events(investigation_id, limit=5000, offset=0)
        timeline = self.db.get_timeline(investigation_id)
        evidence_items = self.db.list_evidence(investigation_id)
        for ev in evidence_items:
            ev["versions"] = self.db.get_evidence_versions(ev["evidence_id"])
            ev["custody_log"] = self.db.get_custody_logs(ev["evidence_id"])

        hypotheses = self.db.list_hypotheses(investigation_id)
        notes_list = self.db.get_notes(investigation_id)
        for n in notes_list:
            n["versions"] = self.db.get_note_versions(n["note_id"])
        audit_trail = self.db.get_audit_logs(investigation_id)

        now = time.time()
        report_id = f"REP-{int(now)}-{hashlib.md5(f'{now}_{title}'.encode()).hexdigest()[:6]}"

        snapshot_payload = {
            "report_metadata": {
                "report_id": report_id,
                "title": title.strip(),
                "report_type": report_type,
                "generated_at": now,
                "generated_by": generated_by,
                "analyst_notes": notes.strip(),
                "system": "Wi-Fi Anomaly Detection System (Cybersecurity SOC)"
            },
            "investigation": inv,
            "event_summary": {
                "total_associated_events": event_count,
                "events_snapshot": events
            },
            "timeline_snapshot": timeline,
            "evidence_snapshot": evidence_items,
            "hypotheses_snapshot": hypotheses,
            "analyst_notes_snapshot": notes_list,
            "audit_trail_snapshot": audit_trail
        }

        # 2. Serialize according to requested format
        inv_reports_dir = os.path.join(self.reports_root, investigation_id)
        os.makedirs(inv_reports_dir, exist_ok=True)

        if file_format == "JSON":
            serialized_str = json.dumps(snapshot_payload, indent=2)
            report_bytes = serialized_str.encode("utf-8")
            ext = "json"
        else: # CSV
            serialized_str = self._serialize_snapshot_to_csv(snapshot_payload)
            report_bytes = serialized_str.encode("utf-8")
            ext = "csv"

        filename = f"{report_id}_{report_type.lower()}.{ext}"
        target_path = os.path.join(inv_reports_dir, filename)

        # 3. Write file and calculate cryptographic digest
        with open(target_path, "wb") as f:
            f.write(report_bytes)

        report_sha256 = self._calculate_bytes_sha256(report_bytes)
        file_size = len(report_bytes)

        # 4. Register in database
        report_record = self.db.create_report({
            "report_id": report_id,
            "investigation_id": investigation_id,
            "title": title.strip(),
            "report_type": report_type,
            "generated_at": now,
            "generated_by": generated_by,
            "file_format": file_format,
            "file_path": target_path,
            "file_size_bytes": file_size,
            "sha256_hash": report_sha256,
            "snapshot_data": snapshot_payload,
            "metadata": {"notes": notes}
        })

        # 5. Log Timeline Milestone
        self.db.add_timeline_entry({
            "investigation_id": investigation_id,
            "entry_type": "REPORT_GENERATED",
            "title": f"Forensic Report Generated: {title} ({file_format})",
            "description": f"Generated immutable snapshot {report_id} ({file_size} bytes, SHA-256: {report_sha256[:12]}...).",
            "actor": generated_by,
            "source_ref": report_id,
            "metadata": {"report_id": report_id, "sha256": report_sha256, "format": file_format}
        })

        # 6. Log Audit Event
        self.db.add_audit_log({
            "investigation_id": investigation_id,
            "actor": generated_by,
            "action": "REPORT_GENERATED",
            "entity_type": "REPORT",
            "entity_id": report_id,
            "details": {"title": title, "format": file_format, "sha256": report_sha256}
        })

        return report_record

    def _serialize_snapshot_to_csv(self, snapshot: Dict[str, Any]) -> str:
        """Serializes snapshot data into clean, structured CSV format."""
        out = io.StringIO()
        writer = csv.writer(out)

        # Section 1: Header & Investigation Summary
        writer.writerow(["=== INVESTIGATION REPORT SUMMARY ==="])
        inv = snapshot.get("investigation", {})
        writer.writerow(["Investigation ID", inv.get("investigation_id")])
        writer.writerow(["Title", inv.get("title")])
        writer.writerow(["Status", inv.get("status")])
        writer.writerow(["Severity", inv.get("severity")])
        writer.writerow(["Priority", inv.get("priority")])
        writer.writerow(["Lead Analyst", inv.get("lead_analyst")])
        writer.writerow(["Assigned Team", inv.get("assigned_team")])
        writer.writerow(["Verdict", inv.get("conclusion_verdict")])
        writer.writerow(["Summary", inv.get("summary")])
        writer.writerow([])

        # Section 2: Associated Security Events
        writer.writerow(["=== ASSOCIATED SECURITY EVENTS ==="])
        events = snapshot.get("event_summary", {}).get("events_snapshot", [])
        if events:
            writer.writerow([
                "Event ID", "Timestamp", "Capture Source", "Detector",
                "Anomaly Score", "Decision", "Severity", "Suppressed", "Transmitter", "Forensic Reason"
            ])
            for e in events:
                writer.writerow([
                    e.get("event_id"),
                    e.get("timestamp"),
                    e.get("capture_source"),
                    e.get("detector_name"),
                    e.get("anomaly_score"),
                    e.get("decision"),
                    e.get("severity"),
                    1 if e.get("is_suppressed") else 0,
                    e.get("transmitter"),
                    e.get("forensic_reason")
                ])
        else:
            writer.writerow(["No associated security events recorded."])
        writer.writerow([])

        # Section 3: Evidence Inventory & Custody
        writer.writerow(["=== EVIDENCE INVENTORY & CUSTODY ==="])
        evidence = snapshot.get("evidence_snapshot", [])
        if evidence:
            writer.writerow(["Evidence ID", "Title", "Type", "Filename", "Size Bytes", "SHA-256 Hash", "Verified"])
            for ev in evidence:
                writer.writerow([
                    ev.get("evidence_id"),
                    ev.get("title"),
                    ev.get("evidence_type"),
                    ev.get("source_filename"),
                    ev.get("file_size_bytes"),
                    ev.get("sha256_hash"),
                    1 if ev.get("is_verified") else 0
                ])
        else:
            writer.writerow(["No evidence items registered."])
        writer.writerow([])

        # Section 4: Hypotheses & Attribution
        writer.writerow(["=== ATTACK HYPOTHESES & ATTRIBUTION ==="])
        hypotheses = snapshot.get("hypotheses_snapshot", [])
        if hypotheses:
            writer.writerow(["Hypothesis ID", "Title", "Attack Family", "Status", "Confidence Level", "Verdict Rationale"])
            for h in hypotheses:
                writer.writerow([
                    h.get("hypothesis_id"),
                    h.get("title"),
                    h.get("attack_family"),
                    h.get("status"),
                    h.get("confidence_level"),
                    h.get("verdict_rationale")
                ])
        else:
            writer.writerow(["No hypotheses formulated."])
        writer.writerow([])

        # Section 5: Timeline Milestones
        writer.writerow(["=== CHRONOLOGICAL TIMELINE MILESTONES ==="])
        timeline = snapshot.get("timeline_snapshot", [])
        if timeline:
            writer.writerow(["Timestamp", "Type", "Title", "Actor", "Description"])
            for t in timeline:
                writer.writerow([
                    t.get("timestamp"),
                    t.get("entry_type"),
                    t.get("title"),
                    t.get("actor"),
                    t.get("description")
                ])
        else:
            writer.writerow(["No timeline milestones recorded."])

        return out.getvalue()

    def get_report(self, report_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves report metadata and parsed snapshot."""
        return self.db.get_report(report_id)

    def list_reports(self, investigation_id: str) -> List[Dict[str, Any]]:
        """Lists reports generated for an investigation."""
        return self.db.list_reports(investigation_id)
