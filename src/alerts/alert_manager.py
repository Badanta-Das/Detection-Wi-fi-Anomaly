"""
Alert Manager Service Coordinator.
Bridges DatabaseManager, SeverityPolicyEngine, and AlertLifecycleManager to provide
high-level operational alert workflows, escalation to Phase 5.6 investigations,
and lifecycle transition handling.
"""

import time
import uuid
import json
import logging
from typing import Dict, Any, List, Optional, Tuple

from src.dashboard.database import DatabaseManager
from src.alerts.severity_policy import SeverityPolicyEngine, AlertSeverity
from src.alerts.alert_lifecycle import AlertLifecycleManager, AlertStatus, InvalidLifecycleTransitionError

logger = logging.getLogger(__name__)


class AlertManager:
    """
    Service coordinator for Advanced Alert Management in Wi-Fi SOC Platform.
    """

    def __init__(self, db_manager: Optional[DatabaseManager] = None):
        self.db = db_manager or DatabaseManager()

    def ingest_event_as_alert(self, event_id: str) -> Optional[Dict[str, Any]]:
        """
        Ingests a detected event into operational alert management if and only if
        it meets strict eligibility:
        - decision == 'ATTACK_ALERT'
        - is_suppressed == 0 / False
        
        Returns the alert record dict, or None if the event is ineligible.
        """
        event = self.db.get_event(event_id)
        if not event:
            logger.warning("Attempted to ingest non-existent event: %s", event_id)
            return None

        # Strict eligibility verification
        if event.get("decision") != "ATTACK_ALERT" or event.get("is_suppressed", False):
            logger.info(
                "Event %s ineligible for alert management (decision=%s, suppressed=%s)",
                event_id, event.get("decision"), event.get("is_suppressed")
            )
            return None

        # Check if alert already exists for this event
        existing = self.db.get_alert_by_event(event_id)
        if existing:
            return existing

        # Evaluate multi-pipeline severity and explanation
        severity, explanation, confidence = SeverityPolicyEngine.evaluate_severity(event)
        threshold = float(event.get("evidence", {}).get("threshold", -0.089914))
        now = time.time()
        alert_id = f"ALT-{int(now)}-{uuid.uuid4().hex[:8]}"

        alert_data = {
            "alert_id": alert_id,
            "event_id": event_id,
            "rule_decision": "ATTACK_ALERT",
            "detector_name": event.get("detector_name", "WiFiIsolationForest"),
            "anomaly_score": float(event.get("anomaly_score", 0.0)),
            "threshold": threshold,
            "status": AlertStatus.NEW.value,
            "severity": severity,
            "original_severity": severity,
            "explanation": explanation,
            "confidence": confidence,
            "created_at": event.get("timestamp", now)
        }

        created_id = self.db.insert_alert(alert_data)
        if not created_id:
            return None
        return self.db.get_alert(created_id)

    def get_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single alert with full event context and dynamic note count."""
        return self.db.get_alert(alert_id)

    def get_alert_by_event(self, event_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves alert by associated event ID."""
        return self.db.get_alert_by_event(event_id)

    def list_alerts(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        assigned_to: Optional[str] = None,
        search: Optional[str] = None,
        start_time: Optional[float] = None,
        end_time: Optional[float] = None,
        limit: int = 50,
        offset: int = 0
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Lists alerts with multi-column filtering, search, and pagination."""
        return self.db.list_alerts(
            status=status,
            severity=severity,
            assigned_to=assigned_to,
            search=search,
            start_time=start_time,
            end_time=end_time,
            limit=limit,
            offset=offset
        )

    def get_overview(self) -> Dict[str, Any]:
        """Retrieves aggregated overview metrics for the operational alerts dashboard."""
        return self.db.get_alerts_overview()

    def update_status(
        self,
        alert_id: str,
        new_status: str,
        changed_by: str,
        reason: Optional[str] = None,
        resolution_notes: Optional[str] = None,
        dismissal_reason: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Transitions alert lifecycle status adhering strictly to state machine rules.
        """
        return self.db.update_alert_status(
            alert_id=alert_id,
            new_status=new_status,
            changed_by=changed_by,
            reason=reason,
            resolution_notes=resolution_notes,
            dismissal_reason=dismissal_reason
        )

    def override_severity(
        self,
        alert_id: str,
        new_severity: str,
        changed_by: str,
        reason: str
    ) -> Optional[Dict[str, Any]]:
        """
        Manually overrides alert severity. Requires mandatory non-empty reason.
        """
        return self.db.override_alert_severity(
            alert_id=alert_id,
            new_severity=new_severity,
            changed_by=changed_by,
            reason=reason
        )

    def assign_alert(
        self,
        alert_id: str,
        assignee: Optional[str],
        assigned_by: str,
        notes: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """Assigns an alert to a registered analyst or unassigns if None."""
        return self.db.assign_alert(
            alert_id=alert_id,
            assignee=assignee,
            assigned_by=assigned_by,
            notes=notes
        )

    def get_timeline(self, alert_id: str) -> List[Dict[str, Any]]:
        """Retrieves full audit timeline for the alert."""
        return self.db.get_alert_history(alert_id)

    def add_note(
        self,
        alert_id: str,
        author: str,
        content: str,
        is_pinned: bool = False
    ) -> Dict[str, Any]:
        """Adds a version-tracked note to the alert."""
        return self.db.create_alert_note(
            alert_id=alert_id,
            author=author,
            content=content,
            is_pinned=is_pinned
        )

    def edit_note(
        self,
        note_id: str,
        author: str,
        new_content: str,
        change_summary: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """Edits an existing note and creates an immutable version snapshot."""
        return self.db.update_alert_note(
            note_id=note_id,
            author=author,
            new_content=new_content,
            change_summary=change_summary
        )

    def list_notes(self, alert_id: str) -> List[Dict[str, Any]]:
        """Lists all notes for an alert."""
        return self.db.get_alert_notes(alert_id)

    def get_note_history(self, note_id: str) -> List[Dict[str, Any]]:
        """Lists version revision history for a note."""
        return self.db.get_alert_note_versions(note_id)

    def backfill(self, limit: int = 500) -> int:
        """Idempotently backfills unmanaged eligible ATTACK_ALERT events."""
        return self.db.backfill_eligible_alerts(limit=limit)

    def escalate_to_investigation(
        self,
        alert_id: str,
        analyst: str = "SOC Analyst",
        title: Optional[str] = None,
        description: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Escalates an operational alert to a formal Phase 5.6 security investigation.
        Associates the source event with the investigation, sets the alert's
        investigation_id, and transitions the alert status to INVESTIGATING.
        """
        alert = self.get_alert(alert_id)
        if not alert:
            raise ValueError(f"Alert '{alert_id}' not found.")

        # If already escalated, return existing investigation
        if alert.get("investigation_id"):
            inv = self.db.get_investigation(alert["investigation_id"])
            if inv:
                return {
                    "alert_id": alert_id,
                    "investigation_id": inv["investigation_id"],
                    "investigation": inv,
                    "already_existed": True
                }

        # Create new investigation
        now = time.time()
        inv_title = title or f"Investigation: {alert.get('explanation', 'Wireless Anomaly')[:50]}"
        inv_desc = description or (
            f"Escalated from Alert {alert_id} (Event: {alert['event_id']}, "
            f"Severity: {alert['severity']}, Score: {alert['anomaly_score']:.6f})."
        )
        inv_data = {
            "title": inv_title,
            "description": inv_desc,
            "status": "OPEN",
            "severity": alert.get("severity", "MEDIUM"),
            "priority": "HIGH" if alert.get("severity") in ("CRITICAL", "HIGH") else "MEDIUM",
            "lead_analyst": analyst,
            "assigned_team": "SOC Tier 2",
            "tags": ["alert-escalation", alert.get("severity", "MEDIUM").lower()],
            "metadata": {
                "originating_alert_id": alert_id,
                "originating_event_id": alert["event_id"]
            }
        }
        inv = self.db.create_investigation(inv_data)
        inv_id = inv["investigation_id"]

        # Associate source event
        self.db.associate_events(
            investigation_id=inv_id,
            event_ids=[alert["event_id"]],
            associated_by=analyst,
            reason=f"Escalated from Alert {alert_id}"
        )

        # Update alert with investigation_id
        with self.db.get_connection() as conn:
            conn.execute(
                "UPDATE alert_management SET investigation_id = ?, updated_at = ? WHERE alert_id = ?;",
                (inv_id, now, alert_id)
            )

        # Transition alert status to INVESTIGATING if allowed
        try:
            self.update_status(
                alert_id=alert_id,
                new_status=AlertStatus.INVESTIGATING.value,
                changed_by=analyst,
                reason=f"Escalated to Investigation {inv_id}"
            )
        except InvalidLifecycleTransitionError as e:
            logger.info(
                "Status transition to INVESTIGATING skipped during escalation: %s", e
            )

        updated_alert = self.get_alert(alert_id)
        return {
            "alert_id": alert_id,
            "investigation_id": inv_id,
            "investigation": inv,
            "alert": updated_alert,
            "already_existed": False
        }
