"""
Investigation Manager for Wi-Fi Anomaly Detection SOC Dashboard.
Enforces lifecycle state machine transitions, event association, audit logging,
and investigation provenance.
"""

import time
import logging
from typing import Dict, Any, List, Optional, Tuple
from src.dashboard.database import DatabaseManager

logger = logging.getLogger(__name__)

# Valid investigation lifecycle states
VALID_STATUSES = {
    "OPEN",
    "IN_PROGRESS",
    "UNDER_REVIEW",
    "CONCLUDED",
    "CLOSED",
    "REOPENED"
}

# Permitted state transitions
VALID_TRANSITIONS = {
    "OPEN": {"IN_PROGRESS", "CLOSED"},
    "IN_PROGRESS": {"UNDER_REVIEW", "CONCLUDED", "CLOSED"},
    "UNDER_REVIEW": {"IN_PROGRESS", "CONCLUDED", "CLOSED"},
    "CONCLUDED": {"CLOSED", "IN_PROGRESS", "REOPENED"},
    "CLOSED": {"REOPENED"},
    "REOPENED": {"IN_PROGRESS", "UNDER_REVIEW", "CLOSED"}
}

VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
VALID_PRIORITIES = {"LOW", "MEDIUM", "HIGH", "URGENT"}


class InvestigationManager:
    """Manages the full lifecycle of security incident investigations."""

    def __init__(self, db: Optional[DatabaseManager] = None):
        self.db = db or DatabaseManager()

    def create_investigation(
        self,
        title: str,
        description: str = "",
        severity: str = "MEDIUM",
        priority: str = "MEDIUM",
        lead_analyst: str = "SOC Analyst",
        assigned_team: str = "SOC Tier 2",
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        event_ids: Optional[List[str]] = None,
        actor: str = "SOC Analyst"
    ) -> Dict[str, Any]:
        """Creates a new incident investigation, initializes timeline and audit history."""
        severity = severity.upper() if severity else "MEDIUM"
        priority = priority.upper() if priority else "MEDIUM"

        if severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity '{severity}'. Allowed: {VALID_SEVERITIES}")
        if priority not in VALID_PRIORITIES:
            raise ValueError(f"Invalid priority '{priority}'. Allowed: {VALID_PRIORITIES}")

        inv_data = {
            "title": title.strip(),
            "description": description.strip(),
            "status": "OPEN",
            "severity": severity,
            "priority": priority,
            "lead_analyst": lead_analyst.strip(),
            "assigned_team": assigned_team.strip(),
            "tags": tags or [],
            "metadata": metadata or {}
        }
        inv = self.db.create_investigation(inv_data)
        inv_id = inv["investigation_id"]

        # Record Initial Timeline Milestone
        self.db.add_timeline_entry({
            "investigation_id": inv_id,
            "entry_type": "STATUS_CHANGE",
            "title": f"Investigation Opened: {title}",
            "description": f"Investigation initialized with severity '{severity}' and priority '{priority}'.",
            "actor": actor
        })

        # Record Initial Audit Event
        self.db.add_audit_log({
            "investigation_id": inv_id,
            "actor": actor,
            "action": "INVESTIGATION_CREATED",
            "entity_type": "INVESTIGATION",
            "entity_id": inv_id,
            "details": {"title": title, "severity": severity, "priority": priority}
        })

        # Associate Initial Events if provided
        if event_ids:
            self.associate_events(
                investigation_id=inv_id,
                event_ids=event_ids,
                associated_by=actor,
                reason="Initial seed events linked during investigation creation"
            )

        return self.get_investigation(inv_id)

    def get_investigation(self, investigation_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves investigation by ID."""
        return self.db.get_investigation(investigation_id)

    def list_investigations(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        priority: Optional[str] = None,
        limit: int = 100,
        offset: int = 0
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Lists investigations with optional filters."""
        return self.db.list_investigations(status, severity, priority, limit, offset)

    def transition_status(
        self,
        investigation_id: str,
        new_status: str,
        actor: str = "SOC Analyst",
        reason: str = ""
    ) -> Dict[str, Any]:
        """Transitions an investigation's status according to the lifecycle state machine."""
        new_status = new_status.upper().strip()
        if new_status not in VALID_STATUSES:
            raise ValueError(f"Invalid status '{new_status}'. Allowed: {VALID_STATUSES}")

        inv = self.db.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")

        current_status = inv["status"]
        if current_status == new_status:
            return inv

        allowed = VALID_TRANSITIONS.get(current_status, set())
        if new_status not in allowed:
            raise ValueError(
                f"Invalid lifecycle transition from '{current_status}' to '{new_status}'. "
                f"Allowed transitions from '{current_status}': {list(allowed)}"
            )

        updates = {"status": new_status}
        now = time.time()
        if new_status == "CLOSED":
            updates["closed_at"] = now
        elif current_status == "CLOSED" and new_status in ("REOPENED", "IN_PROGRESS"):
            updates["closed_at"] = None

        updated_inv = self.db.update_investigation(investigation_id, updates)

        # Log to Timeline
        self.db.add_timeline_entry({
            "investigation_id": investigation_id,
            "entry_type": "STATUS_CHANGE",
            "title": f"Status Changed: {current_status} -> {new_status}",
            "description": reason or f"Investigation transitioned from {current_status} to {new_status} by {actor}.",
            "actor": actor
        })

        # Log to Audit
        self.db.add_audit_log({
            "investigation_id": investigation_id,
            "actor": actor,
            "action": "STATUS_TRANSITION",
            "entity_type": "INVESTIGATION",
            "entity_id": investigation_id,
            "details": {"from_status": current_status, "to_status": new_status, "reason": reason}
        })

        return updated_inv

    def update_details(
        self,
        investigation_id: str,
        updates: Dict[str, Any],
        actor: str = "SOC Analyst"
    ) -> Dict[str, Any]:
        """Updates editable investigation metadata (summary, verdict, severity, priority, notes)."""
        inv = self.db.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")

        # If severity or priority updated, validate
        if "severity" in updates:
            sev = updates["severity"].upper()
            if sev not in VALID_SEVERITIES:
                raise ValueError(f"Invalid severity '{sev}'. Allowed: {VALID_SEVERITIES}")
            updates["severity"] = sev
        if "priority" in updates:
            prio = updates["priority"].upper()
            if prio not in VALID_PRIORITIES:
                raise ValueError(f"Invalid priority '{prio}'. Allowed: {VALID_PRIORITIES}")
            updates["priority"] = prio

        res = self.db.update_investigation(investigation_id, updates)

        self.db.add_audit_log({
            "investigation_id": investigation_id,
            "actor": actor,
            "action": "DETAILS_UPDATED",
            "entity_type": "INVESTIGATION",
            "entity_id": investigation_id,
            "details": {k: v for k, v in updates.items() if k != "metadata"}
        })

        return res

    def associate_events(
        self,
        investigation_id: str,
        event_ids: List[str],
        associated_by: str = "SOC Analyst",
        reason: Optional[str] = None,
        relevance_score: float = 1.0
    ) -> int:
        """Associates events with an investigation without mutating the source events."""
        inv = self.db.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")

        count = self.db.associate_events(
            investigation_id=investigation_id,
            event_ids=event_ids,
            associated_by=associated_by,
            reason=reason,
            relevance_score=relevance_score
        )

        if count > 0:
            self.db.add_timeline_entry({
                "investigation_id": investigation_id,
                "entry_type": "EVENT_LINKED",
                "title": f"Linked {count} Security Event(s)",
                "description": reason or f"{count} event(s) linked to investigation by {associated_by}.",
                "actor": associated_by,
                "metadata": {"event_count": count, "event_ids": event_ids[:10]}
            })

            self.db.add_audit_log({
                "investigation_id": investigation_id,
                "actor": associated_by,
                "action": "EVENTS_ASSOCIATED",
                "entity_type": "EVENT_ASSOCIATION",
                "details": {"count": count, "reason": reason}
            })

        return count

    def disassociate_event(
        self,
        investigation_id: str,
        event_id: str,
        actor: str = "SOC Analyst",
        reason: str = ""
    ) -> bool:
        """Removes an event link without modifying the source event record."""
        success = self.db.disassociate_event(investigation_id, event_id)
        if success:
            self.db.add_timeline_entry({
                "investigation_id": investigation_id,
                "entry_type": "EVENT_UNLINKED",
                "title": f"Event Unlinked: {event_id}",
                "description": reason or f"Event {event_id} removed from investigation by {actor}.",
                "actor": actor
            })
            self.db.add_audit_log({
                "investigation_id": investigation_id,
                "actor": actor,
                "action": "EVENT_DISASSOCIATED",
                "entity_type": "EVENT_ASSOCIATION",
                "entity_id": event_id,
                "details": {"reason": reason}
            })
        return success

    def get_investigation_events(
        self,
        investigation_id: str,
        limit: int = 100,
        offset: int = 0
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Retrieves linked original immutable events."""
        return self.db.get_investigation_events(investigation_id, limit, offset)

    def delete_investigation(self, investigation_id: str, actor: str = "SOC Analyst") -> bool:
        """Deletes investigation and cascaded links."""
        return self.db.delete_investigation(investigation_id)
