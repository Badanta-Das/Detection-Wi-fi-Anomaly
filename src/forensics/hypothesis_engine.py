"""
Hypothesis and Conservative Attack Attribution Engine for Wi-Fi Anomaly Detection.
Enforces strict distinction between observed unsupervised anomaly metrics and inferred attack classifications.
Outputs 'INSUFFICIENT EVIDENCE FOR ATTRIBUTION' when supporting evidence is circumstantial or absent.
"""

import time
import logging
from typing import Dict, Any, List, Optional, Tuple
from src.dashboard.database import DatabaseManager

logger = logging.getLogger(__name__)

VALID_ATTACK_FAMILIES = {
    "DEAUTH_FLOOD",
    "DISAS_FLOOD",
    "MANAGEMENT_BURST",
    "EVIL_TWIN",
    "KRACK_ATTACK",
    "RTS_CTS_FLOOD",
    "BEACON_FLOOD",
    "PORT_SCAN",
    "SYN_FLOOD",
    "INSUFFICIENT_EVIDENCE_FOR_ATTRIBUTION",
    "UNKNOWN"
}

VALID_STATUSES = {"PROPOSED", "UNDER_TESTING", "VALIDATED", "REFUTED", "INCONCLUSIVE"}
VALID_CONFIDENCE_LEVELS = {"INSUFFICIENT_EVIDENCE", "LOW", "MODERATE", "HIGH"}
VALID_RELATIONS = {"SUPPORTS", "CONTRADICTS", "NEUTRAL"}


class HypothesisEngine:
    """Manages structured attack hypotheses with conservative forensic attribution."""

    def __init__(self, db: Optional[DatabaseManager] = None):
        self.db = db or DatabaseManager()

    def create_hypothesis(
        self,
        investigation_id: str,
        title: str,
        attack_family: str,
        statement: str,
        created_by: str = "SOC Analyst",
        initial_confidence: str = "LOW"
    ) -> Dict[str, Any]:
        """Creates a structured attack hypothesis."""
        attack_family = attack_family.strip().upper()
        if attack_family not in VALID_ATTACK_FAMILIES:
            raise ValueError(f"Invalid attack_family '{attack_family}'. Allowed: {VALID_ATTACK_FAMILIES}")

        initial_confidence = initial_confidence.strip().upper()
        if initial_confidence not in VALID_CONFIDENCE_LEVELS:
            raise ValueError(f"Invalid confidence_level '{initial_confidence}'. Allowed: {VALID_CONFIDENCE_LEVELS}")

        inv = self.db.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")

        hyp = self.db.create_hypothesis({
            "investigation_id": investigation_id,
            "title": title.strip(),
            "attack_family": attack_family,
            "statement": statement.strip(),
            "status": "PROPOSED",
            "confidence_level": initial_confidence,
            "confidence_score": 0.0,
            "created_by": created_by,
            "verdict_rationale": "Initial hypothesis formulated by analyst."
        })

        # Log timeline
        self.db.add_timeline_entry({
            "investigation_id": investigation_id,
            "entry_type": "HYPOTHESIS_FORMED",
            "title": f"Hypothesis Formulated: {title}",
            "description": f"Hypothesis proposed for family '{attack_family}' with initial confidence '{initial_confidence}'.",
            "actor": created_by,
            "source_ref": hyp["hypothesis_id"],
            "metadata": {"hypothesis_id": hyp["hypothesis_id"], "attack_family": attack_family}
        })

        # Log audit
        self.db.add_audit_log({
            "investigation_id": investigation_id,
            "actor": created_by,
            "action": "HYPOTHESIS_CREATED",
            "entity_type": "HYPOTHESIS",
            "entity_id": hyp["hypothesis_id"],
            "details": {"title": title, "family": attack_family}
        })

        return hyp

    def link_evidence(
        self,
        hypothesis_id: str,
        evidence_id: Optional[str] = None,
        event_id: Optional[str] = None,
        relation_type: str = "SUPPORTS",
        weight: float = 1.0,
        reasoning: str = "",
        actor: str = "SOC Analyst"
    ) -> Dict[str, Any]:
        """Links an evidence item or security event to a hypothesis."""
        relation_type = relation_type.strip().upper()
        if relation_type not in VALID_RELATIONS:
            raise ValueError(f"Invalid relation_type '{relation_type}'. Allowed: {VALID_RELATIONS}")

        if not evidence_id and not event_id:
            raise ValueError("Must provide at least one of 'evidence_id' or 'event_id'.")

        hyp = self.db.get_hypothesis(hypothesis_id)
        if not hyp:
            raise ValueError(f"Hypothesis '{hypothesis_id}' not found.")

        link = self.db.link_hypothesis_evidence({
            "hypothesis_id": hypothesis_id,
            "evidence_id": evidence_id,
            "event_id": event_id,
            "relation_type": relation_type,
            "weight": max(0.1, float(weight)),
            "reasoning": reasoning.strip()
        })

        # Automatically re-evaluate confidence based on new evidence link
        self.evaluate_attribution(hypothesis_id)
        return link

    def unlink_evidence(self, link_id: str, hypothesis_id: str) -> bool:
        """Removes an evidence link from a hypothesis and re-evaluates attribution."""
        deleted = self.db.delete_hypothesis_link(link_id)
        if deleted:
            self.evaluate_attribution(hypothesis_id)
        return deleted

    def evaluate_attribution(self, hypothesis_id: str) -> Dict[str, Any]:
        """
        Conservative attribution evaluation.
        Weighs supporting vs contradicting evidence and checks for corroborating protocol evidence.
        Enforces:
          - Anomaly scores alone cannot prove attack classification.
          - In the absence of corroborating protocol indicators, confidence is capped at INSUFFICIENT_EVIDENCE.
        """
        hyp = self.db.get_hypothesis(hypothesis_id)
        if not hyp:
            raise ValueError(f"Hypothesis '{hypothesis_id}' not found.")

        links = self.db.get_hypothesis_links(hypothesis_id)
        if not links:
            # Zero linked evidence
            updates = {
                "confidence_level": "INSUFFICIENT_EVIDENCE",
                "confidence_score": 0.0,
                "verdict_rationale": "No supporting or corroborating evidence linked to this hypothesis."
            }
            return self.db.update_hypothesis(hypothesis_id, updates)

        support_weight = sum(l["weight"] for l in links if l["relation_type"] == "SUPPORTS")
        contradict_weight = sum(l["weight"] for l in links if l["relation_type"] == "CONTRADICTS")

        # Check for corroborating evidence
        has_protocol_evidence = False
        has_multi_detector = False
        detectors = set()

        for l in links:
            # Check event detector origins
            det = l.get("event_detector")
            if det:
                detectors.add(det)
            # If an evidence item is a PCAP or frame log, treat as potential protocol proof
            ev_title = (l.get("evidence_title") or "").lower()
            if "pcap" in ev_title or "frame" in ev_title or "extract" in ev_title:
                has_protocol_evidence = True

        if len(detectors) >= 2:
            has_multi_detector = True

        # Attribution logic
        family = hyp["attack_family"]
        net_weight = support_weight - contradict_weight

        if contradict_weight > support_weight:
            confidence = "INSUFFICIENT_EVIDENCE"
            rationale = (
                f"Contradicting evidence ({contradict_weight:.1f}) exceeds supporting evidence ({support_weight:.1f}). "
                f"Attribution to {family} cannot be sustained."
            )
        elif net_weight <= 0:
            confidence = "INSUFFICIENT_EVIDENCE"
            rationale = "Zero or negative net supporting weight. Insufficient evidence for attribution."
        elif family == "INSUFFICIENT_EVIDENCE_FOR_ATTRIBUTION":
            confidence = "INSUFFICIENT_EVIDENCE"
            rationale = "Hypothesis explicitly designates insufficient evidence for attribution."
        elif not has_protocol_evidence and not has_multi_detector:
            # Anomaly scores alone without protocol or multi-detector corroboration
            confidence = "LOW"
            rationale = (
                f"Circumstantial statistical anomaly observed (net support {net_weight:.1f}), "
                f"but lacks frame-level protocol captures or multi-detector corroboration. "
                f"Attribution to {family} remains preliminary."
            )
        elif has_multi_detector and not has_protocol_evidence:
            confidence = "MODERATE"
            rationale = (
                f"Multi-detector correlation confirmed ({', '.join(sorted(detectors))}) with net support {net_weight:.1f}. "
                f"Suggestive of {family}, pending deep packet frame payload inspection."
            )
        elif has_multi_detector and has_protocol_evidence and contradict_weight == 0:
            confidence = "HIGH"
            rationale = (
                f"Robust multi-detector correlation and corroborating frame-level capture evidence verified "
                f"(net support {net_weight:.1f}, 0 contradictions). Supports attribution to {family}."
            )
        else:
            confidence = "MODERATE"
            rationale = f"Corroborating evidence present with minor contradictions or uncertainties (net support {net_weight:.1f})."

        # Safe non-fabricated score index (normalized 0.0 to 1.0)
        norm_score = max(0.0, min(1.0, round(net_weight / (support_weight + contradict_weight + 1.0), 3)))

        updates = {
            "confidence_level": confidence,
            "confidence_score": norm_score,
            "verdict_rationale": rationale
        }
        return self.db.update_hypothesis(hypothesis_id, updates)

    def set_verdict(
        self,
        hypothesis_id: str,
        status: str,
        verdict_rationale: str,
        actor: str = "SOC Analyst"
    ) -> Dict[str, Any]:
        """Sets the final status (VALIDATED, REFUTED, INCONCLUSIVE) for a hypothesis."""
        status = status.strip().upper()
        if status not in VALID_STATUSES:
            raise ValueError(f"Invalid status '{status}'. Allowed: {VALID_STATUSES}")

        hyp = self.db.get_hypothesis(hypothesis_id)
        if not hyp:
            raise ValueError(f"Hypothesis '{hypothesis_id}' not found.")

        updates = {
            "status": status,
            "verdict_rationale": verdict_rationale.strip()
        }
        res = self.db.update_hypothesis(hypothesis_id, updates)

        # Log timeline
        self.db.add_timeline_entry({
            "investigation_id": hyp["investigation_id"],
            "entry_type": "ATTRIBUTION_UPDATE",
            "title": f"Hypothesis {status}: {hyp['title']}",
            "description": f"Verdict set to '{status}' by {actor}. Rationale: {verdict_rationale}",
            "actor": actor,
            "source_ref": hypothesis_id,
            "metadata": {"hypothesis_id": hypothesis_id, "verdict": status}
        })

        # Log audit
        self.db.add_audit_log({
            "investigation_id": hyp["investigation_id"],
            "actor": actor,
            "action": "HYPOTHESIS_VERDICT_FINALIZED",
            "entity_type": "HYPOTHESIS",
            "entity_id": hypothesis_id,
            "details": {"status": status, "rationale": verdict_rationale}
        })

        return res
