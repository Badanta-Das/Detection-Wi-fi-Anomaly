"""
Event Correlation Engine for Wi-Fi Anomaly Detection SOC Dashboard.
Supports temporal, transmitter/entity, multi-detector, and suppression-aware correlation
without ever mutating original event records.
"""

import time
import logging
from typing import Dict, Any, List, Optional, Tuple
from collections import defaultdict
from src.dashboard.database import DatabaseManager

logger = logging.getLogger(__name__)


class CorrelationEngine:
    """Multi-dimensional event correlation engine."""

    def __init__(self, db: Optional[DatabaseManager] = None):
        self.db = db or DatabaseManager()

    def correlate_events(
        self,
        time_window_sec: float = 60.0,
        transmitter: Optional[str] = None,
        session_id: Optional[str] = None,
        source: Optional[str] = None,
        min_score: Optional[float] = None,
        include_suppressed: bool = True,
        max_events: int = 1000
    ) -> List[Dict[str, Any]]:
        """
        Executes multi-dimensional correlation across security events.
        Groups events into coherent incident clusters based on entity and temporal proximity.
        """
        # Fetch candidate events matching filters
        raw_events, _ = self.db.query_events(
            session_id=session_id,
            source=source,
            min_score=min_score,
            limit=max_events,
            offset=0
        )

        if not raw_events:
            return []

        # Filter by transmitter if specified
        if transmitter:
            tx_clean = transmitter.strip().lower()
            raw_events = [
                e for e in raw_events
                if (e.get("transmitter") or "").strip().lower() == tx_clean or
                   (e.get("evidence", {}).get("transmitter") or "").strip().lower() == tx_clean
            ]

        # Filter suppressed if requested
        if not include_suppressed:
            raw_events = [e for e in raw_events if not e.get("is_suppressed")]

        if not raw_events:
            return []

        # Sort chronologically
        events_sorted = sorted(raw_events, key=lambda x: x["timestamp"])

        # Group by Entity (transmitter, src_ip, or session fallback)
        entity_groups = defaultdict(list)
        for ev in events_sorted:
            entity = (
                ev.get("transmitter") or
                ev.get("evidence", {}).get("transmitter") or
                ev.get("src_ip") or
                ev.get("capture_metadata", {}).get("src_ip") or
                ev.get("session_id") or
                "GLOBAL_NETWORK"
            )
            entity_groups[entity].append(ev)

        # Sub-cluster by temporal sliding window
        clusters = []
        cluster_counter = 1

        for entity, ev_list in entity_groups.items():
            current_cluster: List[Dict[str, Any]] = []
            cluster_start_ts = 0.0
            last_ts = 0.0

            for ev in ev_list:
                ts = ev["timestamp"]
                if not current_cluster:
                    current_cluster = [ev]
                    cluster_start_ts = ts
                    last_ts = ts
                else:
                    if (ts - last_ts) <= time_window_sec:
                        current_cluster.append(ev)
                        last_ts = ts
                    else:
                        # Finalize previous cluster
                        c_dict = self._build_cluster_summary(
                            cluster_id=f"CORR-{int(cluster_start_ts)}-{cluster_counter:04d}",
                            entity=entity,
                            events=current_cluster
                        )
                        clusters.append(c_dict)
                        cluster_counter += 1

                        # Start new cluster
                        current_cluster = [ev]
                        cluster_start_ts = ts
                        last_ts = ts

            if current_cluster:
                c_dict = self._build_cluster_summary(
                    cluster_id=f"CORR-{int(cluster_start_ts)}-{cluster_counter:04d}",
                    entity=entity,
                    events=current_cluster
                )
                clusters.append(c_dict)
                cluster_counter += 1

        # Sort clusters by event count / density descending
        clusters.sort(key=lambda c: (c["severity_rank"], c["event_count"]), reverse=True)
        return clusters

    def _build_cluster_summary(
        self,
        cluster_id: str,
        entity: str,
        events: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Summarizes an incident cluster with multi-detector and suppression metrics."""
        timestamps = [e["timestamp"] for e in events]
        start_ts = min(timestamps)
        end_ts = max(timestamps)
        duration_sec = round(end_ts - start_ts, 3)

        detectors = set()
        severities = defaultdict(int)
        decisions = defaultdict(int)
        sources = set()
        suppressed_count = 0
        max_score = -999.0

        for e in events:
            detectors.add(e.get("detector_name", "UNKNOWN"))
            severities[e.get("severity", "MEDIUM")] += 1
            decisions[e.get("decision", "ALERT")] += 1
            sources.add(e.get("capture_source", "UNKNOWN"))
            if e.get("is_suppressed"):
                suppressed_count += 1
            score = float(e.get("anomaly_score", 0.0))
            if score > max_score:
                max_score = score

        # Determine recommended severity
        if severities.get("CRITICAL", 0) > 0:
            rec_severity = "CRITICAL"
            sev_rank = 4
        elif severities.get("HIGH", 0) > 0:
            rec_severity = "HIGH"
            sev_rank = 3
        elif severities.get("MEDIUM", 0) > 0:
            rec_severity = "MEDIUM"
            sev_rank = 2
        else:
            rec_severity = "LOW"
            sev_rank = 1

        # Heuristic recommended title
        detector_str = ", ".join(sorted(detectors))
        rec_title = f"Anomaly Burst on {entity} ({len(events)} events, {detector_str})"

        return {
            "cluster_id": cluster_id,
            "entity": entity,
            "event_count": len(events),
            "event_ids": [e["event_id"] for e in events],
            "time_window": {
                "start": start_ts,
                "end": end_ts,
                "duration_sec": duration_sec
            },
            "detectors_involved": sorted(detectors),
            "sources_involved": sorted(sources),
            "severity_distribution": dict(severities),
            "decision_distribution": dict(decisions),
            "suppressed_count": suppressed_count,
            "max_anomaly_score": round(max_score, 6) if max_score != -999.0 else 0.0,
            "recommended_severity": rec_severity,
            "recommended_title": rec_title,
            "severity_rank": sev_rank
        }
