#!/usr/bin/env python3
"""
CLI Tool for Operational Alert Management in Wi-Fi Network Anomaly Detection SOC Platform.
Provides operators with bounded, atomic, idempotent backfill capability, status audits,
and alert lifecycle inspection.

Usage:
    python scripts/manage_alerts.py status
    python scripts/manage_alerts.py backfill [--limit 500]
    python scripts/manage_alerts.py list [--limit 20] [--status NEW] [--severity CRITICAL]
    python scripts/manage_alerts.py assign --alert-id ALT-XXX --assignee "Analyst Alice"
    python scripts/manage_alerts.py severity --alert-id ALT-XXX --severity HIGH --reason "Corroborated by external capture"
"""

import sys
import os
import argparse
import json
import logging

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.dashboard.database import DatabaseManager
from src.alerts.alert_manager import AlertManager

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("manage_alerts")


def cmd_status(alert_mgr: AlertManager, args: argparse.Namespace) -> int:
    """Displays operational alerts overview and KPIs."""
    overview = alert_mgr.get_overview()
    print("=" * 60)
    print("WI-FI SOC PLATFORM — OPERATIONAL ALERTS OVERVIEW")
    print("=" * 60)
    print(f"Total Alerts Ingested:   {overview.get('total_alerts', 0)}")
    print(f"Unassigned Alerts:       {overview.get('unassigned_count', 0)}")
    print("-" * 60)
    print("LIFECYCLE STATUS BREAKDOWN:")
    print(f"  NEW:                   {overview.get('new_count', 0)}")
    print(f"  ACKNOWLEDGED:          {overview.get('acknowledged_count', 0)}")
    print(f"  INVESTIGATING:         {overview.get('investigating_count', 0)}")
    print(f"  RESOLVED:              {overview.get('resolved_count', 0)}")
    print(f"  DISMISSED:             {overview.get('dismissed_count', 0)}")
    print("-" * 60)
    print("SEVERITY DISTRIBUTION:")
    print(f"  CRITICAL:              {overview.get('critical_count', 0)}")
    print(f"  HIGH:                  {overview.get('high_count', 0)}")
    print(f"  MEDIUM:                {overview.get('medium_count', 0)}")
    print(f"  LOW:                   {overview.get('low_count', 0)}")
    print(f"  INFORMATIONAL:         {overview.get('informational_count', 0)}")
    print("=" * 60)
    return 0


def cmd_backfill(alert_mgr: AlertManager, args: argparse.Namespace) -> int:
    """Executes bounded, atomic, idempotent backfill of eligible production alerts."""
    limit = min(max(1, args.limit), 500)
    print("=" * 60)
    print("OPERATIONAL ALERT BACKFILL")
    print("=" * 60)
    print(f"Backfill limit:           {limit} records (maximum bounded to 500)")
    print(f"Eligibility criteria:     decision = 'ATTACK_ALERT' AND is_suppressed = 0")
    print(f"Exclusions:               NORMAL, VICTIM_DEGRADED, UNCERTAIN, suppressed")
    print("-" * 60)
    
    count = alert_mgr.backfill(limit=limit)
    print(f"[SUCCESS] Successfully backfilled {count} new eligible alerts.")
    
    overview = alert_mgr.get_overview()
    print(f"Total active alerts now:  {overview.get('total_alerts', 0)}")
    print("=" * 60)
    return 0


def cmd_list(alert_mgr: AlertManager, args: argparse.Namespace) -> int:
    """Lists operational alerts with applied filters."""
    alerts, total = alert_mgr.list_alerts(
        status=args.status,
        severity=args.severity,
        assigned_to=args.assigned_to,
        search=args.search,
        limit=args.limit,
        offset=args.offset
    )

    print("=" * 100)
    print(f"ALERTS LISTING (Showing {len(alerts)} of {total} total alerts)")
    print("=" * 100)
    print(f"{'ALERT ID':<22} {'SEVERITY':<14} {'STATUS':<14} {'ASSIGNED TO':<18} {'SCORE':<10} {'NOTES'}")
    print("-" * 100)
    for a in alerts:
        aid = a.get("alert_id", "")
        sev = a.get("severity", "")
        st = a.get("status", "")
        assignee = a.get("assigned_to") or "UNASSIGNED"
        score = f"{a.get('anomaly_score', 0.0):.4f}"
        notes_count = a.get("notes_count", 0)
        print(f"{aid:<22} {sev:<14} {st:<14} {assignee:<18} {score:<10} {notes_count}")
    print("=" * 100)
    return 0


def cmd_assign(alert_mgr: AlertManager, args: argparse.Namespace) -> int:
    """Assigns an alert to a registered analyst."""
    try:
        updated = alert_mgr.assign_alert(
            alert_id=args.alert_id,
            assignee=args.assignee,
            assigned_by=args.analyst,
            notes=args.notes
        )
        if not updated:
            print(f"[ERROR] Alert '{args.alert_id}' not found.")
            return 1
        print(f"[SUCCESS] Alert '{args.alert_id}' assigned to '{args.assignee}'.")
        return 0
    except ValueError as e:
        print(f"[ERROR] Assignment failed: {e}")
        return 1


def cmd_severity(alert_mgr: AlertManager, args: argparse.Namespace) -> int:
    """Manually overrides alert severity with mandatory reason."""
    try:
        updated = alert_mgr.override_severity(
            alert_id=args.alert_id,
            new_severity=args.severity,
            changed_by=args.analyst,
            reason=args.reason
        )
        if not updated:
            print(f"[ERROR] Alert '{args.alert_id}' not found.")
            return 1
        print(f"[SUCCESS] Alert '{args.alert_id}' severity overridden to '{args.severity}'.")
        return 0
    except ValueError as e:
        print(f"[ERROR] Severity override failed: {e}")
        return 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Wi-Fi SOC Platform Alert Management Operator CLI",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # status
    p_status = subparsers.add_parser("status", help="Display overview KPI metrics")

    # backfill
    p_backfill = subparsers.add_parser("backfill", help="Idempotently backfill unmanaged eligible alerts")
    p_backfill.add_argument("--limit", type=int, default=500, help="Maximum events to backfill (capped at 500)")

    # list
    p_list = subparsers.add_parser("list", help="List alerts with filters")
    p_list.add_argument("--limit", type=int, default=20, help="Number of records to return")
    p_list.add_argument("--offset", type=int, default=0, help="Pagination offset")
    p_list.add_argument("--status", type=str, default=None, help="Filter by status")
    p_list.add_argument("--severity", type=str, default=None, help="Filter by severity")
    p_list.add_argument("--assigned-to", type=str, default=None, help="Filter by assigned analyst or UNASSIGNED")
    p_list.add_argument("--search", type=str, default=None, help="Search term across identifiers and explanations")

    # assign
    p_assign = subparsers.add_parser("assign", help="Assign an alert to an analyst")
    p_assign.add_argument("--alert-id", type=str, required=True, help="Alert identifier")
    p_assign.add_argument("--assignee", type=str, default=None, help="Analyst name (or omit to unassign)")
    p_assign.add_argument("--analyst", type=str, default="SOC Analyst", help="Operator executing assignment")
    p_assign.add_argument("--notes", type=str, default="", help="Assignment notes")

    # severity
    p_sev = subparsers.add_parser("severity", help="Manually override alert severity")
    p_sev.add_argument("--alert-id", type=str, required=True, help="Alert identifier")
    p_sev.add_argument("--severity", type=str, required=True, help="New severity level")
    p_sev.add_argument("--reason", type=str, required=True, help="Mandatory non-empty justification reason")
    p_sev.add_argument("--analyst", type=str, default="SOC Analyst", help="Operator executing override")

    args = parser.parse_args()

    db_mgr = DatabaseManager()
    alert_mgr = AlertManager(db_mgr)

    if args.command == "status":
        return cmd_status(alert_mgr, args)
    elif args.command == "backfill":
        return cmd_backfill(alert_mgr, args)
    elif args.command == "list":
        return cmd_list(alert_mgr, args)
    elif args.command == "assign":
        return cmd_assign(alert_mgr, args)
    elif args.command == "severity":
        return cmd_severity(alert_mgr, args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())
