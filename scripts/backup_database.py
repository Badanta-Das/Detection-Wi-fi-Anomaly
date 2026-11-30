"""
scripts/backup_database.py

SQLite Database Administration & Recovery Utility
Wi-Fi Network Anomaly Detection System — SOC Platform (Phase 5.7)

Commands:
  --backup [dest]  : Perform atomic online backup using SQLite backup API.
  --restore <path> : Verify and restore database from backup file.
  --check          : Run PRAGMA integrity_check and PRAGMA foreign_key_check.
"""

import sys
import os
import time
import argparse
from pathlib import Path

# Ensure project root is in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.config import config
from src.dashboard.database import DatabaseManager


def main():
    parser = argparse.ArgumentParser(description="Database Backup, Restore, and Integrity Utility")
    parser.add_argument("--backup", nargs="?", const="default", help="Destination path for backup file")
    parser.add_argument("--restore", help="Source backup file to restore into database")
    parser.add_argument("--check", action="store_true", help="Perform integrity check on database")
    args = parser.parse_args()

    db = DatabaseManager(db_path=str(config.database.db_path))

    if args.check or (not args.backup and not args.restore):
        print(f"[*] Running SQLite Integrity Check on: {config.database.db_path}")
        result = db.check_integrity()
        print(f"    Integrity Status:     {result['status']}")
        print(f"    Page Integrity:       {result['integrity_check']}")
        print(f"    Foreign Key Violations: {result['foreign_key_violations']}")
        if result['status'] != 'PASS':
            sys.exit(1)

    if args.backup:
        if args.backup == "default":
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            dest = config.paths.backups_dir / f"dashboard_backup_{timestamp}.db"
        else:
            dest = Path(args.backup)

        print(f"[*] Performing atomic online backup to: {dest}")
        db.backup_database(str(dest))
        size = os.path.getsize(str(dest))
        print(f"[✓] Backup completed successfully ({size:,} bytes).")

    if args.restore:
        src = Path(args.restore)
        print(f"[*] Restoring database from verified backup: {src}")
        db.restore_database(str(src))
        print("[✓] Database restore completed successfully.")


if __name__ == "__main__":
    main()
