"""
SQLite Database Layer for Unified Wi-Fi Anomaly Detection System.
Provides persistent relational storage for monitoring sessions, dataset laboratory uploads,
model evaluation benchmarks, indexed investigation events, and application settings.

Enforces:
  - SQLite WAL (Write-Ahead Logging) mode for concurrent reader/writer stability.
  - Zero application payload retention (only header/flow/anomaly metadata stored).
  - Explicit foreign keys and index structures for sub-millisecond querying.
"""

import os
import json
import sqlite3
import time
import uuid
import logging
from typing import Dict, Any, List, Optional, Tuple
from contextlib import contextmanager

logger = logging.getLogger(__name__)

DEFAULT_DB_PATH = "reports/phase5/dashboard.db"


class DatabaseManager:
    """Thread-safe SQLite connection and transaction manager."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._ingestion_stats = {
            "inserted": 0,
            "duplicate_identical": 0,
            "duplicate_conflicting": 0
        }
        self.last_ingestion_summary: Dict[str, Any] = {}
        self.init_db()

    def get_ingestion_stats(self) -> Dict[str, int]:
        """Returns current event ingestion telemetry counters."""
        return dict(self._ingestion_stats)

    def reset_ingestion_stats(self) -> None:
        """Resets event ingestion telemetry counters."""
        self._ingestion_stats = {
            "inserted": 0,
            "duplicate_identical": 0,
            "duplicate_conflicting": 0
        }
        self.last_ingestion_summary = {}

    @contextmanager
    def get_connection(self):
        """Yields a SQLite connection with WAL mode and row factory configured."""
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=15000;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def check_integrity(self) -> Dict[str, Any]:
        """Performs SQLite integrity and foreign key checks."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("PRAGMA integrity_check;")
            integrity_rows = [row[0] for row in cursor.fetchall()]
            is_intact = len(integrity_rows) == 1 and str(integrity_rows[0]).lower() == "ok"

            cursor.execute("PRAGMA foreign_key_check;")
            fk_violations = cursor.fetchall()
            fk_ok = len(fk_violations) == 0

            return {
                "integrity_check": "ok" if is_intact else integrity_rows,
                "is_intact": is_intact,
                "foreign_key_violations": len(fk_violations),
                "foreign_keys_ok": fk_ok,
                "status": "PASS" if (is_intact and fk_ok) else "FAIL"
            }

    def backup_database(self, backup_path: str) -> str:
        """Online atomic backup using SQLite backup API."""
        os.makedirs(os.path.dirname(os.path.abspath(backup_path)), exist_ok=True)
        src_conn = sqlite3.connect(self.db_path, timeout=30.0)
        dest_conn = sqlite3.connect(backup_path)
        try:
            src_conn.backup(dest_conn)
            logger.info("Database backup created successfully at: %s", backup_path)
            return backup_path
        finally:
            dest_conn.close()
            src_conn.close()

    def restore_database(self, backup_path: str) -> None:
        """Restores database from verified backup file."""
        if not os.path.isfile(backup_path):
            raise FileNotFoundError(f"Backup file not found at: {backup_path}")
        
        test_conn = sqlite3.connect(backup_path)
        try:
            cursor = test_conn.cursor()
            cursor.execute("PRAGMA integrity_check;")
            res = cursor.fetchall()
            if not res or str(res[0][0]).lower() != "ok":
                raise ValueError(f"Corrupt backup file cannot be restored: {res}")
        except sqlite3.DatabaseError as e:
            raise ValueError(f"Corrupt or invalid backup file: {e}") from e
        finally:
            test_conn.close()

        src_conn = sqlite3.connect(backup_path)
        dest_conn = sqlite3.connect(self.db_path, timeout=30.0)
        try:
            src_conn.backup(dest_conn)
            logger.info("Database successfully restored from: %s", backup_path)
        finally:
            dest_conn.close()
            src_conn.close()

    def init_db(self) -> None:
        """Initializes tables and indexes if they do not exist."""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            # 1. Sessions table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                start_time REAL NOT NULL,
                stop_time REAL,
                mode TEXT NOT NULL,
                status TEXT NOT NULL,
                packet_count INTEGER DEFAULT 0,
                processed_count INTEGER DEFAULT 0,
                dropped_count INTEGER DEFAULT 0,
                anomaly_count INTEGER DEFAULT 0,
                alert_count INTEGER DEFAULT 0,
                adapter_name TEXT,
                source_file TEXT,
                metadata_json TEXT
            );
            """)

            # 2. Datasets table (Dataset Laboratory)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS datasets (
                dataset_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                stored_path TEXT NOT NULL,
                file_type TEXT NOT NULL,
                file_size_bytes INTEGER NOT NULL,
                row_or_packet_count INTEGER DEFAULT 0,
                upload_timestamp REAL NOT NULL,
                is_compatible INTEGER DEFAULT 0,
                schema_type TEXT,
                has_labels INTEGER DEFAULT 0,
                label_column TEXT,
                label_distribution_json TEXT,
                validation_report_json TEXT
            );
            """)

            # 3. Model Evaluations table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS evaluations (
                evaluation_id TEXT PRIMARY KEY,
                dataset_id TEXT NOT NULL,
                model_name TEXT NOT NULL,
                model_version TEXT NOT NULL,
                threshold REAL NOT NULL,
                evaluated_at REAL NOT NULL,
                has_ground_truth INTEGER NOT NULL,
                total_records INTEGER NOT NULL,
                anomaly_count INTEGER NOT NULL,
                anomaly_pct REAL NOT NULL,
                accuracy REAL,
                precision REAL,
                recall REAL,
                f1_score REAL,
                fpr REAL,
                specificity REAL,
                roc_auc REAL,
                pr_auc REAL,
                confusion_matrix_json TEXT,
                per_attack_metrics_json TEXT,
                score_stats_json TEXT,
                feature_drift_json TEXT,
                notes TEXT,
                FOREIGN KEY (dataset_id) REFERENCES datasets(dataset_id) ON DELETE CASCADE
            );
            """)

            # 4. Investigation Security Events table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS investigation_events (
                event_id TEXT PRIMARY KEY,
                session_id TEXT,
                timestamp REAL NOT NULL,
                capture_source TEXT NOT NULL,
                detector_name TEXT NOT NULL,
                anomaly_score REAL NOT NULL,
                decision TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence REAL NOT NULL,
                forensic_reason TEXT NOT NULL,
                transmitter TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                dst_port INTEGER,
                protocol TEXT,
                evidence_json TEXT,
                metadata_json TEXT,
                is_suppressed INTEGER DEFAULT 0
            );
            """)

            # 5. Application Settings table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS system_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at REAL NOT NULL
            );
            """)

            # Create Indexes for fast querying
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_start ON sessions(start_time DESC);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_datasets_time ON datasets(upload_timestamp DESC);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_evals_dataset ON evaluations(dataset_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_evals_time ON evaluations(evaluated_at DESC);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_time ON investigation_events(timestamp DESC);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_session ON investigation_events(session_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_source ON investigation_events(capture_source);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON investigation_events(severity);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_decision ON investigation_events(decision);")

            # Seed default system settings if not present
            default_settings = [
                ("theme", "dark_soc"),
                ("level_a_threshold", "-0.089914"),
                ("level_b_threshold", "-0.112306"),
                ("host_detector_threshold", "-0.100000"),
                ("max_upload_size_mb", "100"),
                ("auto_refresh_sec", "1.0"),
                ("active_interface", "Wi-Fi"),
                ("registered_analysts", json.dumps(["SOC Analyst", "Analyst Alice", "Analyst Bob", "Tier 2 Lead", "Forensic Specialist"])),
            ]
            now = time.time()
            for key, val in default_settings:
                cursor.execute(
                    "INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES (?, ?, ?);",
                    (key, val, now)
                )

            # 6. Apply schema migrations if needed
            self._migrate_db(conn)

    def _migrate_db(self, conn: sqlite3.Connection) -> None:
        """Non-destructively migrates existing SQLite tables to support Phase 5.4 provenance."""
        cursor = conn.cursor()
        # datasets table migrations
        cursor.execute("PRAGMA table_info(datasets);")
        existing_dataset_cols = {row["name"] for row in cursor.fetchall()}
        dataset_additions = [
            ("sha256_hash", "TEXT"),
            ("linktype", "INTEGER"),
            ("encapsulation_type", "TEXT"),
            ("metadata_json", "TEXT")
        ]
        for col, col_type in dataset_additions:
            if col not in existing_dataset_cols:
                cursor.execute(f"ALTER TABLE datasets ADD COLUMN {col} {col_type};")

        # evaluations table migrations
        cursor.execute("PRAGMA table_info(evaluations);")
        existing_eval_cols = {row["name"] for row in cursor.fetchall()}
        eval_additions = [
            ("model_hash", "TEXT"),
            ("preprocessor_hash", "TEXT"),
            ("started_at", "REAL"),
            ("completed_at", "REAL"),
            ("status", "TEXT DEFAULT 'COMPLETED'"),
            ("error_message", "TEXT"),
            ("fnr", "REAL"),
            ("balanced_accuracy", "REAL"),
            ("mcc", "REAL"),
            ("pipeline_type", "TEXT DEFAULT 'LEVEL_A'"),
            ("arbitration_metrics_json", "TEXT"),
            ("roc_curve_json", "TEXT"),
            ("pr_curve_json", "TEXT"),
            ("threshold_analysis_json", "TEXT"),
            ("operational_metrics_json", "TEXT"),
            ("dataset_hash", "TEXT"),
            ("positive_class", "TEXT DEFAULT 'ATTACK'")
        ]
        for col, col_type in eval_additions:
            if col not in existing_eval_cols:
                cursor.execute(f"ALTER TABLE evaluations ADD COLUMN {col} {col_type};")

        # Phase 5.6: Forensic Investigation Relational Tables
        self._create_phase5_6_tables(cursor)

        # Phase 5.8.4: Isolated Shadow Evaluation Tables
        self._create_shadow_evaluation_tables(cursor)

        # Phase 5.9.1: Advanced Alert Management Tables
        self._create_phase5_9_1_tables(cursor)

    def _create_phase5_6_tables(self, cursor: sqlite3.Cursor) -> None:
        """Non-destructively initializes Phase 5.6 Security Investigation and Forensic tables."""
        # 1. Investigations Table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS investigations (
            investigation_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            description TEXT,
            status TEXT NOT NULL DEFAULT 'OPEN',
            severity TEXT NOT NULL DEFAULT 'MEDIUM',
            priority TEXT NOT NULL DEFAULT 'MEDIUM',
            lead_analyst TEXT NOT NULL DEFAULT 'SOC Analyst',
            assigned_team TEXT DEFAULT 'SOC Tier 2',
            tags_json TEXT DEFAULT '[]',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            closed_at REAL,
            summary TEXT,
            conclusion_verdict TEXT,
            recommendations_json TEXT DEFAULT '[]',
            metadata_json TEXT DEFAULT '{}'
        );
        """)

        # 2. Investigation Event Associations Table (Non-destructive event preservation)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS investigation_event_associations (
            association_id TEXT PRIMARY KEY,
            investigation_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            associated_at REAL NOT NULL,
            associated_by TEXT NOT NULL DEFAULT 'analyst',
            association_reason TEXT,
            relevance_score REAL DEFAULT 1.0,
            FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
            FOREIGN KEY (event_id) REFERENCES investigation_events(event_id) ON DELETE CASCADE,
            UNIQUE(investigation_id, event_id)
        );
        """)

        # 3. Investigation Timeline Table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS investigation_timeline (
            entry_id TEXT PRIMARY KEY,
            investigation_id TEXT NOT NULL,
            timestamp REAL NOT NULL,
            entry_type TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            actor TEXT NOT NULL DEFAULT 'system',
            source_ref TEXT,
            metadata_json TEXT DEFAULT '{}',
            FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
        );
        """)

        # 4. Evidence Items Table (Cryptographic integrity & metadata)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS evidence_items (
            evidence_id TEXT PRIMARY KEY,
            investigation_id TEXT NOT NULL,
            evidence_type TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            source_filename TEXT,
            storage_path TEXT NOT NULL,
            file_size_bytes INTEGER NOT NULL,
            sha256_hash TEXT NOT NULL,
            uploaded_at REAL NOT NULL,
            uploaded_by TEXT NOT NULL DEFAULT 'analyst',
            is_verified INTEGER DEFAULT 1,
            last_verified_at REAL,
            metadata_json TEXT DEFAULT '{}',
            FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
        );
        """)

        # 5. Evidence Versions Table (Immutable historical file tracking)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS evidence_versions (
            version_id TEXT PRIMARY KEY,
            evidence_id TEXT NOT NULL,
            version_number INTEGER NOT NULL,
            storage_path TEXT NOT NULL,
            file_size_bytes INTEGER NOT NULL,
            sha256_hash TEXT NOT NULL,
            created_at REAL NOT NULL,
            created_by TEXT NOT NULL DEFAULT 'analyst',
            change_summary TEXT,
            FOREIGN KEY (evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE,
            UNIQUE(evidence_id, version_number)
        );
        """)

        # 6. Chain of Custody Table (Append-only audit ledger)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS chain_of_custody (
            custody_id TEXT PRIMARY KEY,
            evidence_id TEXT NOT NULL,
            timestamp REAL NOT NULL,
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            sha256_snapshot TEXT NOT NULL,
            verification_status TEXT NOT NULL,
            notes TEXT,
            FOREIGN KEY (evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE
        );
        """)

        # 7. Investigation Hypotheses Table (Conservative attack attribution)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS investigation_hypotheses (
            hypothesis_id TEXT PRIMARY KEY,
            investigation_id TEXT NOT NULL,
            title TEXT NOT NULL,
            attack_family TEXT NOT NULL,
            statement TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PROPOSED',
            confidence_level TEXT NOT NULL DEFAULT 'LOW',
            confidence_score REAL DEFAULT 0.0,
            created_at REAL NOT NULL,
            created_by TEXT NOT NULL DEFAULT 'analyst',
            updated_at REAL NOT NULL,
            verdict_rationale TEXT,
            FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
        );
        """)

        # 8. Hypothesis Evidence Links Table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS hypothesis_evidence_links (
            link_id TEXT PRIMARY KEY,
            hypothesis_id TEXT NOT NULL,
            evidence_id TEXT,
            event_id TEXT,
            relation_type TEXT NOT NULL,
            weight REAL DEFAULT 1.0,
            reasoning TEXT,
            FOREIGN KEY (hypothesis_id) REFERENCES investigation_hypotheses(hypothesis_id) ON DELETE CASCADE,
            FOREIGN KEY (evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE,
            FOREIGN KEY (event_id) REFERENCES investigation_events(event_id) ON DELETE CASCADE
        );
        """)

        # 9. Analyst Notes Table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS analyst_notes (
            note_id TEXT PRIMARY KEY,
            investigation_id TEXT NOT NULL,
            author TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            is_pinned INTEGER DEFAULT 0,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
        );
        """)

        # 10. Analyst Note Versions Table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS analyst_note_versions (
            version_id TEXT PRIMARY KEY,
            note_id TEXT NOT NULL,
            version_number INTEGER NOT NULL,
            content TEXT NOT NULL,
            edited_at REAL NOT NULL,
            edited_by TEXT NOT NULL,
            FOREIGN KEY (note_id) REFERENCES analyst_notes(note_id) ON DELETE CASCADE,
            UNIQUE(note_id, version_number)
        );
        """)

        # 11. Investigation Audit Log Table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS investigation_audit_log (
            log_id TEXT PRIMARY KEY,
            investigation_id TEXT NOT NULL,
            timestamp REAL NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id TEXT,
            details_json TEXT DEFAULT '{}',
            FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
        );
        """)

        # 12. Forensic Reports Table (JSON and CSV immutable snapshots)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS forensic_reports (
            report_id TEXT PRIMARY KEY,
            investigation_id TEXT NOT NULL,
            title TEXT NOT NULL,
            report_type TEXT NOT NULL DEFAULT 'EXECUTIVE_SUMMARY',
            generated_at REAL NOT NULL,
            generated_by TEXT NOT NULL DEFAULT 'analyst',
            file_format TEXT NOT NULL DEFAULT 'JSON',
            file_path TEXT NOT NULL,
            file_size_bytes INTEGER NOT NULL,
            sha256_hash TEXT NOT NULL,
            snapshot_data_json TEXT NOT NULL,
            metadata_json TEXT DEFAULT '{}',
            FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
        );
        """)

        # Phase 5.6 Indexes
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_inv_status ON investigations(status);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_inv_created ON investigations(created_at DESC);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_inv_severity ON investigations(severity);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_inv_assoc_inv ON investigation_event_associations(investigation_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_inv_assoc_event ON investigation_event_associations(event_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_inv_timeline_time ON investigation_timeline(investigation_id, timestamp ASC);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_evidence_inv ON evidence_items(investigation_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_evidence_hash ON evidence_items(sha256_hash);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_custody_evidence ON chain_of_custody(evidence_id, timestamp ASC);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_hypotheses_inv ON investigation_hypotheses(investigation_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_notes_inv ON analyst_notes(investigation_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_inv ON investigation_audit_log(investigation_id, timestamp ASC);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_reports_inv ON forensic_reports(investigation_id);")

    def _create_shadow_evaluation_tables(self, cursor: sqlite3.Cursor) -> None:
        """Non-destructively initializes Phase 5.8.4 Shadow Evaluation table."""
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS shadow_evaluations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT,
            capture_source TEXT DEFAULT 'live',
            timestamp REAL NOT NULL,
            packet_id INTEGER,
            prod_score REAL NOT NULL,
            prod_is_anomaly INTEGER NOT NULL,
            prod_threshold REAL NOT NULL,
            prod_channel_disrupted INTEGER DEFAULT 0,
            prod_channel_state TEXT DEFAULT 'NORMAL',
            prod_arbitration_decision TEXT DEFAULT 'NORMAL',
            prod_is_alert INTEGER DEFAULT 0,
            prod_model_version TEXT DEFAULT '1.0-Phase3.2',
            prod_model_hash TEXT,
            exp04_score REAL NOT NULL,
            exp04_is_anomaly INTEGER NOT NULL,
            exp04_threshold REAL NOT NULL,
            exp04_model_version TEXT DEFAULT '1.0-EXP04-Ablated-36feat',
            exp04_model_hash TEXT,
            exp04_schema_version TEXT DEFAULT '1.0-EXP04-36FEAT',
            is_divergent INTEGER NOT NULL,
            divergence_type TEXT DEFAULT 'AGREEMENT',
            score_delta REAL DEFAULT 0.0,
            created_at REAL NOT NULL
        );
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_shadow_session ON shadow_evaluations(session_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_shadow_divergent ON shadow_evaluations(is_divergent);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_shadow_ts ON shadow_evaluations(timestamp);")

    def _create_phase5_9_1_tables(self, cursor: sqlite3.Cursor) -> None:
        """Non-destructively initializes Phase 5.9.1 Advanced Alert Management tables."""
        # 1. Alert Management Core Table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS alert_management (
            alert_id TEXT PRIMARY KEY,
            event_id TEXT NOT NULL UNIQUE,
            rule_decision TEXT NOT NULL DEFAULT 'ATTACK_ALERT',
            detector_name TEXT NOT NULL,
            anomaly_score REAL NOT NULL,
            threshold REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'NEW' CHECK(status IN ('NEW', 'ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED', 'DISMISSED')),
            severity TEXT NOT NULL DEFAULT 'MEDIUM' CHECK(severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
            original_severity TEXT NOT NULL,
            severity_override_reason TEXT,
            severity_overridden_at REAL,
            severity_overridden_by TEXT,
            explanation TEXT NOT NULL,
            confidence REAL,
            assigned_to TEXT,
            assigned_at REAL,
            assigned_by TEXT,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            acknowledged_at REAL,
            acknowledged_by TEXT,
            resolved_at REAL,
            resolved_by TEXT,
            resolution_notes TEXT,
            dismissed_at REAL,
            dismissed_by TEXT,
            dismissal_reason TEXT,
            investigation_id TEXT,
            FOREIGN KEY (event_id) REFERENCES investigation_events(event_id) ON DELETE RESTRICT,
            FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE SET NULL
        );
        """)
        cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_event_id ON alert_management(event_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alert_management(status);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alert_management(severity);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alert_management(created_at DESC);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_assigned_to ON alert_management(assigned_to);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_investigation ON alert_management(investigation_id);")

        # 2. Alert Status Transition History Table (Append-Only)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS alert_status_history (
            history_id TEXT PRIMARY KEY,
            alert_id TEXT NOT NULL,
            from_status TEXT NOT NULL,
            to_status TEXT NOT NULL,
            changed_at REAL NOT NULL,
            changed_by TEXT NOT NULL,
            reason TEXT,
            FOREIGN KEY (alert_id) REFERENCES alert_management(alert_id) ON DELETE RESTRICT
        );
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_sh_alert ON alert_status_history(alert_id, changed_at DESC);")

        # 3. Alert Severity Override History Table (Append-Only)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS alert_severity_history (
            history_id TEXT PRIMARY KEY,
            alert_id TEXT NOT NULL,
            from_severity TEXT NOT NULL,
            to_severity TEXT NOT NULL,
            changed_at REAL NOT NULL,
            changed_by TEXT NOT NULL,
            reason TEXT NOT NULL,
            FOREIGN KEY (alert_id) REFERENCES alert_management(alert_id) ON DELETE RESTRICT
        );
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_seh_alert ON alert_severity_history(alert_id, changed_at DESC);")

        # 4. Alert Assignment History Table (Append-Only)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS alert_assignment_history (
            history_id TEXT PRIMARY KEY,
            alert_id TEXT NOT NULL,
            from_analyst TEXT,
            to_analyst TEXT NOT NULL,
            changed_at REAL NOT NULL,
            changed_by TEXT NOT NULL,
            notes TEXT,
            FOREIGN KEY (alert_id) REFERENCES alert_management(alert_id) ON DELETE RESTRICT
        );
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_ah_alert ON alert_assignment_history(alert_id, changed_at DESC);")

        # 5. Alert Notes Table (Preserved with Restrict)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS alert_notes (
            note_id TEXT PRIMARY KEY,
            alert_id TEXT NOT NULL,
            author TEXT NOT NULL,
            content TEXT NOT NULL,
            is_pinned INTEGER DEFAULT 0,
            version INTEGER DEFAULT 1,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            FOREIGN KEY (alert_id) REFERENCES alert_management(alert_id) ON DELETE RESTRICT
        );
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_notes_alert ON alert_notes(alert_id, created_at DESC);")

        # 6. Alert Note Versions Table (Immutable)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS alert_note_versions (
            version_id TEXT PRIMARY KEY,
            note_id TEXT NOT NULL,
            version_number INTEGER NOT NULL,
            author TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at REAL NOT NULL,
            change_summary TEXT,
            FOREIGN KEY (note_id) REFERENCES alert_notes(note_id) ON DELETE RESTRICT,
            UNIQUE(note_id, version_number)
        );
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_note_versions_note ON alert_note_versions(note_id, version_number DESC);")

        # -------------------------------------------------------------
        # IMMUTABILITY & AUDIT PROTECTION TRIGGERS (DATABASE-LEVEL ENFORCEMENT)
        # -------------------------------------------------------------
        # 1. Prevent ANY deletion of operational alerts
        cursor.execute("""
        CREATE TRIGGER IF NOT EXISTS trg_prevent_alert_deletion
        BEFORE DELETE ON alert_management
        BEGIN
            SELECT RAISE(ABORT, 'Operational alerts cannot be deleted; audit immutability strictly enforced.');
        END;
        """)

        # 2. Prevent DELETE and UPDATE on alert_status_history
        cursor.execute("""
        CREATE TRIGGER IF NOT EXISTS trg_prevent_status_history_delete
        BEFORE DELETE ON alert_status_history
        BEGIN
            SELECT RAISE(ABORT, 'Status audit history is append-only; deletion prohibited.');
        END;
        """)
        cursor.execute("""
        CREATE TRIGGER IF NOT EXISTS trg_prevent_status_history_update
        BEFORE UPDATE ON alert_status_history
        BEGIN
            SELECT RAISE(ABORT, 'Status audit history is immutable; modification prohibited.');
        END;
        """)

        # 3. Prevent DELETE and UPDATE on alert_severity_history
        cursor.execute("""
        CREATE TRIGGER IF NOT EXISTS trg_prevent_severity_history_delete
        BEFORE DELETE ON alert_severity_history
        BEGIN
            SELECT RAISE(ABORT, 'Severity audit history is append-only; deletion prohibited.');
        END;
        """)
        cursor.execute("""
        CREATE TRIGGER IF NOT EXISTS trg_prevent_severity_history_update
        BEFORE UPDATE ON alert_severity_history
        BEGIN
            SELECT RAISE(ABORT, 'Severity audit history is immutable; modification prohibited.');
        END;
        """)

        # 4. Prevent DELETE and UPDATE on alert_assignment_history
        cursor.execute("""
        CREATE TRIGGER IF NOT EXISTS trg_prevent_assignment_history_delete
        BEFORE DELETE ON alert_assignment_history
        BEGIN
            SELECT RAISE(ABORT, 'Assignment audit history is append-only; deletion prohibited.');
        END;
        """)
        cursor.execute("""
        CREATE TRIGGER IF NOT EXISTS trg_prevent_assignment_history_update
        BEFORE UPDATE ON alert_assignment_history
        BEGIN
            SELECT RAISE(ABORT, 'Assignment audit history is immutable; modification prohibited.');
        END;
        """)

        # 5. Prevent DELETE on alert_notes
        cursor.execute("""
        CREATE TRIGGER IF NOT EXISTS trg_prevent_note_delete
        BEFORE DELETE ON alert_notes
        BEGIN
            SELECT RAISE(ABORT, 'Analyst notes with version history cannot be deleted; note audit preservation enforced.');
        END;
        """)

        # 6. Prevent DELETE and UPDATE on alert_note_versions
        cursor.execute("""
        CREATE TRIGGER IF NOT EXISTS trg_prevent_note_version_delete
        BEFORE DELETE ON alert_note_versions
        BEGIN
            SELECT RAISE(ABORT, 'Note version history is immutable; deletion prohibited.');
        END;
        """)
        cursor.execute("""
        CREATE TRIGGER IF NOT EXISTS trg_prevent_note_version_update
        BEFORE UPDATE ON alert_note_versions
        BEGIN
            SELECT RAISE(ABORT, 'Note version history is immutable; modification prohibited.');
        END;
        """)

    # ==========================================
    # SESSIONS API
    # ==========================================

    def create_session(
        self,
        session_id: str,
        mode: str,
        adapter_name: Optional[str] = None,
        source_file: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Creates a new monitoring or replay session."""
        now = time.time()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO sessions (
                    session_id, start_time, mode, status, adapter_name, source_file, metadata_json
                ) VALUES (?, ?, ?, 'RUNNING', ?, ?, ?);
                """,
                (session_id, now, mode, adapter_name, source_file, json.dumps(metadata or {}))
            )
        return self.get_session(session_id)

    def update_session(self, session_id: str, **kwargs) -> Optional[Dict[str, Any]]:
        """Updates runtime metrics or status of a session."""
        allowed_fields = {
            "stop_time", "status", "packet_count", "processed_count",
            "dropped_count", "anomaly_count", "alert_count", "metadata_json"
        }
        updates = []
        params = []
        for k, v in kwargs.items():
            if k in allowed_fields:
                updates.append(f"{k} = ?")
                params.append(json.dumps(v) if k == "metadata_json" and isinstance(v, (dict, list)) else v)

        if not updates:
            return self.get_session(session_id)

        params.append(session_id)
        sql = f"UPDATE sessions SET {', '.join(updates)} WHERE session_id = ?;"
        with self.get_connection() as conn:
            conn.execute(sql, params)
        return self.get_session(session_id)

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single session record."""
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (session_id,)).fetchone()
            if not row:
                return None
            res = dict(row)
            if res.get("metadata_json"):
                try:
                    res["metadata"] = json.loads(res["metadata_json"])
                except Exception:
                    res["metadata"] = {}
            return res

    def list_sessions(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Lists recent monitoring sessions."""
        with self.get_connection() as conn:
            rows = conn.execute("SELECT * FROM sessions ORDER BY start_time DESC LIMIT ?;", (limit,)).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                if item.get("metadata_json"):
                    try:
                        item["metadata"] = json.loads(item["metadata_json"])
                    except Exception:
                        item["metadata"] = {}
                results.append(item)
            return results

    def delete_session(self, session_id: str) -> bool:
        """Deletes a session and associated investigation events."""
        with self.get_connection() as conn:
            conn.execute("DELETE FROM investigation_events WHERE session_id = ?;", (session_id,))
            cur = conn.execute("DELETE FROM sessions WHERE session_id = ?;", (session_id,))
            return cur.rowcount > 0

    # ==========================================
    # DATASETS API (Dataset Laboratory)
    # ==========================================

    def insert_dataset(
        self,
        dataset_id: str,
        name: str,
        original_filename: str,
        stored_path: str,
        file_type: str,
        file_size_bytes: int,
        row_or_packet_count: int = 0,
        is_compatible: bool = False,
        schema_type: str = "UNKNOWN",
        has_labels: bool = False,
        label_column: Optional[str] = None,
        label_distribution: Optional[Dict[str, int]] = None,
        validation_report: Optional[Dict[str, Any]] = None,
        sha256_hash: Optional[str] = None,
        linktype: Optional[int] = None,
        encapsulation_type: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Registers an uploaded dataset with provenance tracking."""
        now = time.time()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO datasets (
                    dataset_id, name, original_filename, stored_path, file_type,
                    file_size_bytes, row_or_packet_count, upload_timestamp,
                    is_compatible, schema_type, has_labels, label_column,
                    label_distribution_json, validation_report_json,
                    sha256_hash, linktype, encapsulation_type, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    dataset_id, name, original_filename, stored_path, file_type,
                    file_size_bytes, row_or_packet_count, now,
                    1 if is_compatible else 0, schema_type, 1 if has_labels else 0,
                    label_column,
                    json.dumps(label_distribution or {}),
                    json.dumps(validation_report or {}),
                    sha256_hash, linktype, encapsulation_type,
                    json.dumps(metadata or {})
                )
            )
        return self.get_dataset(dataset_id)

    def get_dataset(self, dataset_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single dataset record."""
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM datasets WHERE dataset_id = ?;", (dataset_id,)).fetchone()
            if not row:
                return None
            res = dict(row)
            res["is_compatible"] = bool(res["is_compatible"])
            res["has_labels"] = bool(res["has_labels"])
            try:
                res["label_distribution"] = json.loads(res.get("label_distribution_json") or "{}")
            except Exception:
                res["label_distribution"] = {}
            try:
                res["validation_report"] = json.loads(res.get("validation_report_json") or "{}")
            except Exception:
                res["validation_report"] = {}
            try:
                res["metadata"] = json.loads(res.get("metadata_json") or "{}")
            except Exception:
                res["metadata"] = {}
            return res

    def list_datasets(self) -> List[Dict[str, Any]]:
        """Lists all uploaded datasets."""
        with self.get_connection() as conn:
            rows = conn.execute("SELECT * FROM datasets ORDER BY upload_timestamp DESC;").fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["is_compatible"] = bool(item["is_compatible"])
                item["has_labels"] = bool(item["has_labels"])
                try:
                    item["label_distribution"] = json.loads(item.get("label_distribution_json") or "{}")
                except Exception:
                    item["label_distribution"] = {}
                try:
                    item["validation_report"] = json.loads(item.get("validation_report_json") or "{}")
                except Exception:
                    item["validation_report"] = {}
                try:
                    item["metadata"] = json.loads(item.get("metadata_json") or "{}")
                except Exception:
                    item["metadata"] = {}
                results.append(item)
            return results

    def delete_dataset(self, dataset_id: str) -> bool:
        """Deletes a dataset and cascaded evaluations."""
        with self.get_connection() as conn:
            cur = conn.execute("DELETE FROM datasets WHERE dataset_id = ?;", (dataset_id,))
            return cur.rowcount > 0

    # ==========================================
    # EVALUATIONS API (Model Evaluation)
    # ==========================================

    def insert_evaluation(
        self,
        evaluation_id: str,
        dataset_id: str,
        model_name: str,
        model_version: str,
        threshold: float,
        has_ground_truth: bool,
        total_records: int,
        anomaly_count: int,
        anomaly_pct: float,
        metrics: Optional[Dict[str, Any]] = None,
        confusion_matrix: Optional[Dict[str, int]] = None,
        per_attack_metrics: Optional[Dict[str, Any]] = None,
        score_stats: Optional[Dict[str, Any]] = None,
        feature_drift: Optional[Dict[str, Any]] = None,
        notes: str = "",
        model_hash: Optional[str] = None,
        preprocessor_hash: Optional[str] = None,
        started_at: Optional[float] = None,
        completed_at: Optional[float] = None,
        status: str = "COMPLETED",
        error_message: Optional[str] = None,
        pipeline_type: str = "LEVEL_A",
        arbitration_metrics: Optional[Dict[str, Any]] = None,
        roc_curve: Optional[Dict[str, Any]] = None,
        pr_curve: Optional[Dict[str, Any]] = None,
        threshold_analysis: Optional[Dict[str, Any]] = None,
        operational_metrics: Optional[Dict[str, Any]] = None,
        dataset_hash: Optional[str] = None,
        positive_class: str = "ATTACK"
    ) -> Dict[str, Any]:
        """Records a model evaluation benchmark with full cryptographic provenance."""
        now = time.time()
        m = metrics or {}
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO evaluations (
                    evaluation_id, dataset_id, model_name, model_version, threshold,
                    evaluated_at, has_ground_truth, total_records, anomaly_count, anomaly_pct,
                    accuracy, precision, recall, f1_score, fpr, specificity, roc_auc, pr_auc,
                    confusion_matrix_json, per_attack_metrics_json, score_stats_json, feature_drift_json, notes,
                    model_hash, preprocessor_hash, started_at, completed_at, status, error_message,
                    fnr, balanced_accuracy, mcc, pipeline_type, arbitration_metrics_json,
                    roc_curve_json, pr_curve_json, threshold_analysis_json, operational_metrics_json,
                    dataset_hash, positive_class
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    evaluation_id, dataset_id, model_name, model_version, threshold,
                    now, 1 if has_ground_truth else 0, total_records, anomaly_count, anomaly_pct,
                    m.get("accuracy"), m.get("precision"), m.get("recall"), m.get("f1_score"),
                    m.get("false_positive_rate"), m.get("specificity"), m.get("roc_auc"), m.get("pr_auc"),
                    json.dumps(confusion_matrix or {}),
                    json.dumps(per_attack_metrics or {}),
                    json.dumps(score_stats or {}),
                    json.dumps(feature_drift or {}),
                    notes,
                    model_hash, preprocessor_hash, started_at or now, completed_at or now,
                    status, error_message,
                    m.get("false_negative_rate"), m.get("balanced_accuracy"), m.get("matthews_corrcoef"),
                    pipeline_type, json.dumps(arbitration_metrics or {}),
                    json.dumps(roc_curve or {}), json.dumps(pr_curve or {}),
                    json.dumps(threshold_analysis or {}), json.dumps(operational_metrics or {}),
                    dataset_hash, positive_class
                )
            )
        return self.get_evaluation(evaluation_id)

    def get_evaluation(self, evaluation_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single evaluation record with complete metrics."""
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM evaluations WHERE evaluation_id = ?;", (evaluation_id,)).fetchone()
            if not row:
                return None
            res = dict(row)
            res["has_ground_truth"] = bool(res["has_ground_truth"])

            json_fields = [
                "confusion_matrix", "per_attack_metrics", "score_stats", "feature_drift",
                "arbitration_metrics", "roc_curve", "pr_curve", "threshold_analysis", "operational_metrics"
            ]
            for jf in json_fields:
                try:
                    res[jf] = json.loads(res.get(f"{jf}_json") or "{}")
                except Exception:
                    res[jf] = {}

            if res["has_ground_truth"]:
                res["metrics"] = {
                    "accuracy": res.get("accuracy"),
                    "precision": res.get("precision"),
                    "recall": res.get("recall"),
                    "f1_score": res.get("f1_score"),
                    "fpr": res.get("fpr"),
                    "false_positive_rate": res.get("fpr"),
                    "specificity": res.get("specificity"),
                    "fnr": res.get("fnr"),
                    "false_negative_rate": res.get("fnr"),
                    "balanced_accuracy": res.get("balanced_accuracy"),
                    "matthews_corrcoef": res.get("mcc"),
                    "mcc": res.get("mcc"),
                    "roc_auc": res.get("roc_auc"),
                    "pr_auc": res.get("pr_auc")
                }
            else:
                res["metrics"] = None
                res["confusion_matrix"] = None

            return res

    def list_evaluations(self, dataset_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Lists evaluation benchmark records."""
        with self.get_connection() as conn:
            if dataset_id:
                rows = conn.execute(
                    "SELECT * FROM evaluations WHERE dataset_id = ? ORDER BY evaluated_at DESC;",
                    (dataset_id,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM evaluations ORDER BY evaluated_at DESC;").fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["has_ground_truth"] = bool(item["has_ground_truth"])
                json_fields = [
                    "confusion_matrix", "per_attack_metrics", "score_stats", "feature_drift",
                    "arbitration_metrics", "roc_curve", "pr_curve", "threshold_analysis", "operational_metrics"
                ]
                for jf in json_fields:
                    try:
                        item[jf] = json.loads(item.get(f"{jf}_json") or "{}")
                    except Exception:
                        item[jf] = {}

                if item["has_ground_truth"]:
                    item["metrics"] = {
                        "accuracy": item.get("accuracy"),
                        "precision": item.get("precision"),
                        "recall": item.get("recall"),
                        "f1_score": item.get("f1_score"),
                        "fpr": item.get("fpr"),
                        "false_positive_rate": item.get("fpr"),
                        "specificity": item.get("specificity"),
                        "fnr": item.get("fnr"),
                        "balanced_accuracy": item.get("balanced_accuracy"),
                        "mcc": item.get("mcc"),
                        "roc_auc": item.get("roc_auc"),
                        "pr_auc": item.get("pr_auc")
                    }
                else:
                    item["metrics"] = None
                    item["confusion_matrix"] = None

                results.append(item)
            return results

    def compare_evaluations(self, evaluation_ids: List[str]) -> Dict[str, Any]:
        """Compares multiple evaluation runs side by side with schema compatibility analysis."""
        evals = []
        for eid in evaluation_ids:
            ev = self.get_evaluation(eid)
            if ev:
                evals.append(ev)

        if not evals:
            return {"evaluations": [], "warnings": ["No matching evaluation records found."], "is_comparable": False}

        # Check compatibility warnings
        pipelines = set(e.get("pipeline_type", "LEVEL_A") for e in evals)
        models = set(e.get("model_name") for e in evals)
        datasets = set(e.get("dataset_id") for e in evals)
        warnings = []

        if len(pipelines) > 1:
            warnings.append(
                f"Mixed pipeline comparison ({list(pipelines)}): Level A (42 feat), Level B (7 feat), and Combined (49 feat) evaluate different physical dimensions."
            )
        if len(datasets) > 1:
            warnings.append("Evaluations were performed across different datasets; sample distributions and attack mixes may differ.")
        if any(not e.get("has_ground_truth") for e in evals) and any(e.get("has_ground_truth") for e in evals):
            warnings.append("Comparing labeled vs unlabeled evaluations: classification metrics are unavailable for unlabeled runs.")

        return {
            "evaluation_count": len(evals),
            "is_comparable": len(warnings) == 0,
            "warnings": warnings,
            "evaluations": evals
        }

    # ==========================================
    # INVESTIGATION EVENTS API
    # ==========================================

    @staticmethod
    def _is_event_identical(existing_row: sqlite3.Row, event_dict: Dict[str, Any]) -> bool:
        """Compares existing row against incoming payload to determine identicality across all 18 persisted event fields."""
        def safe_float(v):
            try:
                return float(v)
            except (TypeError, ValueError):
                return 0.0

        def parse_json_dict(v):
            if not v:
                return {}
            if isinstance(v, dict):
                return v
            try:
                return json.loads(v)
            except Exception:
                return {}

        # 1. Primary key event_id
        if existing_row["event_id"] != event_dict["event_id"]:
            return False

        # 2. session_id
        if (existing_row["session_id"] or "") != (event_dict.get("session_id") or ""):
            return False

        # 3. timestamp
        if abs(safe_float(existing_row["timestamp"]) - safe_float(event_dict.get("timestamp", 0.0))) > 1e-4:
            return False

        # 4. capture_source
        if existing_row["capture_source"] != event_dict.get("capture_source"):
            return False

        # 5. detector_name
        if existing_row["detector_name"] != event_dict.get("detector_name"):
            return False

        # 6. anomaly_score
        if abs(safe_float(existing_row["anomaly_score"]) - safe_float(event_dict.get("anomaly_score", 0.0))) > 1e-5:
            return False

        # 7. decision
        if existing_row["decision"] != event_dict.get("decision"):
            return False

        # 8. severity
        if existing_row["severity"] != event_dict.get("severity"):
            return False

        # 9. confidence
        if abs(safe_float(existing_row["confidence"]) - safe_float(event_dict.get("confidence", 0.0))) > 1e-4:
            return False

        # 10. forensic_reason
        if existing_row["forensic_reason"] != event_dict.get("forensic_reason"):
            return False

        # 11. transmitter
        tx = event_dict.get("transmitter") or event_dict.get("evidence", {}).get("transmitter")
        if (existing_row["transmitter"] or "") != (tx or ""):
            return False

        # 12. src_ip
        src_ip = event_dict.get("src_ip") or event_dict.get("capture_metadata", {}).get("src_ip")
        if (existing_row["src_ip"] or "") != (src_ip or ""):
            return False

        # 13. dst_ip
        dst_ip = event_dict.get("dst_ip") or event_dict.get("capture_metadata", {}).get("dst_ip")
        if (existing_row["dst_ip"] or "") != (dst_ip or ""):
            return False

        # 14. dst_port
        dst_port = event_dict.get("dst_port") or event_dict.get("capture_metadata", {}).get("dst_port")
        if existing_row["dst_port"] != dst_port:
            return False

        # 15. protocol
        proto = event_dict.get("protocol") or event_dict.get("capture_metadata", {}).get("protocol")
        if (existing_row["protocol"] or "") != (proto or ""):
            return False

        # 16. is_suppressed
        incoming_supp = 1 if (event_dict.get("is_suppressed") or event_dict.get("decision") == "VICTIM_DEGRADED") else 0
        if int(existing_row["is_suppressed"] or 0) != incoming_supp:
            return False

        # 17. evidence_json
        ev_d = event_dict.get("evidence") if event_dict.get("evidence") is not None else parse_json_dict(event_dict.get("evidence_json"))
        if parse_json_dict(existing_row["evidence_json"]) != (ev_d or {}):
            return False

        # 18. metadata_json
        meta_d = event_dict.get("capture_metadata") if event_dict.get("capture_metadata") is not None else parse_json_dict(event_dict.get("metadata_json"))
        if parse_json_dict(existing_row["metadata_json"]) != (meta_d or {}):
            return False

        return True

    def insert_event(self, event_dict: Dict[str, Any]) -> Dict[str, Any]:
        """
        Inserts a single security event.
        Guarantees event record immutability and foreign-key safety:
        - Identical duplicates (same event_id and payload) are safely ignored and counted.
        - Conflicting duplicates (same event_id, different payload) are safely rejected from
          overwriting existing records, tracked via duplicate_conflicting, and logged with structured warning.
        """
        record = (
            event_dict["event_id"],
            event_dict.get("session_id"),
            event_dict["timestamp"],
            event_dict["capture_source"],
            event_dict["detector_name"],
            event_dict["anomaly_score"],
            event_dict["decision"],
            event_dict["severity"],
            event_dict["confidence"],
            event_dict["forensic_reason"],
            event_dict.get("transmitter") or event_dict.get("evidence", {}).get("transmitter"),
            event_dict.get("src_ip") or event_dict.get("capture_metadata", {}).get("src_ip"),
            event_dict.get("dst_ip") or event_dict.get("capture_metadata", {}).get("dst_ip"),
            event_dict.get("dst_port") or event_dict.get("capture_metadata", {}).get("dst_port"),
            event_dict.get("protocol") or event_dict.get("capture_metadata", {}).get("protocol"),
            event_dict.get("evidence_json") if event_dict.get("evidence_json") is not None else json.dumps(event_dict.get("evidence") or {}),
            event_dict.get("metadata_json") if event_dict.get("metadata_json") is not None else json.dumps(event_dict.get("capture_metadata") or {}),
            1 if (event_dict.get("is_suppressed") or event_dict.get("decision") == "VICTIM_DEGRADED") else 0
        )
        with self.get_connection() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO investigation_events (
                    event_id, session_id, timestamp, capture_source, detector_name,
                    anomaly_score, decision, severity, confidence, forensic_reason,
                    transmitter, src_ip, dst_ip, dst_port, protocol, evidence_json, metadata_json, is_suppressed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                record
            )
            if cur.rowcount > 0:
                self._ingestion_stats["inserted"] += 1
                return {"status": "inserted", "event_id": event_dict["event_id"]}

            # Row was ignored because event_id already exists
            existing_row = conn.execute(
                "SELECT * FROM investigation_events WHERE event_id = ?",
                (event_dict["event_id"],)
            ).fetchone()

            if existing_row and self._is_event_identical(existing_row, event_dict):
                self._ingestion_stats["duplicate_identical"] += 1
                logger.debug(
                    "Duplicate identical event ignored for event_id='%s' from source='%s'",
                    event_dict["event_id"], event_dict.get("capture_source")
                )
                return {"status": "duplicate_identical", "event_id": event_dict["event_id"]}
            else:
                self._ingestion_stats["duplicate_conflicting"] += 1
                logger.warning(
                    "Conflicting duplicate event rejected for existing event_id='%s' from source='%s' "
                    "(existing decision='%s', score=%.4f vs incoming decision='%s', score=%.4f). "
                    "Existing event record preserved.",
                    event_dict["event_id"],
                    event_dict.get("capture_source"),
                    existing_row["decision"] if existing_row else "UNKNOWN",
                    existing_row["anomaly_score"] if existing_row else 0.0,
                    event_dict.get("decision"),
                    float(event_dict.get("anomaly_score", 0.0))
                )
                return {"status": "duplicate_conflicting", "event_id": event_dict["event_id"]}

    def bulk_insert_events(self, events: List[Dict[str, Any]]) -> int:
        """
        Efficient batch insertion for high-throughput anomaly events.
        Maintains ingestion observability, distinguishes identical from conflicting duplicates,
        preserves event immutability, and logs structured warnings on conflicts.
        Returns the number of newly inserted event records.
        """
        if not events:
            return 0
        records = []
        for e in events:
            records.append((
                e["event_id"],
                e.get("session_id"),
                e["timestamp"],
                e["capture_source"],
                e["detector_name"],
                e["anomaly_score"],
                e["decision"],
                e["severity"],
                e["confidence"],
                e["forensic_reason"],
                e.get("transmitter") or e.get("evidence", {}).get("transmitter"),
                e.get("src_ip") or e.get("capture_metadata", {}).get("src_ip"),
                e.get("dst_ip") or e.get("capture_metadata", {}).get("dst_ip"),
                e.get("dst_port") or e.get("capture_metadata", {}).get("dst_port"),
                e.get("protocol") or e.get("capture_metadata", {}).get("protocol"),
                e.get("evidence_json") if e.get("evidence_json") is not None else json.dumps(e.get("evidence") or {}),
                e.get("metadata_json") if e.get("metadata_json") is not None else json.dumps(e.get("capture_metadata") or {}),
                1 if (e.get("is_suppressed") or e.get("decision") == "VICTIM_DEGRADED") else 0
            ))
        with self.get_connection() as conn:
            event_ids = [e["event_id"] for e in events]
            # Chunk in slices of 500 for SQLite parameter limit safety
            existing_map = {}
            for i in range(0, len(event_ids), 500):
                chunk = event_ids[i:i + 500]
                placeholders = ",".join("?" * len(chunk))
                rows = conn.execute(
                    f"SELECT * FROM investigation_events WHERE event_id IN ({placeholders})",
                    chunk
                ).fetchall()
                for row in rows:
                    existing_map[row["event_id"]] = row

            batch_summary = {
                "total_received": len(records),
                "inserted": 0,
                "duplicate_identical": 0,
                "duplicate_conflicting": 0,
                "conflicting_event_ids": []
            }

            seen_in_batch = set()
            for e in events:
                eid = e["event_id"]
                if eid in seen_in_batch:
                    continue
                seen_in_batch.add(eid)
                existing_row = existing_map.get(eid)
                if existing_row:
                    if self._is_event_identical(existing_row, e):
                        self._ingestion_stats["duplicate_identical"] += 1
                        batch_summary["duplicate_identical"] += 1
                    else:
                        self._ingestion_stats["duplicate_conflicting"] += 1
                        batch_summary["duplicate_conflicting"] += 1
                        batch_summary["conflicting_event_ids"].append(eid)
                        logger.warning(
                            "Conflicting duplicate event rejected in bulk ingestion for event_id='%s' "
                            "(existing decision='%s', score=%.4f vs incoming decision='%s', score=%.4f). "
                            "Existing record preserved.",
                            eid,
                            existing_row["decision"],
                            existing_row["anomaly_score"],
                            e.get("decision"),
                            float(e.get("anomaly_score", 0.0))
                        )

            total_before = conn.total_changes
            conn.executemany(
                """
                INSERT OR IGNORE INTO investigation_events (
                    event_id, session_id, timestamp, capture_source, detector_name,
                    anomaly_score, decision, severity, confidence, forensic_reason,
                    transmitter, src_ip, dst_ip, dst_port, protocol, evidence_json, metadata_json, is_suppressed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                records
            )
            inserted_count = conn.total_changes - total_before
            self._ingestion_stats["inserted"] += inserted_count
            batch_summary["inserted"] = inserted_count
            self.last_ingestion_summary = batch_summary
            return inserted_count

    def query_events(
        self,
        session_id: Optional[str] = None,
        source: Optional[str] = None,
        severity: Optional[str] = None,
        decision: Optional[str] = None,
        min_score: Optional[float] = None,
        limit: int = 100,
        offset: int = 0
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Queries security events with filtering, pagination, and total count."""
        clauses = []
        params = []

        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if source:
            clauses.append("capture_source = ?")
            params.append(source)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        if min_score is not None:
            clauses.append("anomaly_score >= ?")
            params.append(min_score)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with self.get_connection() as conn:
            count_sql = f"SELECT COUNT(*) FROM investigation_events {where_sql};"
            total = conn.execute(count_sql, params).fetchone()[0]

            query_sql = f"""
            SELECT * FROM investigation_events {where_sql}
            ORDER BY timestamp DESC
            LIMIT ? OFFSET ?;
            """
            rows = conn.execute(query_sql, params + [limit, offset]).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["is_suppressed"] = bool(item["is_suppressed"])
                try:
                    item["evidence"] = json.loads(item.get("evidence_json") or "{}")
                except Exception:
                    item["evidence"] = {}
                try:
                    item["capture_metadata"] = json.loads(item.get("metadata_json") or "{}")
                except Exception:
                    item["capture_metadata"] = {}
                results.append(item)
            return results, total

    def get_event(self, event_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single security event."""
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM investigation_events WHERE event_id = ?;", (event_id,)).fetchone()
            if not row:
                return None
            res = dict(row)
            res["is_suppressed"] = bool(res["is_suppressed"])
            try:
                res["evidence"] = json.loads(res.get("evidence_json") or "{}")
            except Exception:
                res["evidence"] = {}
            try:
                res["capture_metadata"] = json.loads(res.get("metadata_json") or "{}")
            except Exception:
                res["capture_metadata"] = {}
            return res

    # ==========================================
    # SETTINGS API
    # ==========================================

    def get_setting(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """Retrieves a setting value."""
        with self.get_connection() as conn:
            row = conn.execute("SELECT value FROM system_settings WHERE key = ?;", (key,)).fetchone()
            return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        """Sets or updates a setting value."""
        now = time.time()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO system_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;
                """,
                (key, str(value), now)
            )

    def get_all_settings(self) -> Dict[str, str]:
        """Returns all configuration key-value pairs."""
        with self.get_connection() as conn:
            rows = conn.execute("SELECT key, value FROM system_settings;").fetchall()
            return {r["key"]: r["value"] for r in rows}

    # ==========================================
    # PHASE 5.6: FORENSIC INVESTIGATIONS API
    # ==========================================

    def create_investigation(self, inv: Dict[str, Any]) -> Dict[str, Any]:
        """Creates a new security investigation."""
        now = time.time()
        inv_id = inv.get("investigation_id") or f"INV-{int(now)}-{uuid.uuid4().hex[:6]}"
        tags_json = json.dumps(inv.get("tags") or []) if isinstance(inv.get("tags"), list) else inv.get("tags_json", "[]")
        metadata_json = json.dumps(inv.get("metadata") or {}) if isinstance(inv.get("metadata"), dict) else inv.get("metadata_json", "{}")
        recs_json = json.dumps(inv.get("recommendations") or []) if isinstance(inv.get("recommendations"), list) else inv.get("recommendations_json", "[]")

        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO investigations (
                    investigation_id, title, description, status, severity, priority,
                    lead_analyst, assigned_team, tags_json, created_at, updated_at,
                    closed_at, summary, conclusion_verdict, recommendations_json, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    inv_id,
                    inv["title"],
                    inv.get("description", ""),
                    inv.get("status", "OPEN"),
                    inv.get("severity", "MEDIUM"),
                    inv.get("priority", "MEDIUM"),
                    inv.get("lead_analyst", "SOC Analyst"),
                    inv.get("assigned_team", "SOC Tier 2"),
                    tags_json,
                    inv.get("created_at", now),
                    inv.get("updated_at", now),
                    inv.get("closed_at"),
                    inv.get("summary", ""),
                    inv.get("conclusion_verdict", ""),
                    recs_json,
                    metadata_json
                )
            )
        return self.get_investigation(inv_id)

    def get_investigation(self, investigation_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves an investigation by ID with parsed JSON structures."""
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM investigations WHERE investigation_id = ?;", (investigation_id,)).fetchone()
            if not row:
                return None
            res = dict(row)
            try:
                res["tags"] = json.loads(res.get("tags_json") or "[]")
            except Exception:
                res["tags"] = []
            try:
                res["metadata"] = json.loads(res.get("metadata_json") or "{}")
            except Exception:
                res["metadata"] = {}
            try:
                res["recommendations"] = json.loads(res.get("recommendations_json") or "[]")
            except Exception:
                res["recommendations"] = []

            # Aggregate quick stats
            ev_count = conn.execute(
                "SELECT COUNT(*) FROM investigation_event_associations WHERE investigation_id = ?;",
                (investigation_id,)
            ).fetchone()[0]
            evidence_count = conn.execute(
                "SELECT COUNT(*) FROM evidence_items WHERE investigation_id = ?;",
                (investigation_id,)
            ).fetchone()[0]
            hyp_count = conn.execute(
                "SELECT COUNT(*) FROM investigation_hypotheses WHERE investigation_id = ?;",
                (investigation_id,)
            ).fetchone()[0]
            res["event_count"] = ev_count
            res["evidence_count"] = evidence_count
            res["hypothesis_count"] = hyp_count
            return res

    def update_investigation(self, investigation_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Updates investigation attributes."""
        allowed_fields = {
            "title", "description", "status", "severity", "priority",
            "lead_analyst", "assigned_team", "summary", "conclusion_verdict", "closed_at"
        }
        set_clauses = []
        params = []
        for k, v in updates.items():
            if k in allowed_fields:
                set_clauses.append(f"{k} = ?")
                params.append(v)
            elif k == "tags":
                set_clauses.append("tags_json = ?")
                params.append(json.dumps(v))
            elif k == "metadata":
                set_clauses.append("metadata_json = ?")
                params.append(json.dumps(v))
            elif k == "recommendations":
                set_clauses.append("recommendations_json = ?")
                params.append(json.dumps(v))

        if not set_clauses:
            return self.get_investigation(investigation_id)

        set_clauses.append("updated_at = ?")
        params.append(time.time())
        params.append(investigation_id)

        with self.get_connection() as conn:
            conn.execute(
                f"UPDATE investigations SET {', '.join(set_clauses)} WHERE investigation_id = ?;",
                params
            )
        return self.get_investigation(investigation_id)

    def list_investigations(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        priority: Optional[str] = None,
        limit: int = 100,
        offset: int = 0
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Lists investigations with optional status/severity filtering."""
        clauses = []
        params = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if priority:
            clauses.append("priority = ?")
            params.append(priority)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with self.get_connection() as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM investigations {where_sql};", params).fetchone()[0]
            query_sql = f"""
            SELECT * FROM investigations {where_sql}
            ORDER BY updated_at DESC
            LIMIT ? OFFSET ?;
            """
            rows = conn.execute(query_sql, params + [limit, offset]).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                try:
                    item["tags"] = json.loads(item.get("tags_json") or "[]")
                except Exception:
                    item["tags"] = []
                try:
                    item["metadata"] = json.loads(item.get("metadata_json") or "{}")
                except Exception:
                    item["metadata"] = {}
                try:
                    item["recommendations"] = json.loads(item.get("recommendations_json") or "[]")
                except Exception:
                    item["recommendations"] = []
                results.append(item)
            return results, total

    def delete_investigation(self, investigation_id: str) -> bool:
        """Deletes an investigation and cascaded sub-entities."""
        with self.get_connection() as conn:
            cur = conn.execute("DELETE FROM investigations WHERE investigation_id = ?;", (investigation_id,))
            return cur.rowcount > 0

    # ==========================================
    # EVENT ASSOCIATIONS (IMMUTABLE EVENT PRESERVATION)
    # ==========================================

    def associate_events(
        self,
        investigation_id: str,
        event_ids: List[str],
        associated_by: str = "analyst",
        reason: Optional[str] = None,
        relevance_score: float = 1.0
    ) -> int:
        """Associates existing events to an investigation without mutating source events."""
        if not event_ids:
            return 0
        now = time.time()
        records = []
        for eid in event_ids:
            assoc_id = f"ASC-{uuid.uuid4().hex[:10]}"
            records.append((assoc_id, investigation_id, eid, now, associated_by, reason, relevance_score))

        with self.get_connection() as conn:
            cur = conn.executemany(
                """
                INSERT OR IGNORE INTO investigation_event_associations (
                    association_id, investigation_id, event_id,
                    associated_at, associated_by, association_reason, relevance_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                records
            )
            return cur.rowcount

    def disassociate_event(self, investigation_id: str, event_id: str) -> bool:
        """Removes association link between investigation and event without altering event."""
        with self.get_connection() as conn:
            cur = conn.execute(
                "DELETE FROM investigation_event_associations WHERE investigation_id = ? AND event_id = ?;",
                (investigation_id, event_id)
            )
            return cur.rowcount > 0

    def get_investigation_events(
        self,
        investigation_id: str,
        limit: int = 100,
        offset: int = 0
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Retrieves original immutable events linked to this investigation."""
        with self.get_connection() as conn:
            count_sql = """
            SELECT COUNT(*) FROM investigation_event_associations
            WHERE investigation_id = ?;
            """
            total = conn.execute(count_sql, (investigation_id,)).fetchone()[0]

            query_sql = """
            SELECT e.*, a.associated_at, a.associated_by, a.association_reason, a.relevance_score
            FROM investigation_events e
            JOIN investigation_event_associations a ON e.event_id = a.event_id
            WHERE a.investigation_id = ?
            ORDER BY e.timestamp ASC
            LIMIT ? OFFSET ?;
            """
            rows = conn.execute(query_sql, (investigation_id, limit, offset)).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["is_suppressed"] = bool(item["is_suppressed"])
                try:
                    item["evidence"] = json.loads(item.get("evidence_json") or "{}")
                except Exception:
                    item["evidence"] = {}
                try:
                    item["capture_metadata"] = json.loads(item.get("metadata_json") or "{}")
                except Exception:
                    item["capture_metadata"] = {}
                results.append(item)
            return results, total

    def get_investigation_event_ids(self, investigation_id: str) -> List[str]:
        """Returns all event IDs associated with this investigation."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT event_id FROM investigation_event_associations WHERE investigation_id = ?;",
                (investigation_id,)
            ).fetchall()
            return [r["event_id"] for r in rows]

    # ==========================================
    # INVESTIGATION TIMELINE API
    # ==========================================

    def add_timeline_entry(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """Records a chronological milestone or incident event on the timeline."""
        now = time.time()
        eid = entry.get("entry_id") or f"TL-{int(now)}-{uuid.uuid4().hex[:6]}"
        meta_json = json.dumps(entry.get("metadata") or {}) if isinstance(entry.get("metadata"), dict) else entry.get("metadata_json", "{}")

        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO investigation_timeline (
                    entry_id, investigation_id, timestamp, entry_type,
                    title, description, actor, source_ref, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    eid,
                    entry["investigation_id"],
                    entry.get("timestamp", now),
                    entry["entry_type"],
                    entry["title"],
                    entry.get("description", ""),
                    entry.get("actor", "system"),
                    entry.get("source_ref"),
                    meta_json
                )
            )
        return self.get_timeline_entry(eid)

    def get_timeline_entry(self, entry_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single timeline entry."""
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM investigation_timeline WHERE entry_id = ?;", (entry_id,)).fetchone()
            if not row:
                return None
            res = dict(row)
            try:
                res["metadata"] = json.loads(res.get("metadata_json") or "{}")
            except Exception:
                res["metadata"] = {}
            return res

    def get_timeline(self, investigation_id: str) -> List[Dict[str, Any]]:
        """Retrieves all timeline entries for an investigation ordered chronologically."""
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM investigation_timeline
                WHERE investigation_id = ?
                ORDER BY timestamp ASC;
                """,
                (investigation_id,)
            ).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                try:
                    item["metadata"] = json.loads(item.get("metadata_json") or "{}")
                except Exception:
                    item["metadata"] = {}
                results.append(item)
            return results

    # ==========================================
    # EVIDENCE MANAGEMENT & CHAIN OF CUSTODY API
    # ==========================================

    def create_evidence(self, ev: Dict[str, Any]) -> Dict[str, Any]:
        """Registers a cryptographically verified evidence item."""
        now = time.time()
        ev_id = ev.get("evidence_id") or f"EV-{int(now)}-{uuid.uuid4().hex[:6]}"
        meta_json = json.dumps(ev.get("metadata") or {}) if isinstance(ev.get("metadata"), dict) else ev.get("metadata_json", "{}")

        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, investigation_id, evidence_type, title, description,
                    source_filename, storage_path, file_size_bytes, sha256_hash,
                    uploaded_at, uploaded_by, is_verified, last_verified_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    ev_id,
                    ev["investigation_id"],
                    ev["evidence_type"],
                    ev["title"],
                    ev.get("description", ""),
                    ev.get("source_filename"),
                    ev["storage_path"],
                    ev["file_size_bytes"],
                    ev["sha256_hash"],
                    ev.get("uploaded_at", now),
                    ev.get("uploaded_by", "analyst"),
                    ev.get("is_verified", 1),
                    ev.get("last_verified_at", now),
                    meta_json
                )
            )

            # Record Version 1 in evidence_versions
            conn.execute(
                """
                INSERT INTO evidence_versions (
                    version_id, evidence_id, version_number, storage_path,
                    file_size_bytes, sha256_hash, created_at, created_by, change_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    f"VER-{uuid.uuid4().hex[:8]}",
                    ev_id,
                    1,
                    ev["storage_path"],
                    ev["file_size_bytes"],
                    ev["sha256_hash"],
                    now,
                    ev.get("uploaded_by", "analyst"),
                    "Initial evidence ingestion"
                )
            )

            # Append Initial Chain of Custody Entry
            conn.execute(
                """
                INSERT INTO chain_of_custody (
                    custody_id, evidence_id, timestamp, action,
                    actor, sha256_snapshot, verification_status, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    f"CUS-{uuid.uuid4().hex[:8]}",
                    ev_id,
                    now,
                    "INGESTED",
                    ev.get("uploaded_by", "analyst"),
                    ev["sha256_hash"],
                    "VERIFIED_MATCH",
                    "Ingested with verified SHA-256 integrity"
                )
            )

        return self.get_evidence(ev_id)

    def get_evidence(self, evidence_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single evidence item with parsed metadata."""
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM evidence_items WHERE evidence_id = ?;", (evidence_id,)).fetchone()
            if not row:
                return None
            res = dict(row)
            try:
                res["metadata"] = json.loads(res.get("metadata_json") or "{}")
            except Exception:
                res["metadata"] = {}
            res["is_verified"] = bool(res["is_verified"])
            return res

    def list_evidence(self, investigation_id: str) -> List[Dict[str, Any]]:
        """Lists all evidence items registered to an investigation."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_items WHERE investigation_id = ? ORDER BY uploaded_at ASC;",
                (investigation_id,)
            ).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["is_verified"] = bool(item["is_verified"])
                try:
                    item["metadata"] = json.loads(item.get("metadata_json") or "{}")
                except Exception:
                    item["metadata"] = {}
                results.append(item)
            return results

    def update_evidence(self, evidence_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Updates evidence metadata or verification status."""
        set_clauses = []
        params = []
        for k in ("title", "description", "is_verified", "last_verified_at", "sha256_hash", "storage_path", "file_size_bytes"):
            if k in updates:
                set_clauses.append(f"{k} = ?")
                params.append(updates[k])
        if "metadata" in updates:
            set_clauses.append("metadata_json = ?")
            params.append(json.dumps(updates["metadata"]))

        if not set_clauses:
            return self.get_evidence(evidence_id)

        params.append(evidence_id)
        with self.get_connection() as conn:
            conn.execute(
                f"UPDATE evidence_items SET {', '.join(set_clauses)} WHERE evidence_id = ?;",
                params
            )
        return self.get_evidence(evidence_id)

    def create_evidence_version(self, ver: Dict[str, Any]) -> Dict[str, Any]:
        """Creates a new immutable historical version of an evidence item."""
        now = time.time()
        vid = ver.get("version_id") or f"VER-{uuid.uuid4().hex[:8]}"

        with self.get_connection() as conn:
            # Determine next version number
            last_ver = conn.execute(
                "SELECT MAX(version_number) FROM evidence_versions WHERE evidence_id = ?;",
                (ver["evidence_id"],)
            ).fetchone()[0] or 1
            ver_num = last_ver + 1

            conn.execute(
                """
                INSERT INTO evidence_versions (
                    version_id, evidence_id, version_number, storage_path,
                    file_size_bytes, sha256_hash, created_at, created_by, change_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    vid,
                    ver["evidence_id"],
                    ver_num,
                    ver["storage_path"],
                    ver["file_size_bytes"],
                    ver["sha256_hash"],
                    now,
                    ver.get("created_by", "analyst"),
                    ver.get("change_summary", "")
                )
            )
            # Update master record
            conn.execute(
                """
                UPDATE evidence_items
                SET storage_path = ?, file_size_bytes = ?, sha256_hash = ?, last_verified_at = ?
                WHERE evidence_id = ?;
                """,
                (ver["storage_path"], ver["file_size_bytes"], ver["sha256_hash"], now, ver["evidence_id"])
            )
            return {
                "version_id": vid,
                "evidence_id": ver["evidence_id"],
                "version_number": ver_num,
                "storage_path": ver["storage_path"],
                "file_size_bytes": ver["file_size_bytes"],
                "sha256_hash": ver["sha256_hash"],
                "created_at": now,
                "created_by": ver.get("created_by", "analyst"),
                "change_summary": ver.get("change_summary", "")
            }

    def get_evidence_versions(self, evidence_id: str) -> List[Dict[str, Any]]:
        """Retrieves all immutable versions of an evidence item."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_versions WHERE evidence_id = ? ORDER BY version_number ASC;",
                (evidence_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    def add_custody_log(self, cus: Dict[str, Any]) -> Dict[str, Any]:
        """Appends an immutable entry to the chain of custody audit ledger."""
        now = time.time()
        cid = cus.get("custody_id") or f"CUS-{uuid.uuid4().hex[:8]}"

        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO chain_of_custody (
                    custody_id, evidence_id, timestamp, action,
                    actor, sha256_snapshot, verification_status, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    cid,
                    cus["evidence_id"],
                    cus.get("timestamp", now),
                    cus["action"],
                    cus.get("actor", "analyst"),
                    cus["sha256_snapshot"],
                    cus.get("verification_status", "VERIFIED_MATCH"),
                    cus.get("notes", "")
                )
            )
        return {
            "custody_id": cid,
            "evidence_id": cus["evidence_id"],
            "timestamp": cus.get("timestamp", now),
            "action": cus["action"],
            "actor": cus.get("actor", "analyst"),
            "sha256_snapshot": cus["sha256_snapshot"],
            "verification_status": cus.get("verification_status", "VERIFIED_MATCH"),
            "notes": cus.get("notes", "")
        }

    def get_custody_logs(self, evidence_id: str) -> List[Dict[str, Any]]:
        """Retrieves the complete append-only chain of custody for an evidence item."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM chain_of_custody WHERE evidence_id = ? ORDER BY timestamp ASC;",
                (evidence_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ==========================================
    # HYPOTHESES & CONSERVATIVE ATTRIBUTION API
    # ==========================================

    def create_hypothesis(self, hyp: Dict[str, Any]) -> Dict[str, Any]:
        """Creates an attack hypothesis linked to an investigation."""
        now = time.time()
        hid = hyp.get("hypothesis_id") or f"HYP-{int(now)}-{uuid.uuid4().hex[:6]}"

        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO investigation_hypotheses (
                    hypothesis_id, investigation_id, title, attack_family,
                    statement, status, confidence_level, confidence_score,
                    created_at, created_by, updated_at, verdict_rationale
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    hid,
                    hyp["investigation_id"],
                    hyp["title"],
                    hyp.get("attack_family", "INSUFFICIENT_EVIDENCE_FOR_ATTRIBUTION"),
                    hyp["statement"],
                    hyp.get("status", "PROPOSED"),
                    hyp.get("confidence_level", "LOW"),
                    hyp.get("confidence_score", 0.0),
                    hyp.get("created_at", now),
                    hyp.get("created_by", "analyst"),
                    hyp.get("updated_at", now),
                    hyp.get("verdict_rationale", "")
                )
            )
        return self.get_hypothesis(hid)

    def get_hypothesis(self, hypothesis_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single hypothesis with its associated evidence links."""
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM investigation_hypotheses WHERE hypothesis_id = ?;",
                (hypothesis_id,)
            ).fetchone()
            if not row:
                return None
            res = dict(row)
            res["evidence_links"] = self.get_hypothesis_links(hypothesis_id)
            return res

    def update_hypothesis(self, hypothesis_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Updates hypothesis verdict, confidence, or status."""
        set_clauses = []
        params = []
        for k in ("title", "attack_family", "statement", "status", "confidence_level", "confidence_score", "verdict_rationale"):
            if k in updates:
                set_clauses.append(f"{k} = ?")
                params.append(updates[k])

        if not set_clauses:
            return self.get_hypothesis(hypothesis_id)

        set_clauses.append("updated_at = ?")
        params.append(time.time())
        params.append(hypothesis_id)

        with self.get_connection() as conn:
            conn.execute(
                f"UPDATE investigation_hypotheses SET {', '.join(set_clauses)} WHERE hypothesis_id = ?;",
                params
            )
        return self.get_hypothesis(hypothesis_id)

    def list_hypotheses(self, investigation_id: str) -> List[Dict[str, Any]]:
        """Lists all hypotheses for an investigation with their evidence links."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM investigation_hypotheses WHERE investigation_id = ? ORDER BY created_at ASC;",
                (investigation_id,)
            ).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["evidence_links"] = self.get_hypothesis_links(item["hypothesis_id"])
                results.append(item)
            return results

    def link_hypothesis_evidence(self, link: Dict[str, Any]) -> Dict[str, Any]:
        """Links an evidence item or security event to a hypothesis."""
        lid = link.get("link_id") or f"LNK-{uuid.uuid4().hex[:8]}"

        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO hypothesis_evidence_links (
                    link_id, hypothesis_id, evidence_id, event_id,
                    relation_type, weight, reasoning
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    lid,
                    link["hypothesis_id"],
                    link.get("evidence_id"),
                    link.get("event_id"),
                    link.get("relation_type", "SUPPORTS"),
                    link.get("weight", 1.0),
                    link.get("reasoning", "")
                )
            )
        return {
            "link_id": lid,
            "hypothesis_id": link["hypothesis_id"],
            "evidence_id": link.get("evidence_id"),
            "event_id": link.get("event_id"),
            "relation_type": link.get("relation_type", "SUPPORTS"),
            "weight": link.get("weight", 1.0),
            "reasoning": link.get("reasoning", "")
        }

    def get_hypothesis_links(self, hypothesis_id: str) -> List[Dict[str, Any]]:
        """Retrieves all evidence links for a hypothesis."""
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT l.*, e.title as evidence_title, e.sha256_hash as evidence_hash,
                       ev.detector_name as event_detector, ev.decision as event_decision
                FROM hypothesis_evidence_links l
                LEFT JOIN evidence_items e ON l.evidence_id = e.evidence_id
                LEFT JOIN investigation_events ev ON l.event_id = ev.event_id
                WHERE l.hypothesis_id = ?;
                """,
                (hypothesis_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_hypothesis_link(self, link_id: str) -> bool:
        """Removes an evidence link from a hypothesis."""
        with self.get_connection() as conn:
            cur = conn.execute("DELETE FROM hypothesis_evidence_links WHERE link_id = ?;", (link_id,))
            return cur.rowcount > 0

    # ==========================================
    # ANALYST NOTES & REVISION HISTORY API
    # ==========================================

    def create_note(self, note: Dict[str, Any]) -> Dict[str, Any]:
        """Creates an analyst note with initial version history."""
        now = time.time()
        nid = note.get("note_id") or f"NOT-{int(now)}-{uuid.uuid4().hex[:6]}"

        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO analyst_notes (
                    note_id, investigation_id, author, title,
                    content, is_pinned, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    nid,
                    note["investigation_id"],
                    note.get("author", "analyst"),
                    note["title"],
                    note["content"],
                    1 if note.get("is_pinned") else 0,
                    note.get("created_at", now),
                    note.get("updated_at", now)
                )
            )

            # Store Version 1
            conn.execute(
                """
                INSERT INTO analyst_note_versions (
                    version_id, note_id, version_number, content, edited_at, edited_by
                ) VALUES (?, ?, ?, ?, ?, ?);
                """,
                (
                    f"NV-{uuid.uuid4().hex[:8]}",
                    nid,
                    1,
                    note["content"],
                    now,
                    note.get("author", "analyst")
                )
            )
        return self.get_note(nid)

    def get_note(self, note_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single note."""
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM analyst_notes WHERE note_id = ?;", (note_id,)).fetchone()
            if not row:
                return None
            res = dict(row)
            res["is_pinned"] = bool(res["is_pinned"])
            return res

    def update_note(self, note_id: str, content: str, edited_by: str) -> Optional[Dict[str, Any]]:
        """Updates note content and records an immutable historical revision."""
        now = time.time()
        with self.get_connection() as conn:
            last_ver = conn.execute(
                "SELECT MAX(version_number) FROM analyst_note_versions WHERE note_id = ?;",
                (note_id,)
            ).fetchone()[0] or 1
            next_ver = last_ver + 1

            conn.execute(
                """
                INSERT INTO analyst_note_versions (
                    version_id, note_id, version_number, content, edited_at, edited_by
                ) VALUES (?, ?, ?, ?, ?, ?);
                """,
                (f"NV-{uuid.uuid4().hex[:8]}", note_id, next_ver, content, now, edited_by)
            )

            conn.execute(
                "UPDATE analyst_notes SET content = ?, updated_at = ? WHERE note_id = ?;",
                (content, now, note_id)
            )
        return self.get_note(note_id)

    def get_notes(self, investigation_id: str) -> List[Dict[str, Any]]:
        """Retrieves all notes for an investigation."""
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM analyst_notes
                WHERE investigation_id = ?
                ORDER BY is_pinned DESC, updated_at DESC;
                """,
                (investigation_id,)
            ).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["is_pinned"] = bool(item["is_pinned"])
                results.append(item)
            return results

    def get_note_versions(self, note_id: str) -> List[Dict[str, Any]]:
        """Retrieves version revision history for a note."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM analyst_note_versions WHERE note_id = ? ORDER BY version_number ASC;",
                (note_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ==========================================
    # INVESTIGATION AUDIT LOG API
    # ==========================================

    def add_audit_log(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """Appends an immutable audit event for governance and compliance."""
        now = time.time()
        lid = entry.get("log_id") or f"LOG-{uuid.uuid4().hex[:8]}"
        details_json = json.dumps(entry.get("details") or {}) if isinstance(entry.get("details"), dict) else entry.get("details_json", "{}")

        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO investigation_audit_log (
                    log_id, investigation_id, timestamp, actor,
                    action, entity_type, entity_id, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    lid,
                    entry["investigation_id"],
                    entry.get("timestamp", now),
                    entry.get("actor", "system"),
                    entry["action"],
                    entry.get("entity_type", "INVESTIGATION"),
                    entry.get("entity_id"),
                    details_json
                )
            )
        return {
            "log_id": lid,
            "investigation_id": entry["investigation_id"],
            "timestamp": entry.get("timestamp", now),
            "actor": entry.get("actor", "system"),
            "action": entry["action"],
            "entity_type": entry.get("entity_type", "INVESTIGATION"),
            "entity_id": entry.get("entity_id"),
            "details": entry.get("details", {})
        }

    def get_audit_logs(self, investigation_id: str) -> List[Dict[str, Any]]:
        """Retrieves the complete immutable audit trail for an investigation."""
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM investigation_audit_log
                WHERE investigation_id = ?
                ORDER BY timestamp ASC;
                """,
                (investigation_id,)
            ).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                try:
                    item["details"] = json.loads(item.get("details_json") or "{}")
                except Exception:
                    item["details"] = {}
                results.append(item)
            return results

    # ==========================================
    # FORENSIC REPORTS (JSON & CSV IMMUTABLE SNAPSHOTS)
    # ==========================================

    def create_report(self, rep: Dict[str, Any]) -> Dict[str, Any]:
        """Persists a generated forensic report snapshot (JSON or CSV)."""
        now = time.time()
        rid = rep.get("report_id") or f"REP-{int(now)}-{uuid.uuid4().hex[:6]}"
        snap_json = json.dumps(rep.get("snapshot_data") or {}) if isinstance(rep.get("snapshot_data"), dict) else rep.get("snapshot_data_json", "{}")
        meta_json = json.dumps(rep.get("metadata") or {}) if isinstance(rep.get("metadata"), dict) else rep.get("metadata_json", "{}")

        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO forensic_reports (
                    report_id, investigation_id, title, report_type,
                    generated_at, generated_by, file_format, file_path,
                    file_size_bytes, sha256_hash, snapshot_data_json, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    rid,
                    rep["investigation_id"],
                    rep["title"],
                    rep.get("report_type", "EXECUTIVE_SUMMARY"),
                    rep.get("generated_at", now),
                    rep.get("generated_by", "analyst"),
                    rep.get("file_format", "JSON"),
                    rep["file_path"],
                    rep["file_size_bytes"],
                    rep["sha256_hash"],
                    snap_json,
                    meta_json
                )
            )
        return self.get_report(rid)

    def get_report(self, report_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single forensic report record."""
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM forensic_reports WHERE report_id = ?;", (report_id,)).fetchone()
            if not row:
                return None
            res = dict(row)
            try:
                res["snapshot_data"] = json.loads(res.get("snapshot_data_json") or "{}")
            except Exception:
                res["snapshot_data"] = {}
            try:
                res["metadata"] = json.loads(res.get("metadata_json") or "{}")
            except Exception:
                res["metadata"] = {}
            return res

    def list_reports(self, investigation_id: str) -> List[Dict[str, Any]]:
        """Lists all reports generated for an investigation."""
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT report_id, investigation_id, title, report_type, generated_at,
                       generated_by, file_format, file_path, file_size_bytes, sha256_hash
                FROM forensic_reports
                WHERE investigation_id = ?
                ORDER BY generated_at DESC;
                """,
                (investigation_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ==========================================
    # PHASE 5.8.4 SHADOW EVALUATION API
    # ==========================================

    def record_shadow_evaluation(self, r: Dict[str, Any]) -> int:
        """Records a single shadow evaluation comparative inference result."""
        now = time.time()
        with self.get_connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO shadow_evaluations (
                    session_id, capture_source, timestamp, packet_id,
                    prod_score, prod_is_anomaly, prod_threshold,
                    prod_channel_disrupted, prod_channel_state, prod_arbitration_decision,
                    prod_is_alert, prod_model_version, prod_model_hash,
                    exp04_score, exp04_is_anomaly, exp04_threshold,
                    exp04_model_version, exp04_model_hash, exp04_schema_version,
                    is_divergent, divergence_type, score_delta, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    r.get("session_id"),
                    r.get("capture_source", "live"),
                    r.get("timestamp", now),
                    r.get("packet_id"),
                    float(r.get("prod_score", 0.0)),
                    1 if r.get("prod_is_anomaly") else 0,
                    float(r.get("prod_threshold", -0.089914)),
                    1 if r.get("prod_channel_disrupted") else 0,
                    str(r.get("prod_channel_state", "NORMAL")),
                    str(r.get("prod_arbitration_decision", "NORMAL")),
                    1 if r.get("prod_is_alert") else 0,
                    str(r.get("prod_model_version", "1.0-Phase3.2")),
                    r.get("prod_model_hash"),
                    float(r.get("exp04_score", 0.0)),
                    1 if r.get("exp04_is_anomaly") else 0,
                    float(r.get("exp04_threshold", -0.077281)),
                    str(r.get("exp04_model_version", "1.0-EXP04-Ablated-36feat")),
                    r.get("exp04_model_hash"),
                    str(r.get("exp04_schema_version", "1.0-EXP04-36FEAT")),
                    1 if r.get("is_divergent") else 0,
                    str(r.get("divergence_type", "AGREEMENT")),
                    float(r.get("score_delta", 0.0)),
                    now
                )
            )
            return cur.lastrowid

    def record_shadow_evaluations_batch(self, records: List[Dict[str, Any]]) -> int:
        """Batch inserts shadow evaluation comparative records."""
        if not records:
            return 0
        now = time.time()
        rows = [
            (
                r.get("session_id"),
                r.get("capture_source", "live"),
                r.get("timestamp", now),
                r.get("packet_id"),
                float(r.get("prod_score", 0.0)),
                1 if r.get("prod_is_anomaly") else 0,
                float(r.get("prod_threshold", -0.089914)),
                1 if r.get("prod_channel_disrupted") else 0,
                str(r.get("prod_channel_state", "NORMAL")),
                str(r.get("prod_arbitration_decision", "NORMAL")),
                1 if r.get("prod_is_alert") else 0,
                str(r.get("prod_model_version", "1.0-Phase3.2")),
                r.get("prod_model_hash"),
                float(r.get("exp04_score", 0.0)),
                1 if r.get("exp04_is_anomaly") else 0,
                float(r.get("exp04_threshold", -0.077281)),
                str(r.get("exp04_model_version", "1.0-EXP04-Ablated-36feat")),
                r.get("exp04_model_hash"),
                str(r.get("exp04_schema_version", "1.0-EXP04-36FEAT")),
                1 if r.get("is_divergent") else 0,
                str(r.get("divergence_type", "AGREEMENT")),
                float(r.get("score_delta", 0.0)),
                now
            )
            for r in records
        ]
        with self.get_connection() as conn:
            conn.executemany(
                """
                INSERT INTO shadow_evaluations (
                    session_id, capture_source, timestamp, packet_id,
                    prod_score, prod_is_anomaly, prod_threshold,
                    prod_channel_disrupted, prod_channel_state, prod_arbitration_decision,
                    prod_is_alert, prod_model_version, prod_model_hash,
                    exp04_score, exp04_is_anomaly, exp04_threshold,
                    exp04_model_version, exp04_model_hash, exp04_schema_version,
                    is_divergent, divergence_type, score_delta, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                rows
            )
        return len(rows)

    def get_shadow_evaluations(
        self,
        limit: int = 100,
        offset: int = 0,
        session_id: Optional[str] = None,
        divergent_only: bool = False
    ) -> List[Dict[str, Any]]:
        """Retrieves paginated shadow evaluation comparative records."""
        query = "SELECT * FROM shadow_evaluations WHERE 1=1"
        params: List[Any] = []
        if session_id:
            query += " AND session_id = ?"
            params.append(session_id)
        if divergent_only:
            query += " AND is_divergent = 1"
        query += " ORDER BY id DESC LIMIT ? OFFSET ?;"
        params.extend([limit, offset])

        with self.get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    def get_shadow_summary(self, session_id: Optional[str] = None) -> Dict[str, Any]:
        """Calculates aggregated shadow comparative metrics."""
        where = "WHERE 1=1"
        params: List[Any] = []
        if session_id:
            where += " AND session_id = ?"
            params.append(session_id)

        with self.get_connection() as conn:
            row = conn.execute(
                f"""
                SELECT
                    COUNT(*) as total_frames,
                    SUM(is_divergent) as total_divergent,
                    SUM(CASE WHEN divergence_type = 'PROD_ONLY' THEN 1 ELSE 0 END) as prod_only_anomalies,
                    SUM(CASE WHEN divergence_type = 'EXP04_ONLY' THEN 1 ELSE 0 END) as exp04_only_anomalies,
                    SUM(prod_is_anomaly) as prod_anomalies_total,
                    SUM(exp04_is_anomaly) as exp04_anomalies_total,
                    AVG(score_delta) as avg_score_delta
                FROM shadow_evaluations
                {where};
                """,
                params
            ).fetchone()

            tot = row["total_frames"] if row and row["total_frames"] else 0
            div = row["total_divergent"] if row and row["total_divergent"] else 0
            agree = tot - div
            agreement_pct = (agree / tot * 100.0) if tot > 0 else 100.0

            return {
                "total_frames": tot,
                "total_divergent": div,
                "agreement_rate_pct": round(agreement_pct, 2),
                "prod_only_anomalies": row["prod_only_anomalies"] if row and row["prod_only_anomalies"] else 0,
                "exp04_only_anomalies": row["exp04_only_anomalies"] if row and row["exp04_only_anomalies"] else 0,
                "prod_anomalies_total": row["prod_anomalies_total"] if row and row["prod_anomalies_total"] else 0,
                "exp04_anomalies_total": row["exp04_anomalies_total"] if row and row["exp04_anomalies_total"] else 0,
                "avg_score_delta": round(float(row["avg_score_delta"] or 0.0), 6)
            }

    # ==========================================
    # PHASE 5.9.1: ADVANCED ALERT MANAGEMENT API
    # ==========================================

    def get_registered_analysts(self) -> List[str]:
        """Retrieves list of registered analysts from system_settings."""
        val = self.get_setting("registered_analysts")
        default_analysts = ["SOC Analyst", "Analyst Alice", "Analyst Bob", "Tier 2 Lead", "Forensic Specialist"]
        if not val:
            return default_analysts
        try:
            parsed = json.loads(val)
            if isinstance(parsed, list) and all(isinstance(x, str) for x in parsed):
                return parsed
            return default_analysts
        except Exception:
            return default_analysts

    def insert_alert(self, alert_data: Dict[str, Any]) -> Optional[str]:
        """
        Idempotently inserts an operational alert for an eligible event into alert_management.
        Requires rule_decision == 'ATTACK_ALERT' and is_suppressed == 0.
        """
        event_id = alert_data.get("event_id")
        if not event_id:
            raise ValueError("Alert requires a valid event_id.")

        # Ensure source event exists and is strictly eligible
        event = self.get_event(event_id)
        if not event:
            raise ValueError(f"Event '{event_id}' does not exist in investigation_events.")
        if event.get("decision") != "ATTACK_ALERT" or event.get("is_suppressed", False):
            raise ValueError(
                f"Event '{event_id}' is not eligible for alert management "
                f"(decision='{event.get('decision')}', is_suppressed={event.get('is_suppressed')})."
            )

        now = time.time()
        alert_id = alert_data.get("alert_id") or f"ALT-{int(now)}-{uuid.uuid4().hex[:8]}"
        status = alert_data.get("status", "NEW").upper().strip()
        severity = alert_data.get("severity", "MEDIUM").upper().strip()
        orig_sev = alert_data.get("original_severity", severity).upper().strip()
        explanation = alert_data.get("explanation", "Operational Anomaly Alert")
        confidence = alert_data.get("confidence")
        score = float(alert_data.get("anomaly_score", event.get("anomaly_score", 0.0)))
        threshold = float(alert_data.get("threshold", -0.089914))
        detector = alert_data.get("detector_name", event.get("detector_name", "WiFiIsolationForest"))

        with self.get_connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO alert_management (
                    alert_id, event_id, rule_decision, detector_name,
                    anomaly_score, threshold, status, severity,
                    original_severity, explanation, confidence,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(event_id) DO NOTHING;
                """,
                (
                    alert_id, event_id, "ATTACK_ALERT", detector,
                    score, threshold, status, severity,
                    orig_sev, explanation, confidence,
                    alert_data.get("created_at", now), now
                )
            )
            if cur.rowcount > 0:
                hist_id = f"ASH-{uuid.uuid4().hex[:8]}"
                conn.execute(
                    """
                    INSERT INTO alert_status_history (
                        history_id, alert_id, from_status, to_status,
                        changed_at, changed_by, reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (hist_id, alert_id, status, status, now, "system", "Initial ingestion")
                )
                return alert_id
            else:
                existing = self.get_alert_by_event(event_id)
                return existing["alert_id"] if existing else None

    def get_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves an alert by ID with event context and dynamically calculated notes count."""
        with self.get_connection() as conn:
            row = conn.execute(
                """
                SELECT 
                    a.*,
                    (SELECT COUNT(*) FROM alert_notes WHERE alert_notes.alert_id = a.alert_id) AS notes_count,
                    e.timestamp AS event_timestamp,
                    e.capture_source,
                    e.transmitter,
                    e.src_ip,
                    e.dst_ip,
                    e.dst_port,
                    e.protocol,
                    e.forensic_reason,
                    e.evidence_json,
                    e.metadata_json,
                    e.is_suppressed
                FROM alert_management a
                JOIN investigation_events e ON a.event_id = e.event_id
                WHERE a.alert_id = ?;
                """,
                (alert_id,)
            ).fetchone()
            if not row:
                return None
            res = dict(row)
            try:
                res["evidence"] = json.loads(res.get("evidence_json") or "{}")
            except Exception:
                res["evidence"] = {}
            try:
                res["metadata"] = json.loads(res.get("metadata_json") or "{}")
            except Exception:
                res["metadata"] = {}
            return res

    def get_alert_by_event(self, event_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves an alert by associated event ID."""
        with self.get_connection() as conn:
            row = conn.execute(
                """
                SELECT 
                    a.*,
                    (SELECT COUNT(*) FROM alert_notes WHERE alert_notes.alert_id = a.alert_id) AS notes_count,
                    e.timestamp AS event_timestamp,
                    e.capture_source,
                    e.transmitter,
                    e.src_ip,
                    e.dst_ip,
                    e.dst_port,
                    e.protocol,
                    e.forensic_reason,
                    e.evidence_json,
                    e.metadata_json,
                    e.is_suppressed
                FROM alert_management a
                JOIN investigation_events e ON a.event_id = e.event_id
                WHERE a.event_id = ?;
                """,
                (event_id,)
            ).fetchone()
            if not row:
                return None
            res = dict(row)
            try:
                res["evidence"] = json.loads(res.get("evidence_json") or "{}")
            except Exception:
                res["evidence"] = {}
            try:
                res["metadata"] = json.loads(res.get("metadata_json") or "{}")
            except Exception:
                res["metadata"] = {}
            return res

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
        """
        Lists alerts with filtering, text search, dynamic notes count, and pagination.
        Returns (alerts_list, total_count).
        """
        where_clauses = ["1=1"]
        params: List[Any] = []

        if status:
            where_clauses.append("a.status = ?")
            params.append(status.upper().strip())
        if severity:
            where_clauses.append("a.severity = ?")
            params.append(severity.upper().strip())
        if assigned_to:
            if assigned_to.upper() == "UNASSIGNED":
                where_clauses.append("a.assigned_to IS NULL")
            else:
                where_clauses.append("a.assigned_to = ?")
                params.append(assigned_to.strip())
        if start_time is not None:
            where_clauses.append("a.created_at >= ?")
            params.append(float(start_time))
        if end_time is not None:
            where_clauses.append("a.created_at <= ?")
            params.append(float(end_time))
        if search:
            s = f"%{search.strip()}%"
            where_clauses.append(
                "(a.alert_id LIKE ? OR a.event_id LIKE ? OR a.explanation LIKE ? "
                "OR e.transmitter LIKE ? OR e.src_ip LIKE ? OR e.dst_ip LIKE ? "
                "OR e.forensic_reason LIKE ?)"
            )
            params.extend([s, s, s, s, s, s, s])

        where_sql = " AND ".join(where_clauses)

        with self.get_connection() as conn:
            count_query = f"""
                SELECT COUNT(*) as total 
                FROM alert_management a
                JOIN investigation_events e ON a.event_id = e.event_id
                WHERE {where_sql};
            """
            count_row = conn.execute(count_query, params).fetchone()
            total = count_row["total"] if count_row else 0

            data_query = f"""
                SELECT 
                    a.*,
                    (SELECT COUNT(*) FROM alert_notes WHERE alert_notes.alert_id = a.alert_id) AS notes_count,
                    e.timestamp AS event_timestamp,
                    e.capture_source,
                    e.transmitter,
                    e.src_ip,
                    e.dst_ip,
                    e.dst_port,
                    e.protocol,
                    e.forensic_reason
                FROM alert_management a
                JOIN investigation_events e ON a.event_id = e.event_id
                WHERE {where_sql}
                ORDER BY a.created_at DESC
                LIMIT ? OFFSET ?;
            """
            data_params = params + [max(1, limit), max(0, offset)]
            rows = conn.execute(data_query, data_params).fetchall()
            return [dict(r) for r in rows], total

    def get_alerts_overview(self) -> Dict[str, Any]:
        """Calculates real-time alert counts by status, severity, and assignment."""
        with self.get_connection() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) as total_alerts,
                    SUM(CASE WHEN status = 'NEW' THEN 1 ELSE 0 END) as new_count,
                    SUM(CASE WHEN status = 'ACKNOWLEDGED' THEN 1 ELSE 0 END) as acknowledged_count,
                    SUM(CASE WHEN status = 'INVESTIGATING' THEN 1 ELSE 0 END) as investigating_count,
                    SUM(CASE WHEN status = 'RESOLVED' THEN 1 ELSE 0 END) as resolved_count,
                    SUM(CASE WHEN status = 'DISMISSED' THEN 1 ELSE 0 END) as dismissed_count,
                    SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) as critical_count,
                    SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END) as high_count,
                    SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END) as medium_count,
                    SUM(CASE WHEN severity = 'LOW' THEN 1 ELSE 0 END) as low_count,
                    SUM(CASE WHEN severity = 'INFORMATIONAL' THEN 1 ELSE 0 END) as informational_count,
                    SUM(CASE WHEN assigned_to IS NULL THEN 1 ELSE 0 END) as unassigned_count
                FROM alert_management;
                """
            ).fetchone()

            if not row:
                return {
                    "total_alerts": 0,
                    "new_count": 0,
                    "acknowledged_count": 0,
                    "investigating_count": 0,
                    "resolved_count": 0,
                    "dismissed_count": 0,
                    "critical_count": 0,
                    "high_count": 0,
                    "medium_count": 0,
                    "low_count": 0,
                    "informational_count": 0,
                    "unassigned_count": 0,
                }
            return {k: (row[k] or 0) for k in row.keys()}

    def update_alert_status(
        self,
        alert_id: str,
        new_status: str,
        changed_by: str,
        reason: Optional[str] = None,
        resolution_notes: Optional[str] = None,
        dismissal_reason: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Transitions alert status adhering strictly to the AlertLifecycleManager state machine.
        Idempotent if status is already target. Appends audit entry into alert_status_history.
        """
        from src.alerts.alert_lifecycle import AlertLifecycleManager

        alert = self.get_alert(alert_id)
        if not alert:
            return None

        current_status = alert["status"]
        is_changed = AlertLifecycleManager.validate_transition(current_status, new_status)
        if not is_changed:
            return alert  # Idempotent no-op

        target_status = new_status.upper().strip()
        now = time.time()

        updates = ["status = ?", "updated_at = ?"]
        params: List[Any] = [target_status, now]

        if target_status == "ACKNOWLEDGED":
            updates.extend(["acknowledged_at = ?", "acknowledged_by = ?"])
            params.extend([now, changed_by])
        elif target_status == "RESOLVED":
            closure_notes = (resolution_notes or reason or "").strip()
            if not closure_notes:
                raise ValueError("Transition to 'RESOLVED' status requires mandatory, non-empty resolution notes or rationale.")
            updates.extend(["resolved_at = ?", "resolved_by = ?", "resolution_notes = ?"])
            params.extend([now, changed_by, closure_notes])
        elif target_status == "DISMISSED":
            closure_notes = (dismissal_reason or reason or "").strip()
            if not closure_notes:
                raise ValueError("Transition to 'DISMISSED' status requires mandatory, non-empty dismissal reason or rationale.")
            updates.extend(["dismissed_at = ?", "dismissed_by = ?", "dismissal_reason = ?"])
            params.extend([now, changed_by, closure_notes])

        params.append(alert_id)

        with self.get_connection() as conn:
            conn.execute(
                f"UPDATE alert_management SET {', '.join(updates)} WHERE alert_id = ?;",
                params
            )
            hist_id = f"ASH-{uuid.uuid4().hex[:8]}"
            conn.execute(
                """
                INSERT INTO alert_status_history (
                    history_id, alert_id, from_status, to_status,
                    changed_at, changed_by, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (hist_id, alert_id, current_status, target_status, now, changed_by, reason or "")
            )

        return self.get_alert(alert_id)

    def override_alert_severity(
        self,
        alert_id: str,
        new_severity: str,
        changed_by: str,
        reason: str
    ) -> Optional[Dict[str, Any]]:
        """
        Manually overrides alert severity. Requires non-empty reason.
        Appends entry into alert_severity_history.
        """
        from src.alerts.severity_policy import SeverityPolicyEngine

        SeverityPolicyEngine.validate_override(new_severity, reason)

        alert = self.get_alert(alert_id)
        if not alert:
            return None

        current_severity = alert["severity"]
        target_severity = new_severity.upper().strip()
        now = time.time()

        with self.get_connection() as conn:
            conn.execute(
                """
                UPDATE alert_management
                SET severity = ?,
                    severity_override_reason = ?,
                    severity_overridden_at = ?,
                    severity_overridden_by = ?,
                    updated_at = ?
                WHERE alert_id = ?;
                """,
                (target_severity, reason.strip(), now, changed_by, now, alert_id)
            )
            hist_id = f"ASEH-{uuid.uuid4().hex[:8]}"
            conn.execute(
                """
                INSERT INTO alert_severity_history (
                    history_id, alert_id, from_severity, to_severity,
                    changed_at, changed_by, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (hist_id, alert_id, current_severity, target_severity, now, changed_by, reason.strip())
            )

        return self.get_alert(alert_id)

    def assign_alert(
        self,
        alert_id: str,
        assignee: Optional[str],
        assigned_by: str,
        notes: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Assigns or unassigns an alert to a registered analyst.
        Appends entry to alert_assignment_history.
        """
        alert = self.get_alert(alert_id)
        if not alert:
            return None

        registered = self.get_registered_analysts()
        cleaned_assignee = assignee.strip() if assignee else None
        if cleaned_assignee and cleaned_assignee not in registered:
            raise ValueError(f"Analyst '{cleaned_assignee}' is not in the registered analysts roster: {registered}")

        from_analyst = alert["assigned_to"]
        now = time.time()

        with self.get_connection() as conn:
            conn.execute(
                """
                UPDATE alert_management
                SET assigned_to = ?,
                    assigned_at = ?,
                    assigned_by = ?,
                    updated_at = ?
                WHERE alert_id = ?;
                """,
                (cleaned_assignee, now if cleaned_assignee else None, assigned_by if cleaned_assignee else None, now, alert_id)
            )
            hist_id = f"AAH-{uuid.uuid4().hex[:8]}"
            conn.execute(
                """
                INSERT INTO alert_assignment_history (
                    history_id, alert_id, from_analyst, to_analyst,
                    changed_at, changed_by, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (hist_id, alert_id, from_analyst, cleaned_assignee or "UNASSIGNED", now, assigned_by, notes or "")
            )

        return self.get_alert(alert_id)

    def get_alert_history(self, alert_id: str) -> List[Dict[str, Any]]:
        """
        Retrieves complete chronological audit timeline of status changes,
        severity overrides, and assignment updates for an alert.
        """
        events: List[Dict[str, Any]] = []
        with self.get_connection() as conn:
            sh_rows = conn.execute(
                "SELECT * FROM alert_status_history WHERE alert_id = ? ORDER BY changed_at ASC;",
                (alert_id,)
            ).fetchall()
            for r in sh_rows:
                events.append({
                    "history_type": "STATUS_CHANGE",
                    "id": r["history_id"],
                    "from": r["from_status"],
                    "to": r["to_status"],
                    "changed_at": r["changed_at"],
                    "changed_by": r["changed_by"],
                    "reason": r["reason"]
                })

            seh_rows = conn.execute(
                "SELECT * FROM alert_severity_history WHERE alert_id = ? ORDER BY changed_at ASC;",
                (alert_id,)
            ).fetchall()
            for r in seh_rows:
                events.append({
                    "history_type": "SEVERITY_OVERRIDE",
                    "id": r["history_id"],
                    "from": r["from_severity"],
                    "to": r["to_severity"],
                    "changed_at": r["changed_at"],
                    "changed_by": r["changed_by"],
                    "reason": r["reason"]
                })

            ah_rows = conn.execute(
                "SELECT * FROM alert_assignment_history WHERE alert_id = ? ORDER BY changed_at ASC;",
                (alert_id,)
            ).fetchall()
            for r in ah_rows:
                events.append({
                    "history_type": "ASSIGNMENT_CHANGE",
                    "id": r["history_id"],
                    "from": r["from_analyst"],
                    "to": r["to_analyst"],
                    "changed_at": r["changed_at"],
                    "changed_by": r["changed_by"],
                    "notes": r["notes"]
                })

        events.sort(key=lambda x: x["changed_at"])
        return events

    def create_alert_note(
        self,
        alert_id: str,
        author: str,
        content: str,
        is_pinned: bool = False
    ) -> Dict[str, Any]:
        """
        Creates a new version-controlled note on an alert.
        Inserts baseline revision (version 1) into alert_note_versions.
        """
        if not content or not content.strip():
            raise ValueError("Note content cannot be empty.")

        now = time.time()
        note_id = f"ANT-{int(now)}-{uuid.uuid4().hex[:6]}"
        ver_id = f"ANV-{uuid.uuid4().hex[:8]}"

        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO alert_notes (
                    note_id, alert_id, author, content, is_pinned, version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (note_id, alert_id, author.strip(), content.strip(), 1 if is_pinned else 0, 1, now, now)
            )
            conn.execute(
                """
                INSERT INTO alert_note_versions (
                    version_id, note_id, version_number, author, content, created_at, change_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (ver_id, note_id, 1, author.strip(), content.strip(), now, "Initial note creation")
            )

        return {
            "note_id": note_id,
            "alert_id": alert_id,
            "author": author.strip(),
            "content": content.strip(),
            "is_pinned": bool(is_pinned),
            "version": 1,
            "created_at": now,
            "updated_at": now
        }

    def update_alert_note(
        self,
        note_id: str,
        author: str,
        new_content: str,
        change_summary: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Updates an existing note and creates an immutable version snapshot.
        """
        if not new_content or not new_content.strip():
            raise ValueError("Note content cannot be empty.")

        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM alert_notes WHERE note_id = ?;", (note_id,)).fetchone()
            if not row:
                return None

            new_ver = row["version"] + 1
            now = time.time()
            ver_id = f"ANV-{uuid.uuid4().hex[:8]}"

            conn.execute(
                """
                UPDATE alert_notes
                SET content = ?, author = ?, version = ?, updated_at = ?
                WHERE note_id = ?;
                """,
                (new_content.strip(), author.strip(), new_ver, now, note_id)
            )
            conn.execute(
                """
                INSERT INTO alert_note_versions (
                    version_id, note_id, version_number, author, content, created_at, change_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (ver_id, note_id, new_ver, author.strip(), new_content.strip(), now, change_summary or "Edited note")
            )

            updated_row = conn.execute("SELECT * FROM alert_notes WHERE note_id = ?;", (note_id,)).fetchone()
            return dict(updated_row)

    def get_alert_notes(self, alert_id: str) -> List[Dict[str, Any]]:
        """Retrieves all notes for an alert ordered by pinned status and timestamp."""
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM alert_notes
                WHERE alert_id = ?
                ORDER BY is_pinned DESC, created_at DESC;
                """,
                (alert_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_alert_note_versions(self, note_id: str) -> List[Dict[str, Any]]:
        """Retrieves full version revision history for a note."""
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM alert_note_versions
                WHERE note_id = ?
                ORDER BY version_number DESC;
                """,
                (note_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    def backfill_eligible_alerts(self, limit: int = 500) -> int:
        """
        Idempotently backfills unmanaged eligible production ATTACK_ALERT events into alert_management.
        Bounded to min(limit, 500) records. Strictly excludes NORMAL, VICTIM_DEGRADED, UNCERTAIN,
        and suppressed events.
        """
        limit = min(max(1, int(limit)), 500)
        from src.alerts.severity_policy import SeverityPolicyEngine

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT * FROM investigation_events
                WHERE decision = 'ATTACK_ALERT'
                  AND is_suppressed = 0
                  AND event_id NOT IN (SELECT event_id FROM alert_management)
                ORDER BY timestamp ASC
                LIMIT ?;
                """,
                (limit,)
            )
            rows = cursor.fetchall()
            if not rows:
                return 0

            count = 0
            now = time.time()
            for r in rows:
                ev = dict(r)
                ev["is_suppressed"] = bool(ev["is_suppressed"])
                try:
                    ev["evidence"] = json.loads(ev.get("evidence_json") or "{}")
                except Exception:
                    ev["evidence"] = {}

                sev, expl, conf = SeverityPolicyEngine.evaluate_severity(ev)
                alert_id = f"ALT-{int(now)}-{uuid.uuid4().hex[:8]}"
                threshold = float(ev.get("evidence", {}).get("threshold", -0.089914))

                cursor.execute(
                    """
                    INSERT INTO alert_management (
                        alert_id, event_id, rule_decision, detector_name,
                        anomaly_score, threshold, status, severity,
                        original_severity, explanation, confidence,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(event_id) DO NOTHING;
                    """,
                    (
                        alert_id,
                        ev["event_id"],
                        ev["decision"],
                        ev["detector_name"],
                        float(ev["anomaly_score"]),
                        threshold,
                        "NEW",
                        sev,
                        sev,
                        expl,
                        conf,
                        ev["timestamp"],
                        now
                    )
                )
                if cursor.rowcount > 0:
                    count += 1
                    hist_id = f"ASH-{uuid.uuid4().hex[:8]}"
                    cursor.execute(
                        """
                        INSERT INTO alert_status_history (
                            history_id, alert_id, from_status, to_status,
                            changed_at, changed_by, reason
                        ) VALUES (?, ?, ?, ?, ?, ?, ?);
                        """,
                        (hist_id, alert_id, "NEW", "NEW", now, "system", "Initial backfill ingestion")
                    )

            return count

