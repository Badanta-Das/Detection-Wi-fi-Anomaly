# PHASE 5.6 INITIAL ARCHITECTURE, CODE AUDIT & FORENSIC SPECIFICATION REPORT

**System**: Wi-Fi Network Anomaly Detection System (Cybersecurity SOC Dashboard)  
**Date**: November 15, 2026  
**Auditor**: Senior Cybersecurity Architect, SOC Forensic Specialist & Software Engineer  
**Status**: AUDIT COMPLETE — BASELINE CONFIRMED  
**Phase 5.5 Cryptographic Verification**: PASS (All 4 artifacts verified, exit code 0)  
**Full Regression Test Suite**: PASS (129/129 passing tests)  

---

## 1. CODE DIFF AUDIT (+275 / -397 INVESTIGATION)

### 1.1 File Identification & Provenance
During Phase 5.5 finalization, an edit of `+275` lines added and `-397` lines removed appeared in the workspace. A comprehensive line-by-line inspection of all git-level edits and transcript steps was executed.

- **Exact File Modified**: `reports/phase5/phase5_5_model_evaluation_report.md` (Markdown documentation artifact).
- **Zero Source Code Impact**: No files in `src/`, `tests/`, `models/`, or `data/` were modified as part of this diff.
- **Context of Change**: In Step 3022, an initial implementation summary was generated. In Step 3205, the user directed a formal read-only integrity audit to investigate historical model hashes and live browser verification. The report was rewritten to document the root cause of the historical hash documentation artifact and assign a `CONDITIONAL PASS` audit status. In Step 3373, the report was finalized as a formal `PASS` upon cryptographic manifest establishment and real-browser verification.

### 1.2 Inspection of Deleted Sections for Regressions
Every deleted section of `reports/phase5/phase5_5_model_evaluation_report.md` was inspected:
1. *Overview of models and gaps*: Removed preliminary draft notes; replaced with formal audit definitions.
2. *Draft ASCII architecture diagram*: Refined and standardized into tabular architecture matrices.
3. *Phase 5.5 file summary table*: Restructured into the permanent artifact matrix.
4. *Confusion matrix mathematical definitions*: Consolidated into the permanent verification tables.
5. *Draft dual-level arbitration analysis*: Migrated into the formal evaluation sections.
6. *Historical placeholder hashes*: The old draft documented placeholder hash strings (`82b4a539b5fa...`) originating from Phase 5.4 notes. These were deleted and replaced with the verified disk hashes recorded in `reports/phase5/phase5_5_integrity_manifest.json`.

**Audit Conclusion**: Zero functional regressions. No production code, models, scalers, thresholds, or test logic were removed or altered.

---

## 2. PRE-IMPLEMENTATION CRYPTOGRAPHIC INTEGRITY CHECK

Prior to beginning Phase 5.6 implementation, `scripts/verify_phase5_5_integrity.py` was executed directly against disk artifacts:

- **Level A Model** (`models/iforest_42feat.joblib`):  
  `SHA-256: 497e42ca28cae4928d83aba8cb1f6eacc0f48cd23f13aff53fad3d63326d0e75` (1,430,580 bytes) — **VERIFIED**
- **Level B Model** (`models/channel_detector_7feat.joblib`):  
  `SHA-256: 640aa7e6984894a2b1cbe5c4a33594ffd1448a48e3c5b02b008306f441b22e85` (740,738 bytes) — **VERIFIED**
- **Level A Preprocessor** (`models/preprocessor_42feat.joblib`):  
  `SHA-256: 4b31319a979c717f561e330ad756595b1e59ed4efc47932b0fa40be848be65d8` (5,784 bytes) — **VERIFIED**
- **Level B Preprocessor** (`models/preprocessor_7feat.joblib`):  
  `SHA-256: b7a6fcede2228e76d4710558adbe36302fb4757329dfa41b96356f8a7926b1a9` (1,611 bytes) — **VERIFIED**
- **Calibrated Decision Boundaries**: $\tau_A = -0.089914, \quad \tau_B = -0.112306$ — **VERIFIED**
- **Feature Schemas**: 42 (Level A), 7 (Level B), 49 (Combined), 19 (Host-IP) — **VERIFIED**

**Result**: Cryptographic invariance confirmed (100% match with permanent manifest).

---

## 3. CONFIRMATION OF EXISTING PHASE 5.1–5.5 FUNCTIONALITY

The full regression test suite was executed via `python -m unittest discover -s tests -p "test_*.py"`:

```
Ran 129 tests in 40.812s
OK
```

### Passing Test Breakdown
- `tests/test_phase5_5_model_evaluation.py`: 18 tests passing
- `tests/test_phase5_4_pcap_dataset.py`: 23 tests passing
- `tests/test_pcap_encapsulation_and_integrity.py`: 7 tests passing
- `tests/test_phase5_3_live_monitoring.py`: 16 tests passing
- `tests/test_phase5_2_frontend.py`: 7 tests passing
- `tests/test_phase5_1_backend.py`: 12 tests passing
- `tests/test_phase4_3_windows_host_capture.py`: 8 tests passing
- `tests/test_phase4_streaming.py`: 14 tests passing
- `tests/test_phase3_unsupervised.py`: 12 tests passing
- `tests/test_phase2_preprocessing.py`: 12 tests passing

**Status**: All existing backend, frontend, streaming, PCAP replay, and evaluation features remain completely operational.

---

## 4. REPORT EXPORT ARCHITECTURE & SPECIFICATION (JSON & CSV)

### 4.1 Scope Decision: Complete Removal of PDF Generation
Per architectural directive, PDF export generation has been completely removed from Phase 5.6 scope. No external PDF libraries (such as ReportLab) or custom PDF drawing generators are used.

### 4.2 Forensic Report Formats
Forensic reporting is provided across two standardized, zero-dependency, machine-readable formats alongside rich interactive web rendering in the SOC dashboard:
1. **JSON Format (`application/json`)**:
   - Comprehensive machine-readable snapshot containing:
     - Investigation metadata (ID, title, severity, priority, status, lifecycle dates, summary, verdict).
     - Associated events snapshot (raw scores, detector origins, suppression status, evidence payloads).
     - Chronological timeline events and milestones.
     - Evidence registry snapshot with exact file paths, sizes, version numbers, and SHA-256 cryptographic digests.
     - Append-only chain of custody audit entries.
     - Formal hypotheses with attribution evaluation and supporting/contradicting evidence links.
     - Analyst notes and version history.
     - Cryptographic SHA-256 digest of the snapshot itself.
2. **CSV Format (`text/csv`)**:
   - Tabular export designed for spreadsheet analysis and SIEM/SOAR ingestion:
     - Event stream export with raw Level A/B metrics and arbitration decisions.
     - Evidence inventory export with SHA-256 hashes, collection methods, and custody status.
     - Chronological timeline export.

### 4.3 Report Immutability & Provenance Preservation
- Generating or exporting a report records a permanent entry in `forensic_reports`.
- A SHA-256 hash is computed over the serialized report payload at creation time.
- Generating, downloading, or exporting a report **never** alters underlying evidence files, event records, or investigation state.
- Reports snapshot the exact evidence version active at generation time.

---

## 5. EXISTING EVENT SCHEMA & PROVENANCE AUDIT

### 5.1 Existing Event Schema (`investigation_events`)
The raw security event table definition in `src/dashboard/database.py`:

```sql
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
```

### 5.2 Multi-Detector Event Provenance Mapping
To satisfy **Principle 1 (Evidence Preservation & Event Traceability)**, event provenance is strictly captured:

| Event Type | Detector Name | Capture Source | Key Metadata Retained | Suppression Flag |
| :--- | :--- | :--- | :--- | :---: |
| **Level A Raw** | `Level_A_IsolationForest` | `LIVE` / `PCAP_REPLAY` / `CSV` | Continuous score $s_A$, threshold $\tau_A$, top framing features, packet offset | `is_suppressed = 0` |
| **Level B Raw** | `Level_B_ChannelDetector` | `LIVE` / `PCAP_REPLAY` / `CSV` | Continuous score $s_B$, threshold $\tau_B$, window metrics, channel state (`DEAUTH_FLOOD`, etc.) | `is_suppressed = 0` |
| **Contextual Arbitrated** | `ContextualArbitrator` | Matches capture | Combined verdict (`CONFIRMED_ALERT`, `VICTIM_DEGRADED`), $s_A, s_B$, arbitration rule | `is_suppressed = 0` or `1` |
| **Suppressed False Alarm** | `ContextualArbitrator` | Matches capture | Score $s_A \ge \tau_A$ accompanied by normal channel state; suppression rationale | `is_suppressed = 1` |
| **Victim Degraded** | `ContextualArbitrator` | Matches capture | Score $s_A \ge \tau_A$ during macro channel flood; victim MAC identification | `is_suppressed = 1` |
| **Host-IP Anomaly** | `Host_Anomaly_Detector` | `HOST_LIVE` / `PCAP_HOST` | 19 Host-IP flow metrics, flow duration, byte rate, packet rate | `is_suppressed = 0` |

### 5.3 Provenance Immutability Safeguards
1. Records in `investigation_events` are **append-only**.
2. Linking an event to an investigation is performed strictly via `investigation_event_associations`.
3. Event attributes (`anomaly_score`, `decision`, `forensic_reason`, `evidence_json`, `metadata_json`) are never mutated during investigation creation or correlation.
4. If an event lacks provenance (e.g., an external raw frame import), fields are populated with explicit `null` / `"UNSPECIFIED"`. Synthetic timestamps or artificial detector IDs are strictly prohibited.

---

## 6. DATABASE ARCHITECTURE FOR PHASE 5.6

The SQLite database (`data/dashboard.db`) will be extended non-destructively with 12 relational tables:

```
+----------------------------------------------------------------------------------------------------+
|                                    EXISTING DATABASE TABLES                                        |
+----------------------------------------------------------------------------------------------------+
|  sessions            datasets            evaluations            investigation_events (IMMUTABLE)   |
+----------------------------------------------------------------------------------------------------+
                                                      |
                                                      v (Referenced via Event Associations)
+----------------------------------------------------------------------------------------------------+
|                                     PHASE 5.6 RELATIONAL TABLES                                    |
+----------------------------------------------------------------------------------------------------+
|  1. investigations                 - Master incident lifecycle entity                              |
|  2. investigation_event_associations - Non-destructive links to original events                    |
|  3. investigation_timeline         - Unified chronological milestones                              |
|  4. evidence_items                 - Cryptographically verified evidence store                      |
|  5. evidence_versions              - Immutable version history for evidence items                  |
|  6. chain_of_custody               - Append-only forensic chain of custody ledger                  |
|  7. investigation_hypotheses       - Attack hypotheses with conservative attribution               |
|  8. hypothesis_evidence_links      - Bidirectional evidence-hypothesis linkages                    |
|  9. analyst_notes                  - Analyst investigation logs                                    |
| 10. analyst_note_versions          - Full revision history of notes                                |
| 11. investigation_audit_log        - Immutable governance audit log                                |
| 12. forensic_reports               - Cryptographically signed report snapshots (JSON, CSV)        |
+----------------------------------------------------------------------------------------------------+
```

### Detailed Relational Schema
1. **`investigations`**:
   `investigation_id` (PK), `title`, `description`, `status` (`OPEN`, `IN_PROGRESS`, `UNDER_REVIEW`, `CONCLUDED`, `CLOSED`, `REOPENED`), `severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), `priority` (`LOW`, `MEDIUM`, `HIGH`, `URGENT`), `lead_analyst`, `assigned_team`, `tags_json`, `created_at`, `updated_at`, `closed_at`, `summary`, `conclusion_verdict`, `recommendations_json`, `metadata_json`.
2. **`investigation_event_associations`**:
   `association_id` (PK), `investigation_id` (FK), `event_id` (FK), `associated_at`, `associated_by`, `association_reason`, `relevance_score`, `UNIQUE(investigation_id, event_id)`.
3. **`investigation_timeline`**:
   `entry_id` (PK), `investigation_id` (FK), `timestamp`, `entry_type` (`EVENT_LINKED`, `STATUS_CHANGE`, `EVIDENCE_ADDED`, `HYPOTHESIS_FORMED`, `NOTE_ADDED`, `REPORT_GENERATED`, `ATTRIBUTION_UPDATE`), `title`, `description`, `actor`, `source_ref`, `metadata_json`.
4. **`evidence_items`**:
   `evidence_id` (PK), `investigation_id` (FK), `evidence_type` (`PCAP_SAMPLE`, `CSV_FRAME_LOG`, `FEATURE_VECTOR`, `HOST_LOG`, `SCREENSHOT`, `FORENSIC_EXTRACT`, `METRIC_EXPORT`), `title`, `description`, `source_filename`, `storage_path`, `file_size_bytes`, `sha256_hash`, `uploaded_at`, `uploaded_by`, `is_verified`, `last_verified_at`, `metadata_json`.
5. **`evidence_versions`**:
   `version_id` (PK), `evidence_id` (FK), `version_number`, `storage_path`, `file_size_bytes`, `sha256_hash`, `created_at`, `created_by`, `change_summary`, `UNIQUE(evidence_id, version_number)`.
6. **`chain_of_custody`**:
   `custody_id` (PK), `evidence_id` (FK), `timestamp`, `action` (`INGESTED`, `ACCESSED`, `DOWNLOADED`, `VERIFIED`, `EXPORTED`, `INTEGRITY_CHECK`, `ANNOTATED`), `actor`, `sha256_snapshot`, `verification_status` (`VERIFIED_MATCH`, `HASH_MISMATCH`, `UNVERIFIED`), `notes`.
7. **`investigation_hypotheses`**:
   `hypothesis_id` (PK), `investigation_id` (FK), `title`, `attack_family`, `statement`, `status` (`PROPOSED`, `UNDER_TESTING`, `VALIDATED`, `REFUTED`, `INCONCLUSIVE`), `confidence_level` (`INSUFFICIENT_EVIDENCE`, `LOW`, `MODERATE`, `HIGH`), `confidence_score`, `created_at`, `created_by`, `updated_at`, `verdict_rationale`.
8. **`hypothesis_evidence_links`**:
   `link_id` (PK), `hypothesis_id` (FK), `evidence_id` (FK nullable), `event_id` (FK nullable), `relation_type` (`SUPPORTS`, `CONTRADICTS`, `NEUTRAL`), `weight`, `reasoning`.
9. **`analyst_notes`**:
   `note_id` (PK), `investigation_id` (FK), `author`, `title`, `content`, `is_pinned`, `created_at`, `updated_at`.
10. **`analyst_note_versions`**:
    `version_id` (PK), `note_id` (FK), `version_number`, `content`, `edited_at`, `edited_by`, `UNIQUE(note_id, version_number)`.
11. **`investigation_audit_log`**:
    `log_id` (PK), `investigation_id` (FK), `timestamp`, `actor`, `action`, `entity_type`, `entity_id`, `details_json`.
12. **`forensic_reports`**:
    `report_id` (PK), `investigation_id` (FK), `title`, `report_type` (`EXECUTIVE_SUMMARY`, `FULL_FORENSIC`, `TECHNICAL_TIMELINE`, `CHAIN_OF_CUSTODY`), `generated_at`, `generated_by`, `file_format` (`JSON`, `CSV`), `file_path`, `file_size_bytes`, `sha256_hash`, `snapshot_data_json`, `metadata_json`.

---

## 7. EVIDENCE STORAGE MECHANISMS & INTEGRITY ASSURANCE

### 7.1 Physical Storage Directory
All investigation artifacts are stored in an isolated filesystem hierarchy:
`data/evidence/<investigation_id>/<evidence_id>_<version>_<sanitized_filename>`

### 7.2 Strict Ingestion & Custody Protocol
1. **Pre-Storage Hash**: File stream is hashed using `hashlib.sha256()` as bytes are written to a temporary staging path.
2. **Atomic Relocation**: File is moved atomically into its target evidence directory.
3. **Post-Storage Re-Verification**: The file on disk is read back in its entirety and its SHA-256 hash recalculated. The database record is committed **only** if the disk hash matches the pre-storage hash.
4. **Append-Only Custody Ledger**: An initial `INGESTED` record is written to `chain_of_custody` with `verification_status = 'VERIFIED_MATCH'`.
5. **On-Demand & Pre-Download Re-Verification**: Any access, export, or download triggers a re-read and hash comparison against the database record. If a mismatch is detected, `chain_of_custody` logs `HASH_MISMATCH` and the download is aborted with an integrity error.

---

## 8. CONSERVATIVE ATTRIBUTION SAFEGUARDS (PRINCIPLE 2)

Unsupervised anomaly detectors (Isolation Forest, statistical channel counters) produce distance and density scores, **not** attack classifications. The hypothesis and attribution subsystem enforces:
1. **Separation of Evidence and Hypothesis**: An anomaly score above threshold ($s \ge \tau$) is logged strictly as an observed anomaly metric, never as an attack label.
2. **Strict Attribution Thresholds**: A hypothesis attributing an incident to an attack family (e.g. `DEAUTH_FLOOD`, `EVIL_TWIN`, `KRACK`) requires supporting contextual evidence (specific frame subtypes, beacon discrepancies, BSSID collisions).
3. **Default to "INSUFFICIENT EVIDENCE FOR ATTRIBUTION"**: In the absence of corroborating frame-level or protocol evidence, the system marks the attribution verdict as `INSUFFICIENT EVIDENCE FOR ATTRIBUTION`.
4. **Non-Fabricated Confidence**: Qualitative levels (`INSUFFICIENT_EVIDENCE`, `LOW`, `MODERATE`, `HIGH`) are assigned according to explicit rules rather than arbitrary numeric percentages.

---

## 9. IMPLEMENTATION READINESS CHECKLIST

| Milestone | Subsystem | Status | Verification Path |
| :---: | :--- | :---: | :--- |
| **0.1** | Diff Audit (+275/-397) | **CLEARED** | Documented in Section 1; markdown report only |
| **0.2** | Regression Suite (129/129) | **CLEARED** | Unit test discovery ran in 40.8s, all passing |
| **0.3** | Model Invariance Baseline | **CLEARED** | Verified via `verify_phase5_5_integrity.py` |
| **0.4** | JSON & CSV Reporting Strategy | **CLEARED** | Standardized JSON & CSV snapshots with hash verification |
| **0.5** | Forensic Architecture Spec | **CLEARED** | 12 tables, custody protocol, conservative attribution |

**Ready to proceed to Step 1: Database Migration & Schema Extensions (`src/dashboard/database.py`) and Event Preservation Layer.**
