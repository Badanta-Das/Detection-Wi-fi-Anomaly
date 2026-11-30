# Phase 5.9.1 — Advanced Alert Management: Pre-Implementation Architecture Audit

**Project:** Unsupervised Wi-Fi Network Anomaly Detection System — SOC Platform  
**Subsystem:** Alert Lifecycle Management, Analyst Assignment, Severity Policy & Auditing  
**Date:** 2026-11-16 (Amended - Final Pre-Implementation Revision)  
**Auditor:** Senior SOC Application Architect & Reliability Engineer  
**Status:** REVISED STAGE A AUDIT — MATHEMATICAL, SCHEMA & AUTHORIZATION CORRECTIONS INCORPORATED (Awaiting User Approval)  

---

## 1. Executive Summary

This architecture audit is the mandatory Stage A deliverable for **Phase 5.9.1 (Advanced Alert Management)**. In accordance with strict development rules, no application code has been modified, no database tables have been created, and no algorithms have been altered.

The primary objective of Phase 5.9.1 is to introduce a controlled, auditable, and resilient alert lifecycle management workflow to the SOC platform. Security analysts must be empowered to triage, prioritize, assign, acknowledge, investigate, resolve, and dismiss network anomaly alerts through an intuitive interface backed by transactional integrity, deterministic state transitions, and tamper-resistant audit trails.

Following final pre-implementation architectural review, four specific technical corrections have been incorporated:
1. **Scoring Direction & Threshold Mathematics:** Replaced invalid threshold multiplier math with the true empirical scoring equations from the production codebase. In scikit-learn Isolation Forests (`score = -decision_function(X)`), **higher scores indicate greater anomaly**. With negative thresholds ($\tau_A = -0.089914, \tau_B = -0.112306$), the anomaly condition is strictly `score >= threshold`. Unvalidated multiplier scaling (`threshold * 1.25`) has been removed, and severity is grounded strictly on validated contextual pipeline corroboration.
2. **Backfill Authorization & Channel Clarification:** Formally documented that the application possesses no authentication or RBAC subsystem. The local CLI command (`python scripts/manage_alerts.py backfill`) is established as the primary, safe operator mechanism. The development REST endpoint is explicitly identified as an unauthenticated dev-mode utility, documenting its security implications without claiming administrative authorization.
3. **Authoritative Table Inventory (Exact Count: 18 Tables):** Reconciled the SQLite database catalog against `reports/phase5/dashboard.db`, verifying that exactly **18 existing tables** are present and will remain 100% untouched.
4. **Conservative Severity Attribution Terminology:** Eliminated all claims of "confirmed exploits" or specific attack family names. Replaced with conservative, scientifically defensible terminology: **`HIGH — Corroborated Wireless Anomaly`**.

---

## 2. Existing Alert and Event Architecture

The current platform generates security events across two decoupled detection pipelines:

```
[ Wireless 802.11 Capture ]             [ Host IP Capture ]
           │                                      │
           ▼                                      ▼
[ Level A Isolation Forest (42 feat) ]   [ Host Flow Engine (19 feat) ]
           │                                      │
           ▼                                      ▼
[ Level B Channel Detector (7 feat) ]    [ Host Anomaly Detector (19 feat) ]
           │                                      │
           ▼                                      ▼
[ Contextual Event Arbitrator ]                   │
           │                                      │
           └──────────────────┬───────────────────┘
                              ▼
                 [ UnifiedSecurityEvent ]
                              │
          ┌───────────────────┴───────────────────┐
          ▼                                       ▼
  [ Disk JSONL Logs ]                    [ SQLite Database ]
  (arbitrated_events.jsonl)               (investigation_events table)
  (raw_anomalies.jsonl)
```

### 2.1 Event Schema (`investigation_events`)
Stored in SQLite (`reports/phase5/dashboard.db`):
- `event_id`: Primary Key (UUID or `EVT-...` string).
- `session_id`: Capturing session ID.
- `timestamp`: Unix epoch seconds (float).
- `capture_source`: Explicit source identifier (`WIFI_80211`, `HOST_IP`, `PCAP_REPLAY`).
- `detector_name`: Producing detector (`AWID3_DUAL_DETECTOR`, `HOST_FLOW_DETECTOR`).
- `anomaly_score`: Calibrated Isolation Forest anomaly score (higher = more anomalous).
- `decision`: Operational classification (`ATTACK_ALERT`, `VICTIM_DEGRADED`, `UNCERTAIN`, `NORMAL`).
- `severity`: Preliminary detector severity (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- `confidence`: Detection certainty (float 0.0–1.0) when calibrated; `None` / `N/A` otherwise.
- `forensic_reason`: Human-readable attribution rationale.
- `transmitter`, `src_ip`, `dst_ip`, `dst_port`, `protocol`: Extracted network flow identifiers.
- `evidence_json`: Structured key-value evidence dictionary.
- `metadata_json`: Framing and physical layer capture context.
- `is_suppressed`: Integer flag indicating whether collateral alarms were suppressed during arbitration.

### 2.2 Operational Event Classifications
The existing contextual arbitration engine (`src/inference/event_arbitrator.py`) distinguishes four distinct operational classifications:
1. `ATTACK_ALERT`: Confirmed anomalous vector meeting attack vector criteria in arbitration.
2. `VICTIM_DEGRADED`: Client station suffering collateral degradation from nearby channel disruption without being an active attack source.
3. `UNCERTAIN`: High anomaly score or framing distortion lacking sufficient contextual proof for attack attribution.
4. `NORMAL`: Baseline non-anomalous wireless or host traffic.

---

## 3. Explicit Alert Eligibility Policy

To maintain high signal-to-noise ratio and prevent alarm fatigue, alert eligibility is governed by the following strict rules:

### 3.1 Eligibility Rules
1. **`ATTACK_ALERT` (Eligible for Production Alert Management):**
   - **Only** events where `decision = 'ATTACK_ALERT'` and `is_suppressed = 0` are eligible to generate production alerts in `alert_management`.
   - These represent actionable security anomalies requiring analyst triage, assignment, investigation, or resolution.
2. **`VICTIM_DEGRADED` (Separate Operational Telemetry):**
   - Retained as an independent operational classification.
   - **Mandatory Constraint:** Must NEVER be silently converted, escalated, or classified as a confirmed attack alert.
   - Kept in `investigation_events` for environmental context. When rendered in operational telemetry, it is explicitly badged as `VICTIM_DEGRADED` and segregated from confirmed attack alerts.
3. **`UNCERTAIN` (Preserve Uncertainty):**
   - Preserves detection ambiguity. Must NEVER be automatically attributed as an attack or forced into an authoritative alert state.
   - Stored in `investigation_events` with classification `UNCERTAIN` for forensic correlation.
4. **`NORMAL` (Ignored):**
   - Standard baseline traffic. Does not generate any operational alert or triage record.
5. **Prohibition of Generic Conditions:**
   - The system must **never** use a generic `decision != 'NORMAL'` condition to generate alerts, as this would conflate victim degradation and uncertain anomalies with confirmed attacks.

### 3.2 Authoritative Eligibility SQL Query
The authoritative SQL query for identifying eligible production alerts is:

```sql
SELECT
    event_id,
    session_id,
    timestamp,
    capture_source,
    detector_name,
    anomaly_score,
    decision,
    severity,
    confidence,
    forensic_reason,
    evidence_json,
    metadata_json
FROM investigation_events
WHERE decision = 'ATTACK_ALERT'
  AND is_suppressed = 0;
```

---

## 4. Production Scoring Mathematics & Threshold Directionality

Inspection of `src/models/iforest_model.py`, `src/models/channel_detector.py`, and `src/inference/model_runner.py` establishes the exact mathematical characteristics of production detection scoring:

### 4.1 Score Directionality (Higher = More Anomalous)
In scikit-learn's `IsolationForest`, `decision_function(X)` returns positive values for normal inliers and negative values for abnormal outliers. To follow standard anomaly detection conventions, the project models invert this function:
$$\text{Score}(X) = -\text{decision\_function}(X)$$
Consequently:
- Normal, baseline inliers yield lower, more negative scores (e.g. $-0.15, -0.20$).
- Anomalies and outliers yield higher scores (e.g. $-0.05, 0.0, +0.10, +0.25$).
- **Higher scores indicate greater anomaly.**

### 4.2 Exact Deployed Thresholds
Verified from `reports/phase5/phase5_5_integrity_manifest.json`:
- **Level A (42-feature Isolation Forest):** $\tau_A = -0.089914$ (`float64`).
- **Level B (7-feature Channel Detector):** $\tau_B = -0.112306$ (`float64`).

The production anomaly condition is strictly:
$$\text{Is\_Anomaly} \iff \text{Score} \ge \tau$$

### 4.3 Removal of Arbitrary Multiplier Math
In the earlier preliminary draft, an interval rule of `score_a <= threshold_a * 1.25` was proposed. Because $\tau_A$ is negative ($-0.089914$), multiplying by $1.25$ produces $-0.1123925$, which is a *smaller* number moving deeper into the normal inlier region.

**Correction:** All artificial threshold multiplier math has been eliminated. The platform will **not** alter production thresholds or introduce unvalidated score cuts. Instead, severity intervals are grounded strictly in **pipeline corroboration and protocol flags** (dual Level A + Level B detection), which have been rigorously validated across the 650,000-frame AWID3 benchmark.

### 4.4 Boundary Behavior Matrix

| Measurement Condition | Numerical Value Relative to Threshold | Level A Verdict | Level B Verdict | Operational Meaning |
| :--- | :--- | :---: | :---: | :--- |
| **Below Threshold** | $\text{Score} = \tau - 0.001$ (e.g. $-0.090914$) | Normal (Inlier) | Channel Normal | Baseline traffic; no alert. |
| **Exact Threshold Boundary** | $\text{Score} = \tau$ (e.g. $-0.089914$) | **Anomalous** | **Disrupted** | Anomaly boundary triggered ($\text{Score} \ge \tau$). |
| **Above Threshold** | $\text{Score} = \tau + 0.001$ (e.g. $-0.088914$) | **Anomalous** | **Disrupted** | Clear anomaly detected ($\text{Score} > \tau$). |

---

## 5. Severity Policy — Evidence and Validation Boundaries

### 5.1 Telemetry and Attribution Classification Audit

Before establishing operational severity rules, every candidate attribution rule and numerical threshold was audited against the existing codebase (`src/streaming/streaming_feature_engine.py`, `src/inference/event_arbitrator.py`, `src/models/channel_detector.py`) and classified:

| Proposed Rule / Threshold | Classification | Codebase Evidence & Rationale | Operational Treatment in Phase 5.9.1 |
| :--- | :---: | :--- | :--- |
| **Level B Channel Disruption (`score_b >= threshold_b` + `channel_state != 'NORMAL'`)** | **A. VALIDATED** | Implemented and validated in `WiFiChannelAnomalyDetector` (7 features) and `ContextualArbitrator`. Corroborates macro wireless DoS. | **Authoritative:** Core requirement for `CRITICAL` severity DoS alerts. |
| **Protocol Subtype Detection (`is_deauth`, `is_disas`, `fc_subtype == 12`)** | **A. VALIDATED** | Extracted directly from 802.11 Frame Control header in `StreamingFeatureEngine` and used in `ContextualArbitrator.arbitrate()`. | **Authoritative:** Distinguishes deauthentication vectors from general background traffic. |
| **Fixed Threshold: Deauth rate >20 fps for $\ge 3$ consecutive seconds** | **B. HEURISTIC** | While `time_1s_deauth_cnt` and `time_10s_deauth_cnt` exist as features, the specific static rule ">20 fps for 3s" is an unvalidated arbitrary heuristic. | **Not Authoritative:** Replaced with validated Level B Channel Disruption state (`channel_state in ('DEAUTH_FLOOD', 'DISRUPTED')`). |
| **Sequence Number Jumps >100** | **B. HEURISTIC** | `seq_delta` is a continuous Level A feature. However, a static jump >100 frequently occurs due to benign packet loss or client sleep/wake. | **Not Authoritative:** Prohibited from standalone attack attribution. Can only serve as secondary supporting evidence. |
| **Port Scanning Threshold (>50 ports in 5 seconds)** | **B. HEURISTIC** | Host flow engine extracts packet and flow volume, but does not maintain an active sliding port-tracker state machine with this specific threshold. | **Not Authoritative:** Flagged as general host flow anomaly; cannot authoritatively claim confirmed port-scanning exploit. |
| **KRACK / Kr00k Attribution from Frame Subtypes ($FC_{sub} \in \{0, 2\}$)** | **C. UNSUPPORTED** | Frame subtypes 0 and 2 are standard Association and Disassociation frames. Unsupervised models do not inspect EAPOL key nonces or zero-key buffers. | **STRICTLY PROHIBITED:** Available telemetry cannot prove cryptographic exploits. Such events remain classified as general protocol framing anomalies. |
| **Rogue AP Attribution from BSSID / OUI** | **C. UNSUPPORTED** | While transmitter MAC is recorded, the application has no authorized corporate BSSID whitelist or enterprise OUI inventory to distinguish rogues. | **STRICTLY PROHIBITED:** Cannot authoritatively claim "Rogue AP" without an authorized infrastructure baseline. Classified as unknown transmitter anomaly. |
| **Multi-Station Cascade State Machine** | **C. UNSUPPORTED** | Level B tracks channel aggregate feature rates, not multi-station graph cascades. | **STRICTLY PROHIBITED:** Multi-station cascades cannot be cited as required evidence. |

### 5.2 Revised Validated Severity Decision Matrix

Severity represents **operational triage urgency and medium impact**. Anomaly scores alone never dictate severity, and single isolated frames never trigger Critical alerts.

| Severity Level | Eligible Production Event Conditions | Required Supporting Evidence | Corroboration Requirements | Escalation Blocking Conditions | Explanation Displayed to Analyst |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CRITICAL** | Massive wireless DoS medium disruption actively degrading network availability. | Confirmed deauthentication vector (`fc_subtype == 12` or `is_deauth == 1`) arriving during confirmed channel flood. | **Dual Pipeline Corroboration:** Simultaneous Level A anomaly ($score_A \ge \tau_A$) AND Level B Channel Disruption ($score_B \ge \tau_B$, `channel_state in ('DEAUTH_FLOOD', 'DISRUPTED')`). | Single or isolated frames ($count \le 5$); quiet channel state (`is_channel_disrupted == False`); client retries. | "CRITICAL — Active Wireless DoS: Deauthentication vector corroborated by dual-pipeline channel disruption." |
| **HIGH** | Corroborated attack vector arriving during active channel disruption. | Management vector flag (`is_disas`, `is_reason_code_7`, `is_anomalous_dup`, or anomalous management frame). | Level B Channel Disruption state confirmed by arbitrator (`is_channel_disrupted == True`, `arbitration_action == 'CONFIRMED_ALERT'`). | Normal/quiet channel state; uncorroborated single-frame spikes. | "HIGH — Corroborated Wireless Anomaly: Disruption vector confirmed during active channel anomaly state." |
| **MEDIUM** | Statistically significant Level A framing anomaly observed in quiet channel. | Level A anomaly score ($score_A \ge \tau_A$) with framing distortion in sequence or duration during quiet channel. | None required for Medium, but channel must be quiet (`is_channel_disrupted == False`). | Nominal framing; marginal score. | "MEDIUM — Uncorroborated Framing Anomaly: Statistical framing anomaly detected during normal channel conditions." |
| **LOW** | Minor or marginal Level A framing variation in quiet channel. | Level A anomaly score immediately at threshold boundary ($\text{Score} \approx \tau_A$) or isolated client retry surge. | None. | Presence of active channel disruption or deauth vector. | "LOW — Marginal Framing Variation: Boundary statistical variation exceeding Level A threshold without channel impact." |
| **INFORMATIONAL**| Eligible production alert deemed of minimal operational impact or downgraded by analyst. | Production `ATTACK_ALERT` event where post-triage analysis or low-priority scoring indicates negligible risk. | Eligible `ATTACK_ALERT` record required. (Normal traffic NEVER generates alerts). | Any normal baseline traffic (`decision == 'NORMAL'`). | "INFORMATIONAL — Operational Signaling Observation: Security alert categorized as minimal operational impact for situational awareness." |

### 5.3 Confidence Derivation Rules
- **Do Not Fabricate Probabilities:** The system must NEVER derive an artificial confidence percentage from an uncalibrated anomaly score.
- **Explicit Confidence Representation:** If calibrated confidence is unavailable, the field stores `NULL` in SQLite and is rendered in the dashboard as **`N/A`**.

### 5.4 Manual Severity Overrides
- Manual overrides require a mandatory non-empty `reason` string (rejection with HTTP 400 if omitted).
- Overrides set `is_severity_overridden = 1` and record an immutable audit row in `alert_severity_history`.

---

## 6. Foreign-Key Deletion Safety (`ON DELETE RESTRICT`)

### 6.1 Vulnerability of Cascade Deletion
The initial draft proposed `FOREIGN KEY (event_id) REFERENCES investigation_events(event_id) ON DELETE CASCADE`. This was rejected because deleting an event record in `investigation_events` would silently wipe the operational alert, its status transitions, notes, and audit ledgers, violating legal compliance and forensic non-repudiation.

### 6.2 Mandated Deletion Policy (`ON DELETE RESTRICT`)
1. In SQLite with foreign keys active (`PRAGMA foreign_keys = ON;`), the relationship is defined as:
   ```sql
   FOREIGN KEY (event_id) REFERENCES investigation_events(event_id) ON DELETE RESTRICT
   ```
2. **Deletion Prevention:** Any attempt to execute `DELETE FROM investigation_events WHERE event_id = ?` when an operational alert exists will fail immediately, raising `sqlite3.IntegrityError: FOREIGN KEY constraint failed`.
3. **Session Deletion Policy:** The existing `delete_session` method in `DatabaseManager` executes `DELETE FROM investigation_events WHERE session_id = ?`. If any event in that session has an operational alert, the database will raise an `IntegrityError` and prevent the deletion. Sessions containing active or resolved alerts cannot be deleted until alerts are formally decommissioned by administrative policy.
4. **Mandatory Implementation Test:** Dedicated test case `test_foreign_key_delete_restrict_on_event` will be added to the test suite to verify that referenced events cannot be deleted.

---

## 7. Historical Backfill — Explicit Opt-In & Authorization Architecture

### 7.1 Elimination of Automatic Startup Backfill
- **No Automatic Backfill:** No historical backfill will occur during schema migration, application startup, or automated regression test execution.
- **Explicit Operator Action:** Backfilling existing historical events into `alert_management` requires an explicit, deliberate opt-in action.

### 7.2 Primary Operator Interface: Local CLI Tool
In the absence of an enterprise authentication and RBAC system, the **local CLI command** is the authoritative, secure mechanism for initiating backfills, as it requires direct shell access to the host:
```bash
python scripts/manage_alerts.py backfill --limit 500
```

### 7.3 Unauthenticated Development REST Endpoint Disclosures
If retained for UI testing, `POST /api/alerts/backfill` (or `POST /api/alerts/dev-backfill`) must be explicitly disclosed:
1. **No Authentication-Based Authorization:** The endpoint has no session authentication or role-based access control.
2. **Security Implication:** Any network client reaching the dashboard port can trigger a backfill batch. Therefore, in production environments, this endpoint must be disabled or gated behind an authenticating reverse proxy (e.g. Nginx with OAuth/mTLS).
3. **No False Administrator Claims:** The endpoint will not be labeled as "admin" or require fake authorization tokens.
4. **Batch Ceiling:** Bounded strictly to a maximum of 500 eligible records per execution (`LIMIT 500`).
5. **Exact Backfill Query:**
   ```sql
   SELECT
       event_id,
       timestamp,
       capture_source,
       detector_name,
       anomaly_score,
       decision,
       severity,
       confidence,
       forensic_reason,
       evidence_json,
       metadata_json
   FROM investigation_events
   WHERE decision = 'ATTACK_ALERT'
     AND is_suppressed = 0
   ORDER BY timestamp DESC
   LIMIT ?;
   ```
6. **Transaction Safety & Idempotency:** Executed within an explicit transaction (`BEGIN IMMEDIATE ... COMMIT`). Each record is inserted using `ON CONFLICT(event_id) DO NOTHING`. Existing alert lifecycle status, severity overrides, assigned analysts, notes, and audit history are never overwritten or reset.
7. **Telemetry Response:** Returns execution statistics:
   `{"status": "SUCCESS", "considered": X, "inserted": Y, "skipped_existing": Z, "failed": 0}`.

---

## 8. Authoritative Database Schema Inventory

### 8.1 Actual SQLite Table Inventory (`reports/phase5/dashboard.db`)
Direct inspection of `reports/phase5/dashboard.db` reveals **exactly 18 existing tables** (excluding SQLite internal system tables):

| # | Existing Table Name | Column Count | Current Purpose & Operational Status |
| :-: | :--- | :-: | :--- |
| **1** | `analyst_note_versions` | 6 | Phase 5.6 investigation note revision history. **UNCHANGED.** |
| **2** | `analyst_notes` | 8 | Phase 5.6 investigation notes. **UNCHANGED.** |
| **3** | `chain_of_custody` | 8 | Phase 5.6 evidence custody ledger. **UNCHANGED.** |
| **4** | `datasets` | 18 | Phase 5.4 dataset laboratory uploads & hashes. **UNCHANGED.** |
| **5** | `evaluations` | 39 | Phase 5.5 model evaluation metrics & ROC curves. **UNCHANGED.** |
| **6** | `evidence_items` | 13 | Phase 5.6 forensic artifacts & SHA-256 hashes. **UNCHANGED.** |
| **7** | `evidence_versions` | 8 | Phase 5.6 evidence file revision history. **UNCHANGED.** |
| **8** | `forensic_reports` | 12 | Phase 5.6 immutable JSON/CSV forensic reports. **UNCHANGED.** |
| **9** | `hypothesis_evidence_links`| 7 | Phase 5.6 attribution evidence links. **UNCHANGED.** |
| **10** | `investigation_audit_log` | 8 | Phase 5.6 investigation case audit trail. **UNCHANGED.** |
| **11** | `investigation_event_associations` | 7 | Phase 5.6 event-to-investigation bridge. **UNCHANGED.** |
| **12** | `investigation_events` | 18 | Master detection event store. **UNCHANGED (Protected by RESTRICT).** |
| **13** | `investigation_hypotheses` | 12 | Phase 5.6 conservative attack hypotheses. **UNCHANGED.** |
| **14** | `investigation_timeline` | 8 | Phase 5.6 milestone chronology. **UNCHANGED.** |
| **15** | `investigations` | 16 | Phase 5.6 incident investigation cases. **UNCHANGED.** |
| **16** | `sessions` | 13 | Phase 5.1 live & replay session records. **UNCHANGED.** |
| **17** | `shadow_evaluations` | 23 | Phase 5.8.4 candidate comparative inference records. **UNCHANGED.** |
| **18** | `system_settings` | 3 | Phase 5.1 system configuration key-values. **UNCHANGED.** |

**Confirmation:** All 18 existing tables and their respective columns remain 100% untouched.

### 8.2 Proposed New Tables (Alert Management Subsystem)

Six new dedicated tables will be introduced:

```sql
-- 1. Master Alert Management Table (1:1 with eligible investigation_events, RESTRICT deletion)
CREATE TABLE IF NOT EXISTS alert_management (
    alert_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'NEW' CHECK(status IN ('NEW', 'ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED', 'DISMISSED')),
    severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
    original_severity TEXT NOT NULL CHECK(original_severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
    is_severity_overridden INTEGER DEFAULT 0 CHECK(is_severity_overridden IN (0, 1)),
    confidence REAL,
    category TEXT NOT NULL,
    assigned_analyst TEXT DEFAULT 'Unassigned',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    acknowledged_at REAL,
    resolved_at REAL,
    dismissed_at REAL,
    investigation_id TEXT,
    FOREIGN KEY (event_id) REFERENCES investigation_events(event_id) ON DELETE RESTRICT,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_status ON alert_management(status);
CREATE INDEX IF NOT EXISTS idx_alert_severity ON alert_management(severity);
CREATE INDEX IF NOT EXISTS idx_alert_analyst ON alert_management(assigned_analyst);
CREATE INDEX IF NOT EXISTS idx_alert_created ON alert_management(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alert_event ON alert_management(event_id);

-- 2. Alert Status Transition History (Append-Only)
CREATE TABLE IF NOT EXISTS alert_status_history (
    transition_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    from_status TEXT NOT NULL,
    to_status TEXT NOT NULL,
    changed_at REAL NOT NULL,
    changed_by TEXT NOT NULL,
    reason TEXT,
    FOREIGN KEY (alert_id) REFERENCES alert_management(alert_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_alert_status_hist ON alert_status_history(alert_id, changed_at ASC);

-- 3. Alert Severity Change History (Append-Only)
CREATE TABLE IF NOT EXISTS alert_severity_history (
    history_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    from_severity TEXT NOT NULL,
    to_severity TEXT NOT NULL,
    changed_at REAL NOT NULL,
    changed_by TEXT NOT NULL,
    reason TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alert_management(alert_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_alert_sev_hist ON alert_severity_history(alert_id, changed_at ASC);

-- 4. Alert Assignment History (Append-Only)
CREATE TABLE IF NOT EXISTS alert_assignment_history (
    history_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    from_analyst TEXT,
    to_analyst TEXT NOT NULL,
    assigned_at REAL NOT NULL,
    assigned_by TEXT NOT NULL,
    reason TEXT,
    FOREIGN KEY (alert_id) REFERENCES alert_management(alert_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_alert_assign_hist ON alert_assignment_history(alert_id, assigned_at ASC);

-- 5. Alert Notes Table
CREATE TABLE IF NOT EXISTS alert_notes (
    note_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    author TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    is_pinned INTEGER DEFAULT 0 CHECK(is_pinned IN (0, 1)),
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alert_management(alert_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_alert_notes_alert ON alert_notes(alert_id);

-- 6. Alert Note Versions Table (Revision Control)
CREATE TABLE IF NOT EXISTS alert_note_versions (
    version_id TEXT PRIMARY KEY,
    note_id TEXT NOT NULL,
    version_number INTEGER NOT NULL,
    content TEXT NOT NULL,
    edited_at REAL NOT NULL,
    edited_by TEXT NOT NULL,
    FOREIGN KEY (note_id) REFERENCES alert_notes(note_id) ON DELETE CASCADE,
    UNIQUE(note_id, version_number)
);
CREATE INDEX IF NOT EXISTS idx_alert_note_ver ON alert_note_versions(note_id, version_number ASC);
```

---

## 9. Proposed API Specifications

All endpoints will be registered under `/api/alerts/*` in `src/dashboard/api.py`:

| Method | Endpoint | Description | Validation & Error Behavior |
| :--- | :--- | :--- | :--- |
| **GET** | `/api/alerts` | Paginated listing with multi-criteria filtering | Accepts `status`, `severity`, `detector`, `source`, `analyst`, `search`, `start_time`, `end_time`, `limit` (max 200), `offset`. Note count calculated dynamically. |
| **GET** | `/api/alerts/overview` | Aggregated KPI stats | Returns count of Total, New, Acknowledged, Investigating, Resolved, Dismissed, Critical/High, and Unassigned alerts. |
| **GET** | `/api/alerts/<alert_id>` | Detailed alert record with event provenance | Returns 404 if not found; includes joined detection evidence, features, and active investigation ID. |
| **POST** | `/api/alerts/<alert_id>/status` | Execute lifecycle transition | Validates state machine; rejects invalid transitions with 400. Idempotent on identical state. |
| **POST** | `/api/alerts/<alert_id>/severity` | Manual severity override | Rejects missing/empty `reason` with 400; validates severity enum; logs to history. |
| **POST** | `/api/alerts/<alert_id>/assign` | Assign or reassign analyst | Validates `analyst` is in registered registry; rejects unknown analysts with 400. |
| **GET** | `/api/alerts/<alert_id>/history` | Chronological audit trail | Returns aggregated status, severity, and assignment history entries ordered by timestamp. |
| **GET** | `/api/alerts/<alert_id>/notes` | List alert notes | Returns notes ordered by `is_pinned DESC, updated_at DESC`. |
| **POST** | `/api/alerts/<alert_id>/notes` | Create alert note | Validates `title` and `content` (max 5,000 chars); escapes XSS payloads; stores initial version. |
| **PATCH** | `/api/alerts/notes/<note_id>` | Edit alert note | Stores new immutable entry in `alert_note_versions`; updates master note. |
| **GET** | `/api/alerts/notes/<note_id>/versions`| Note revision history | Returns all revision versions ordered by `version_number ASC`. |
| **POST** | `/api/alerts/<alert_id>/investigate` | Escalate to Phase 5.6 Investigation | Creates investigation, transitions alert to `INVESTIGATING`, links event in `investigation_event_associations`. |
| **POST** | `/api/alerts/backfill` | Unauthenticated development backfill | Bounded to $\le 500$ records; runs idempotent transaction; returns summary. Explicitly documented as unauthenticated dev endpoint. |

---

## 10. Proposed Frontend Interface Design

### 10.1 Page Structure (`pages/alert_management.html`)
The new view will be embedded in `src/dashboard/templates/dashboard.html` and routed via `navigation.js` (`#/alerts`):
1. **Unauthenticated Disclosure Banner:**
   `⚠️ Notice: Development Mode. Analyst identities are self-reported display names and are not cryptographically authenticated.`
2. **Alert Overview KPI Ribbon:**
   8 dynamic count cards with live updating from `/api/alerts/overview`:
   - Total Alerts | New (Blue) | Acknowledged (Amber) | Investigating (Purple) | Resolved (Green) | Dismissed (Gray) | Critical & High (Red) | Unassigned (Orange Border)
3. **Filter & Search Toolbar:**
   - Text Search input (Alert ID, Event ID, MAC, IP, category).
   - Dropdown Filters: Status, Severity, Detector, Capture Source, Assigned Analyst.
   - Date range selector.
   - Auto-refresh toggle (5s, 15s, 30s, Off).
4. **Server-Side Paginated Alert Table:**
   - Columns: `Alert ID`, `Timestamp (UTC)`, `Severity` (Badge), `Category`, `Original Decision`, `Detector`, `Capture Source`, `Status` (Pill), `Assigned Analyst`, `Confidence` (% or N/A), `Actions` (Dropdown).
   - Clickable row opening Alert Details Modal.
5. **Interactive Alert Details Modal:**
   - Detection metadata: Event ID, Detector, Protocol, Anomaly Score, Threshold, Framing features.
   - Lifecycle Action Toolbar: "Acknowledge", "Start Investigation", "Resolve", "Dismiss", "Reassign", "Override Severity".
   - Tabbed history panes: Lifecycle History, Severity History, Assignment History, Analyst Notes (with revision modal).

---

## 11. Architecture Amendment Review & Final Decision Table

The table below reconciles all review items, detailing the issue, revised design, technical rationale, implementation constraints, and the verification test required:

| # | Architecture Issue | Revised Design | Evidence or Rationale | Implementation Constraint | Verification Test Required |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **1** | **Foreign-Key Deletion Safety** | Changed `event_id` foreign key from `ON DELETE CASCADE` to `ON DELETE RESTRICT`. | Operational alerts and audit ledgers must never be silently wiped by event deletion. | SQLite `PRAGMA foreign_keys = ON;` must be strictly enforced on every connection. | `test_foreign_key_delete_restrict_on_event`: Proves deleting a referenced event is rejected with `IntegrityError`. |
| **2** | **Scoring Mathematics & Threshold Direction** | Removed invalid negative threshold multiplier math ($threshold \times 1.25$). Confirmed higher scores = greater anomaly. Grounded severity in dual-pipeline corroboration. | Invert function `-decision_function(X)` makes higher scores anomalous ($\text{Score} \ge \tau$). Multipliers on negative numbers reverse interval logic. | Production thresholds remain frozen ($\tau_A=-0.089914, \tau_B=-0.112306$). | `test_threshold_boundary_mathematics`: Proves boundary tests at $\tau - 0.001$, $\tau$, and $\tau + 0.001$. |
| **3** | **Evidence & Attribution Boundaries** | Prohibited HEURISTIC and UNSUPPORTED rules (e.g. sequence jump >100, frame subtype KRACK/Kr00k attribution, unverified MAC OUI) from driving authoritative severity decisions. Adopted `HIGH — Corroborated Wireless Anomaly`. | Unsupervised models detect anomalies, not signature exploits. Unvalidated claims create false confidence and legal risk. | Severity relies strictly on validated dual-pipeline corroboration and protocol flags. No fabricated attack attribution. | `test_severity_matrix_evidence_boundaries`: Proves single-frame deauth cannot trigger Critical, and uncalibrated scores display `N/A`. |
| **4** | **Informational Severity Contradiction** | Baseline normal traffic (`decision = 'NORMAL'`) is strictly barred from `alert_management`. `INFORMATIONAL` severity is reserved solely for low-impact production alerts or analyst downgrades. | Generating alerts from benign traffic pollutes the SOC queue and contradicts the alert eligibility rule. | Ingestion checks `decision == 'ATTACK_ALERT'`. Normal traffic stays exclusively in `investigation_events`. | `test_normal_events_never_generate_alerts`: Verifies zero alerts created from `decision = 'NORMAL'` frames. |
| **5** | **Historical Backfill Authorization** | Established local CLI (`manage_alerts.py backfill`) as primary operator mechanism. Explicitly documented that REST endpoint is an unauthenticated dev utility without false admin claims. Bounded to 500 records. | The platform has no authentication or RBAC subsystem. Exposing HTTP endpoints as "admin" creates false security. | CLI preferred; HTTP endpoint marked as dev-mode utility. Runs in atomic idempotent transaction (`LIMIT 500`). | `test_bounded_idempotent_backfill`: Verifies bounded batch execution and idempotent re-runs without overwriting state. |
| **6** | **Authoritative Table Count (18 Tables)** | Reconciled SQLite catalog against `dashboard.db`, confirming exactly 18 existing tables and 6 proposed new tables. | Resolves earlier inventory count inconsistency. | All 18 existing tables remain 100% untouched. | `test_existing_table_schema_invariance`: Verifies all 18 table schemas and column counts match Phase 5.8 baseline. |
| **7** | **Dynamic Note Counting** | Removed cached `notes_count` column from `alert_management`. Note count is evaluated dynamically via SQL subquery during paginated fetches. | Cached counter columns suffer from denormalization drift and race conditions during concurrent updates. | Subquery indexed on `alert_notes(alert_id)`. Zero counter synchronization code required. | `test_dynamic_note_count_accuracy`: Verifies note count matches actual note records across inserts and deletions. |

---

## 12. Confirmation of Phase 5.6 Preservation (All 18 Tables Intact)

The revised architecture strictly preserves all 18 existing database tables in `reports/phase5/dashboard.db`:
1. `analyst_note_versions` (Unchanged)
2. `analyst_notes` (Unchanged)
3. `chain_of_custody` (Unchanged)
4. `datasets` (Unchanged)
5. `evaluations` (Unchanged)
6. `evidence_items` (Unchanged)
7. `evidence_versions` (Unchanged)
8. `forensic_reports` (Unchanged)
9. `hypothesis_evidence_links` (Unchanged)
10. `investigation_audit_log` (Unchanged)
11. `investigation_event_associations` (Unchanged)
12. `investigation_events` (Unchanged, protected by `ON DELETE RESTRICT`)
13. `investigation_hypotheses` (Unchanged)
14. `investigation_timeline` (Unchanged)
15. `investigations` (Unchanged)
16. `sessions` (Unchanged)
17. `shadow_evaluations` (Unchanged)
18. `system_settings` (Unchanged)

Zero columns in existing tables are modified or dropped.

---

## 13. Comprehensive Verification Plan (27 Test Criteria)

The test suite (`tests/unit/test_alert_management.py` and `tests/security/test_alert_security.py`) will validate the 27 criteria:
1. Valid lifecycle transitions (NEW $\to$ ACK, ACK $\to$ INV, etc.).
2. Invalid lifecycle transitions (NEW $\to$ RESOLVED rejected with 400).
3. Repeated status updates (idempotency).
4. Concurrent status updates without data loss.
5. Severity override with missing reason (rejected with 400).
6. Severity history preservation.
7. Assignment and reassignment workflow.
8. Assignment history preservation.
9. Unassigned alert handling.
10. Analyst note persistence and version control.
11. Invalid alert IDs (rejected with 404).
12. Invalid analyst identities (rejected with 400).
13. SQL injection attempts in search, filter, and notes.
14. XSS attempts in notes, reasons, and titles.
15. Unauthorized state mutations.
16. Database transaction rollback under error.
17. Server-side pagination correctness.
18. Multi-criteria filtering correctness.
19. Original event immutability.
20. Forensic evidence integrity (Phase 5.6 compatibility).
21. EXP-04 shadow isolation verification.
22. Production model integrity (`verify_phase5_5_integrity.py`).
23. Compatibility with Phase 5.6 analyst notes.
24. Compatibility with Phase 5.6 audit history.
25. Backward compatibility of investigation case management.
26. **Foreign-key deletion safety (`ON DELETE RESTRICT`):** Verifies that deleting a referenced event in `investigation_events` is blocked with `IntegrityError`.
27. **Threshold Boundary Mathematics:** Verifies exact scoring interval boundary tests at $\tau - 0.001$, $\tau$, and $\tau + 0.001$ for Level A and Level B models.

---

## 14. Audit Conclusion & Final Approval Gate

The amended architecture audit confirms that:
1. All four pre-implementation issues have been fully resolved with rigorous mathematics, authoritative schema verification, and clear security disclosures.
2. The design guarantees 100% data integrity, non-repudiation, and backward compatibility.
3. No application code, database tables, or models have been altered.
4. The system is ready to proceed to **Stage B (Backend Implementation)** upon explicit user approval.

***

### MANDATORY APPROVAL GATE NOTICE
**Execution is HALTED.**  
No application files or database tables have been modified.  
Awaiting explicit user authorization to proceed to **Stage B (Backend Implementation)**.
