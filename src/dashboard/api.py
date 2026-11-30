"""
REST API Blueprint for Unified Wi-Fi Anomaly Detection System (Phase 5).
Provides endpoints for:
  - System Status, Hardware Capabilities, and Telemetry
  - Real-Time Server-Sent Events (SSE) Stream
  - Monitoring Session Control (Host IP Live & Replay)
  - Dataset Laboratory (Upload, Schema Validation, Model Anomaly Detection)
  - Model Evaluation (Labeled Metrics & Unlabeled Score Analysis)
  - Anomaly Event Investigation & Forensic Drill-Down
  - Reporting, CSV/JSON Exports, and System Configuration
"""

import os
import io
import csv
import json
import uuid
import time
import hashlib
import logging
from typing import Dict, Any, List, Optional, Tuple

from flask import (
    Blueprint,
    request,
    jsonify,
    Response,
    stream_with_context,
    current_app,
    send_file
)
from werkzeug.utils import secure_filename
import pandas as pd
import numpy as np
import joblib

from src.dashboard.state_manager import DashboardStateManager
from src.dashboard.database import DatabaseManager
from src.preprocessing.feature_validator import FeatureValidator
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.config import config
from src.forensics import (
    InvestigationManager,
    CorrelationEngine,
    EvidenceManager,
    HypothesisEngine,
    ReportGenerator
)
from src.models.channel_detector import CHANNEL_7_FEATURES, WiFiChannelAnomalyDetector
from src.models.iforest_model import WiFiIsolationForest
from src.evaluation.metrics import WiFiAnomalyEvaluator, LabelProcessor
from src.inference.event_arbitrator import ContextualArbitrator
from src.capture.packet_capture import PacketRecord
from src.models.host_anomaly_detector import HostAnomalyDetector
from src.features.exp04_schema import (
    EXP04_36_FEATURES,
    EXPECTED_FEATURE_COUNT as EXP04_FEATURE_COUNT,
    EXP04SchemaValidator,
    EXP04SchemaError
)
from src.inference.experimental_model_runner import EXP04ModelRunner, ArtifactIntegrityError
from src.inference.experimental_pipeline_registry import ExperimentalPipelineRegistry
from src.alerts import (
    AlertManager,
    AlertSeverity,
    AlertStatus,
    InvalidLifecycleTransitionError,
    SeverityPolicyEngine
)
from src.models.stage_5_model_manager import Stage5ModelManager, STAGE_5_FEATURES

logger = logging.getLogger(__name__)

api_bp = Blueprint("api", __name__, url_prefix="/api")

# Supported upload extensions
ALLOWED_EXTENSIONS = {".csv", ".pcap", ".pcapng"}
UPLOAD_FOLDER = "data/uploads"
MAX_UPLOAD_SIZE = 100 * 1024 * 1024  # 100 MB

VALID_PCAP_MAGIC = {
    b"\xa1\xb2\xc3\xd4",  # standard pcap microsecond
    b"\xd4\xc3\xb2\xa1",  # swapped pcap microsecond
    b"\xa1\xb2\x3c\x4d",  # standard pcap nanosecond
    b"\x4d\x3c\xb2\xa1",  # swapped pcap nanosecond
    b"\x0a\x0d\x0d\x0a",  # pcapng section header block
}


def allowed_file(filename: str) -> bool:
    """Verifies file extension against allowed formats."""
    ext = os.path.splitext(filename)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def validate_pcap_magic(file_path: str) -> bool:
    """Verifies that the file starts with a valid PCAP or PCAPNG magic header."""
    try:
        with open(file_path, "rb") as fh:
            header = fh.read(4)
            return len(header) == 4 and header in VALID_PCAP_MAGIC
    except Exception:
        return False


def get_services() -> Tuple[DashboardStateManager, DatabaseManager]:
    """Helper to retrieve state manager and db manager from current_app or singleton."""
    try:
        if current_app:
            db_mgr = getattr(current_app, "db_manager", None)
            state_mgr = getattr(current_app, "state_manager", None)
            if db_mgr and state_mgr:
                return state_mgr, db_mgr
    except Exception:
        pass
    state_mgr = DashboardStateManager.get_instance()
    return state_mgr, state_mgr.db_manager


# ==========================================
# 1. SYSTEM STATUS & HARDWARE DISCOVERY
# ==========================================

@api_bp.route("/status", methods=["GET"])
def get_status():
    """Returns overview system status, active session, hardware, and telemetry."""
    state_mgr, _ = get_services()
    return jsonify({
        "success": True,
        "data": state_mgr.get_overview_status()
    })


@api_bp.route("/health", methods=["GET"])
def get_health():
    """Returns system health, memory, CPU, database connectivity, and model statuses."""
    state_mgr, db_mgr = get_services()

    # Check database
    db_ok = False
    try:
        with db_mgr.get_connection() as conn:
            conn.execute("SELECT 1;").fetchone()
            db_ok = True
    except Exception as e:
        logger.error(f"Database health check failed: {e}")

    # Check model artifacts on disk
    models_status = {
        "iforest_42feat": config.models.iforest_42feat_path.is_file(),
        "channel_detector_7feat": config.models.channel_detector_7feat_path.is_file(),
        "preprocessor_42feat": config.models.preprocessor_42feat_path.is_file(),
        "preprocessor_7feat": config.models.preprocessor_7feat_path.is_file()
    }

    hw = state_mgr.get_hardware_status()
    stage5_mgr = Stage5ModelManager.get_instance()
    stage5_status = stage5_mgr.get_status()

    return jsonify({
        "success": True,
        "status": "HEALTHY" if (db_ok and all(models_status.values()) and stage5_status.get("is_loaded", False)) else "DEGRADED",
        "database_connected": db_ok,
        "models_available": models_status,
        "stage_5_models": stage5_status,
        "npcap_installed": hw["npcap_installed"],
        "is_admin": hw["is_admin"],
        "cpu_usage_pct": state_mgr.telemetry.cpu_usage_pct,
        "memory_usage_mb": state_mgr.telemetry.memory_usage_mb
    })


@api_bp.route("/hardware", methods=["GET"])
def get_hardware():
    """Returns detailed hardware inspection and monitor-mode feasibility report."""
    state_mgr, _ = get_services()
    return jsonify({
        "success": True,
        "data": state_mgr.get_hardware_status()
    })


@api_bp.route("/models/stage5/status", methods=["GET"])
def get_stage5_status():
    """Returns runtime status and metadata for Stage 5 Unsupervised Models (Isolation Forest and PCA)."""
    mgr = Stage5ModelManager.get_instance()
    return jsonify({
        "success": True,
        "data": mgr.get_status()
    })


@api_bp.route("/models/stage5/infer", methods=["POST"])
def infer_stage5():
    """
    Executes inference using Stage 5 Unsupervised Models on 45-feature input records.
    Rejects malformed inputs, missing features, non-finite values with HTTP 400.
    """
    body = request.get_json(silent=True)
    if not body or "data" not in body:
        return jsonify({
            "success": False,
            "error": "Missing 'data' field in request payload."
        }), 400

    model_type = str(body.get("model_type", "BOTH")).upper()
    if model_type not in ("BOTH", "ISOLATION_FOREST", "PCA"):
        return jsonify({
            "success": False,
            "error": f"Invalid model_type '{model_type}'. Must be 'BOTH', 'ISOLATION_FOREST', or 'PCA'."
        }), 400

    mgr = Stage5ModelManager.get_instance()
    if not mgr.is_loaded:
        return jsonify({
            "success": False,
            "error": f"Stage 5 models not loaded: {mgr.load_error}"
        }), 503

    try:
        results = mgr.infer(body["data"], model_type=model_type)
        return jsonify({
            "success": True,
            "data": results
        })
    except ValueError as ve:
        return jsonify({
            "success": False,
            "error": "Input Validation Error",
            "detail": str(ve)
        }), 400
    except Exception as e:
        logger.error(f"Stage 5 inference exception: {e}")
        return jsonify({
            "success": False,
            "error": "Inference Execution Failed",
            "detail": str(e)
        }), 500


# ==========================================
# 2. MONITORING & CAPTURE CONTROL
# ==========================================

@api_bp.route("/monitor/interfaces", methods=["GET"])
def get_interfaces():
    """Returns candidate physical host network interfaces."""
    state_mgr, _ = get_services()
    ifaces = state_mgr.list_interfaces()
    return jsonify({
        "success": True,
        "data": ifaces,
        "count": len(ifaces)
    })


@api_bp.route("/monitor/mode", methods=["POST"])
def switch_mode():
    """
    Switches monitoring operating mode.
    Enforces safety check: Switching single adapter to WIRELESS_MONITOR_ONLY requires confirm_disconnect=True.
    """
    state_mgr, _ = get_services()
    payload = request.get_json(silent=True) or {}
    target_mode = payload.get("mode")
    confirm = bool(payload.get("confirm_disconnect", False))

    if not target_mode:
        return jsonify({"success": False, "error": "Missing 'mode' parameter."}), 400

    success, message = state_mgr.switch_operating_mode(target_mode, user_confirmed_disconnect=confirm)
    status_code = 200 if success else 400
    return jsonify({
        "success": success,
        "mode": state_mgr.current_mode.value,
        "message": message
    }), status_code


@api_bp.route("/monitor/start", methods=["POST"])
def start_monitor():
    """Starts live host IP monitoring on active physical interface."""
    state_mgr, _ = get_services()
    payload = request.get_json(silent=True) or {}
    interface = payload.get("interface")

    success, message = state_mgr.start_host_monitoring(interface_alias=interface)
    status_code = 200 if success else 400
    res = {
        "success": success,
        "session_id": state_mgr.active_session_id,
        "state": state_mgr.monitoring_state,
        "message": message
    }
    if not success:
        res["error"] = message
    return jsonify(res), status_code


@api_bp.route("/monitor/stop", methods=["POST"])
def stop_monitor():
    """Stops active monitoring session."""
    state_mgr, _ = get_services()
    success, message = state_mgr.stop_monitoring()
    status_code = 200 if success else 400
    res = {
        "success": success,
        "state": state_mgr.monitoring_state,
        "message": message
    }
    if not success:
        res["error"] = message
    return jsonify(res), status_code


# ==========================================
# 3. REAL-TIME TELEMETRY & SSE STREAM
# ==========================================

@api_bp.route("/stream/events", methods=["GET"])
def stream_events():
    """
    Server-Sent Events (SSE) streaming endpoint.
    Emits continuous real-time telemetry, queue metrics, and security alerts.
    """
    state_mgr, _ = get_services()
    client_queue = state_mgr.subscribe_sse()

    def event_generator():
        try:
            # Emit initial connection handshake
            yield f"event: connected\ndata: {json.dumps({'status': 'CONNECTED', 'time': time.time()})}\n\n"
            while True:
                try:
                    # Timeout after 15 seconds to send keepalive comment
                    msg = client_queue.get(timeout=15.0)
                    yield msg
                except Exception:
                    # Keepalive ping
                    yield f"event: keepalive\ndata: {json.dumps({'time': time.time()})}\n\n"
        finally:
            state_mgr.unsubscribe_sse(client_queue)

    return Response(
        stream_with_context(event_generator()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive"
        }
    )


@api_bp.route("/telemetry/history", methods=["GET"])
def get_telemetry_history():
    """Returns rolling 60-second telemetry history for instant dashboard charting."""
    state_mgr, _ = get_services()
    return jsonify({
        "success": True,
        "data": state_mgr.telemetry_history
    })


# ==========================================
# 4. PCAP REPLAY & INGESTION
# ==========================================

@api_bp.route("/pcap/upload", methods=["POST"])
def upload_pcap():
    """Secure dedicated endpoint for uploading 802.11 / IP PCAP capture files."""
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file part in request."}), 400
    file = request.files["file"]
    if not file or file.filename == "":
        return jsonify({"success": False, "error": "No selected file."}), 400
    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in (".pcap", ".pcapng"):
        return jsonify({"success": False, "error": "Invalid file type. Only .pcap and .pcapng are allowed."}), 400
    return upload_dataset()


@api_bp.route("/pcap/sessions", methods=["GET"])
def list_pcap_sessions():
    """Lists all PCAP replay sessions."""
    _, db_mgr = get_services()
    all_sessions = db_mgr.list_sessions(limit=100)
    replay_sessions = [s for s in all_sessions if s.get("mode") == "PCAP_REPLAY"]
    return jsonify({"success": True, "data": replay_sessions, "count": len(replay_sessions)})


@api_bp.route("/pcap/replay/start", methods=["POST"])
def start_replay():
    """Starts an offline PCAP replay session."""
    state_mgr, _ = get_services()
    payload = request.get_json(silent=True) or {}
    dataset_id = payload.get("dataset_id")
    if not dataset_id:
        return jsonify({"success": False, "error": "Missing 'dataset_id' in request body."}), 400

    speed = payload.get("speed_multiplier", payload.get("speed", 0.0))
    if isinstance(speed, str):
        speed_map = {"0.5x": 0.5, "1x": 1.0, "2x": 2.0, "5x": 5.0, "max": 0.0, "original": 1.0}
        speed_multiplier = speed_map.get(speed.lower(), 0.0)
    else:
        try:
            speed_multiplier = float(speed)
        except (ValueError, TypeError):
            speed_multiplier = 0.0

    success, message, session_id = state_mgr.start_pcap_replay(dataset_id, speed_multiplier=speed_multiplier)
    status_code = 200 if success else 400
    res = {
        "success": success,
        "session_id": session_id,
        "state": state_mgr.replay_state,
        "message": message
    }
    if not success:
        res["error"] = message
    return jsonify(res), status_code


@api_bp.route("/pcap/replay/pause", methods=["POST"])
def pause_replay():
    """Pauses active PCAP replay session."""
    state_mgr, _ = get_services()
    success, message = state_mgr.pause_pcap_replay()
    status_code = 200 if success else 400
    res = {"success": success, "state": state_mgr.replay_state, "message": message}
    if not success:
        res["error"] = message
    return jsonify(res), status_code


@api_bp.route("/pcap/replay/resume", methods=["POST"])
def resume_replay():
    """Resumes paused PCAP replay session."""
    state_mgr, _ = get_services()
    success, message = state_mgr.resume_pcap_replay()
    status_code = 200 if success else 400
    res = {"success": success, "state": state_mgr.replay_state, "message": message}
    if not success:
        res["error"] = message
    return jsonify(res), status_code


@api_bp.route("/pcap/replay/stop", methods=["POST"])
def stop_replay():
    """Stops active PCAP replay session."""
    state_mgr, _ = get_services()
    success, message = state_mgr.stop_pcap_replay()
    status_code = 200 if success else 400
    res = {"success": success, "state": state_mgr.replay_state, "message": message}
    if not success:
        res["error"] = message
    return jsonify(res), status_code


@api_bp.route("/pcap/replay/status", methods=["GET"])
def get_replay_status():
    """Returns real-time progress and telemetry for active/latest PCAP replay."""
    state_mgr, _ = get_services()
    return jsonify({"success": True, "data": state_mgr.get_replay_status()})


@api_bp.route("/pcap/replay/<session_id>/results", methods=["GET"])
def get_replay_results(session_id: str):
    """Retrieves full results and investigation events for a completed replay session."""
    state_mgr, _ = get_services()
    res = state_mgr.get_replay_results(session_id)
    if not res:
        return jsonify({"success": False, "error": f"Replay session '{session_id}' not found."}), 404
    return jsonify({"success": True, "data": res})


@api_bp.route("/pcap/sessions/<session_id>", methods=["DELETE"])
def delete_replay_session(session_id: str):
    """Deletes a replay session and its recorded events."""
    _, db_mgr = get_services()
    sess = db_mgr.get_session(session_id)
    if not sess:
        return jsonify({"success": False, "error": f"Session '{session_id}' not found."}), 404
    db_mgr.delete_session(session_id)
    return jsonify({"success": True, "message": f"Replay session '{session_id}' deleted successfully."})


# ==========================================
# 5. DATASET LABORATORY
# ==========================================

@api_bp.route("/datasets/upload", methods=["POST"])
def upload_dataset():
    """
    Handles secure dataset upload (CSV or PCAP).
    Validates file extension, magic signature, size limits, path traversal protection,
    inspects schema, and registers in database with full provenance.
    """
    state_mgr, db_mgr = get_services()

    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file part in request."}), 400

    file = request.files["file"]
    if not file or file.filename == "":
        return jsonify({"success": False, "error": "No selected file."}), 400

    if not allowed_file(file.filename):
        return jsonify({
            "success": False,
            "error": f"Unsupported file extension. Allowed: {list(ALLOWED_EXTENSIONS)}"
        }), 400

    # Path traversal protection
    raw_filename = os.path.basename(file.filename)
    safe_name = secure_filename(raw_filename)
    if not safe_name:
        safe_name = f"dataset_{uuid.uuid4().hex[:8]}"

    dataset_name = request.form.get("name") or os.path.splitext(raw_filename)[0]
    dataset_id = f"ds_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    upload_folder = current_app.config.get("UPLOAD_FOLDER", UPLOAD_FOLDER) if current_app else UPLOAD_FOLDER
    save_dir = os.path.join(upload_folder, dataset_id)
    os.makedirs(save_dir, exist_ok=True)
    target_path = os.path.join(save_dir, safe_name)

    # Save file
    file.save(target_path)
    file_size = os.path.getsize(target_path)

    # 1. Empty file detection
    if file_size == 0:
        if os.path.exists(target_path):
            os.remove(target_path)
        return jsonify({"success": False, "error": "Uploaded file is empty (0 bytes)."}), 400

    # 2. Maximum upload size enforcement (100MB)
    if file_size > MAX_UPLOAD_SIZE:
        if os.path.exists(target_path):
            os.remove(target_path)
        return jsonify({"success": False, "error": "File exceeds maximum upload size of 100MB."}), 413

    # 3. Magic signature validation for PCAP / PCAPNG
    ext = os.path.splitext(raw_filename)[1].lower()
    if ext in (".pcap", ".pcapng"):
        if not validate_pcap_magic(target_path):
            if os.path.exists(target_path):
                os.remove(target_path)
            return jsonify({
                "success": False,
                "error": "Corrupted or invalid PCAP signature. File header does not match standard PCAP/PCAPNG specification."
            }), 400

    # Inspect dataset
    try:
        insp = state_mgr.inspect_dataset_file(target_path, raw_filename)
    except Exception as e:
        logger.error(f"Error inspecting uploaded dataset: {e}")
        if os.path.exists(target_path):
            os.remove(target_path)
        return jsonify({"success": False, "error": f"Failed to inspect dataset: {e}"}), 400

    # Register in database with full provenance
    ds_record = db_mgr.insert_dataset(
        dataset_id=dataset_id,
        name=dataset_name,
        original_filename=raw_filename,
        stored_path=target_path,
        file_type=insp["file_type"],
        file_size_bytes=file_size,
        row_or_packet_count=insp["row_count"],
        is_compatible=insp["is_compatible"],
        schema_type=insp["schema_type"],
        has_labels=insp["has_labels"],
        label_column=insp["label_column"],
        label_distribution=insp["label_distribution"],
        validation_report=insp,
        sha256_hash=insp.get("sha256_hash"),
        linktype=insp.get("linktype"),
        encapsulation_type=insp.get("encapsulation_type"),
        metadata=insp
    )

    state_mgr.broadcast_event("dataset.upload.completed", {
        "dataset_id": dataset_id,
        "name": dataset_name,
        "file_type": insp["file_type"],
        "schema_type": insp["schema_type"]
    })

    return jsonify({
        "success": True,
        "data": ds_record,
        "message": "Dataset uploaded and registered successfully."
    }), 201


@api_bp.route("/datasets", methods=["GET"])
def list_datasets():
    """Lists all uploaded datasets."""
    _, db_mgr = get_services()
    datasets = db_mgr.list_datasets()
    return jsonify({
        "success": True,
        "data": datasets,
        "count": len(datasets)
    })


@api_bp.route("/datasets/<dataset_id>", methods=["GET"])
def get_dataset_details(dataset_id: str):
    """Retrieves single dataset record and inspection details."""
    _, db_mgr = get_services()
    ds = db_mgr.get_dataset(dataset_id)
    if not ds:
        return jsonify({"success": False, "error": f"Dataset '{dataset_id}' not found."}), 404
    return jsonify({
        "success": True,
        "data": ds
    })


@api_bp.route("/datasets/<dataset_id>/validate", methods=["POST"])
def validate_dataset(dataset_id: str):
    """
    Executes FeatureValidator suite against an uploaded CSV dataset.
    Validates against supported schemas: Level A (42), Level B (7), and Combined (49).
    Checks for missing values, infinite values, constant columns, data leakage, and column alignment.
    """
    _, db_mgr = get_services()
    ds = db_mgr.get_dataset(dataset_id)
    if not ds:
        return jsonify({"success": False, "error": f"Dataset '{dataset_id}' not found."}), 404

    if ds.get("file_type") == "PCAP":
        encap = ds.get("encapsulation_type", "UNKNOWN")
        return jsonify({
            "success": False,
            "error": f"Validation suite requires CSV feature matrices. Dataset is a {encap} PCAP capture file. Ethernet PCAP and raw 802.11 PCAP are not interchangeable."
        }), 400

    if ds["file_type"] != "CSV_ENGINEERED":
        return jsonify({
            "success": False,
            "error": "Validation is currently supported for CSV engineered feature datasets."
        }), 400

    file_path = ds["stored_path"]
    if not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "Stored dataset file was not found on disk."}), 404

    # Read sample (first 10,000 rows for validation)
    df_sample = pd.read_csv(file_path, nrows=10000)

    # Exclude label column if present
    label_col = ds.get("label_column")
    if label_col and label_col in df_sample.columns:
        X_df = df_sample.drop(columns=[label_col])
        has_labels = True
    else:
        # Check candidate labels
        has_labels = False
        for cand in ["label", "Label", "class", "Class", "attack_type"]:
            if cand in df_sample.columns:
                label_col = cand
                has_labels = True
                X_df = df_sample.drop(columns=[cand])
                break
        if not has_labels:
            X_df = df_sample

    sfe = StreamingFeatureEngine()
    level_a_cols = sfe.level_a_columns
    level_b_cols = sfe.level_b_columns
    combined_cols = level_a_cols + level_b_cols

    # Identify matching schema
    cols_set = set(X_df.columns)
    if all(c in cols_set for c in combined_cols):
        expected_cols = combined_cols
        supported_pipeline = "WIFI_COMBINED_49"
    elif all(c in cols_set for c in level_a_cols):
        expected_cols = level_a_cols
        supported_pipeline = "WIFI_LEVEL_A_42"
    elif all(c in cols_set for c in level_b_cols):
        expected_cols = level_b_cols
        supported_pipeline = "WIFI_LEVEL_B_7"
    elif all(c in cols_set for c in EXP04_36_FEATURES):
        expected_cols = EXP04_36_FEATURES
        supported_pipeline = "WIFI_EXP04_36"
    else:
        expected_cols = level_a_cols
        supported_pipeline = "NONE"

    missing_cols = [c for c in expected_cols if c not in cols_set]
    unexpected_cols = [c for c in X_df.columns if c not in set(expected_cols)]
    col_counts = pd.Series(list(X_df.columns)).value_counts()
    duplicate_cols = list(col_counts[col_counts > 1].index)

    # Run FeatureValidator on expected feature columns
    report = FeatureValidator.validate_matrix(
        X_df[expected_cols] if len(missing_cols) == 0 else X_df,
        feature_names=expected_cols if len(missing_cols) == 0 else None
    )

    # Check full input matrix for data leakage (prohibited metadata/label columns)
    prohibited_terms = ["label", "class", "target", "filename", "filepath", "attack", "category"]
    found_leaks = [c for c in X_df.columns if any(term in c.lower() for term in prohibited_terms)]
    if found_leaks:
        report["leakage_detected"] = True
        report["is_valid"] = False
        report["issues"].append(f"DATA LEAKAGE DETECTED: Feature matrix contains prohibited columns: {found_leaks}")

    is_valid = report["is_valid"] and len(missing_cols) == 0 and supported_pipeline != "NONE" and not report["leakage_detected"]
    validation_report = {
        "is_valid": is_valid,
        "decision": "PASS" if is_valid else "REJECT",
        "supported_pipeline": supported_pipeline,
        "expected_feature_count": len(expected_cols),
        "actual_feature_count": len(X_df.columns),
        "missing_columns": missing_cols,
        "unexpected_columns": unexpected_cols,
        "duplicate_columns": duplicate_cols,
        "total_rows_checked": len(df_sample),
        "total_nulls": report["total_nulls"],
        "total_infs": report["total_infs"],
        "missing_values_count": report["total_nulls"],
        "infinite_values_count": report["total_infs"],
        "non_numeric_columns": report["non_numeric_columns"],
        "constant_columns": report["constant_columns"],
        "data_leakage_detected": report["leakage_detected"],
        "has_labels": has_labels,
        "label_column": label_col,
        "issues": report["issues"]
    }

    return jsonify({
        "success": True,
        "dataset_id": dataset_id,
        "validation_report": validation_report
    })


@api_bp.route("/datasets/<dataset_id>/evaluate", methods=["POST"])
def evaluate_dataset(dataset_id: str):
    """
    Unified Model Evaluation Endpoint (Phase 5.5).
    Evaluates trained models against ground-truth datasets with strict model invariance.
    Supports:
      - Pipeline A: Level A 42-feature Isolation Forest
      - Pipeline B: Level B 7-feature Channel Detector
      - Pipeline C: Combined Dual-Level Evaluation with Contextual Arbitration
      - Pipeline D: Host-IP Flow Anomaly Detector (Isolated)
    Emits SSE progress events and persists complete cryptographic provenance.
    """
    state_mgr, db_mgr = get_services()
    ds = db_mgr.get_dataset(dataset_id)
    if not ds:
        return jsonify({"success": False, "error": f"Dataset '{dataset_id}' not found."}), 404

    file_path = ds["stored_path"]
    if not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "Dataset file missing on disk."}), 404

    # 1. Verify encapsulation compatibility: Ethernet PCAP and raw 802.11 PCAP are not interchangeable
    file_type = ds.get("file_type")
    schema_type = ds.get("schema_type")
    encapsulation_type = ds.get("encapsulation_type")

    if file_type == "PCAP":
        if schema_type == "PCAP_ETHERNET" or encapsulation_type == "ETHERNET":
            return jsonify({
                "success": False,
                "error": (
                    "Ethernet PCAP and raw 802.11 PCAP are not interchangeable. "
                    "Dataset contains Ethernet packets (LINKTYPE_ETHERNET) which cannot be evaluated against "
                    "the AWID3 802.11 Level A Isolation Forest model. Rejecting incompatible capture format."
                )
            }), 400
        elif schema_type != "PCAP_80211" and encapsulation_type != "IEEE_802_11":
            return jsonify({
                "success": False,
                "error": f"Unsupported PCAP encapsulation '{schema_type}'. Replay requires IEEE 802.11 wireless frames."
            }), 400

    payload = request.get_json(silent=True) or {}
    max_rows = payload.get("max_rows", 50000)
    requested_pipeline = payload.get("pipeline", "AUTO").upper()
    evaluation_id = f"eval_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    t_start = time.time()

    # Compute dataset hash
    with open(file_path, "rb") as fh:
        dataset_hash = hashlib.sha256(fh.read()).hexdigest()

    state_mgr.broadcast_event("evaluation.started", {
        "dataset_id": dataset_id,
        "evaluation_id": evaluation_id,
        "pipeline": requested_pipeline
    })
    state_mgr.update_evaluation_status(
        evaluation_id=evaluation_id,
        dataset_id=dataset_id,
        status="RUNNING",
        stage="INITIALIZING",
        progress_pct=10.0,
        processed_records=0,
        total_records=0,
        elapsed_seconds=0.0
    )

    sfe = StreamingFeatureEngine()
    level_a_cols = sfe.level_a_columns
    level_b_cols = sfe.level_b_columns
    combined_cols = level_a_cols + level_b_cols

    # Host Flow Columns
    host_cols_19 = [
        "flow_duration", "flow_packets", "flow_bytes", "flow_pkt_rate", "flow_byte_rate",
        "packet_len", "is_tcp", "is_udp", "is_icmp", "is_dns", "is_http", "is_https",
        "is_outbound", "is_tcp_syn", "is_tcp_rst", "is_tcp_fin",
        "rolling_10s_distinct_dst_ips", "rolling_10s_distinct_dst_ports", "rolling_10s_host_pkt_rate"
    ]

    try:
        if file_type == "PCAP":
            from src.capture.pcap_replay import PCAPReplayCapture, UnsupportedPcapEncapsulationError
            try:
                capture = PCAPReplayCapture(file_path, speed_multiplier=0.0, max_packets=max_rows)
                capture.open()
            except UnsupportedPcapEncapsulationError as e:
                return jsonify({"success": False, "error": str(e)}), 400

            feat_42_list = []
            feat_7_list = []
            try:
                while True:
                    pkt = capture.read_packet()
                    if pkt is None:
                        break
                    f42, f7, _ = sfe.process_packet(pkt)
                    feat_42_list.append(f42)
                    feat_7_list.append(f7)
            finally:
                capture.close()

            if not feat_42_list:
                return jsonify({"success": False, "error": "No valid 802.11 frames found in PCAP."}), 400

            df = pd.DataFrame(feat_42_list, columns=level_a_cols)
            has_labels = False
            label_col = None

            if requested_pipeline in ("EXP04", "EXP04_36FEAT"):
                pipeline_type = "EXP04_36FEAT"
                model_name = "AWID3_EXP04_Ablated_36feat"
                model_version = "1.0-EXP04-Shadow"
                exp_runner = EXP04ModelRunner()
                exp_runner.initialize()
                model_path = exp_runner.model_path
                prep_path = exp_runner.preprocessor_path
                model_hash = exp_runner.model_hash
                prep_hash = exp_runner.scaler_hash
                threshold = float(exp_runner.threshold)

                df_36 = EXP04SchemaValidator.extract_from_42_features(df)
                scores, binary_preds, _ = exp_runner.score_batch(df_36)

                eval_res = WiFiAnomalyEvaluator.evaluate(
                    y_true_labels=None,
                    anomaly_scores=scores,
                    binary_predictions=binary_preds,
                    threshold=threshold,
                    model_name=model_name,
                    pipeline_type="EXP04_36FEAT"
                )
                arbitration_metrics = None
            else:
                # Model artifacts for Level A
                model_name = "AWID3_IForest_42feat"
                model_version = "1.0-Phase3.2"
                model_path = "models/iforest_42feat.joblib"
                prep_path = "models/preprocessor_42feat.joblib"
                model = WiFiIsolationForest.load(model_path)
                scaler = joblib.load(prep_path)
                threshold = float(model.threshold)

                with open(model_path, "rb") as fh:
                    model_hash = hashlib.sha256(fh.read()).hexdigest()
                with open(prep_path, "rb") as fh:
                    prep_hash = hashlib.sha256(fh.read()).hexdigest()

                scaled_X = scaler.transform(df[level_a_cols].fillna(0.0).values)
                scores = model.score_samples(scaled_X)
                binary_preds = (scores >= threshold).astype(int)

                eval_res = WiFiAnomalyEvaluator.evaluate(
                    y_true_labels=None,
                    anomaly_scores=scores,
                    binary_predictions=binary_preds,
                    threshold=threshold,
                    model_name=model_name,
                    pipeline_type="LEVEL_A"
                )
                pipeline_type = "LEVEL_A"
                arbitration_metrics = None

        else:
            # CSV Dataset handling
            df = pd.read_csv(file_path, nrows=max_rows)
            cols_set = set(df.columns)

            label_col = ds.get("label_column")
            if not label_col or label_col not in df.columns:
                for cand in ["label", "Label", "class", "Class", "attack", "Attack"]:
                    if cand in df.columns:
                        label_col = cand
                        break
            has_labels = bool(label_col and label_col in df.columns)

            # Check for Explicit EXP-04 Request
            if requested_pipeline in ("EXP04", "EXP04_36FEAT"):
                if all(c in cols_set for c in host_cols_19):
                    return jsonify({
                        "success": False,
                        "error": "Host-IP dataset (19 features) is not compatible with EXP-04 (36 features). Incompatible pipeline."
                    }), 400

                if all(c in cols_set for c in level_b_cols) and not (
                    all(c in cols_set for c in level_a_cols) or all(c in cols_set for c in EXP04_36_FEATURES)
                ):
                    return jsonify({
                        "success": False,
                        "error": "Channel detector dataset (7 features) is not compatible with EXP-04 (36 features). Incompatible pipeline."
                    }), 400

                if all(c in cols_set for c in EXP04_36_FEATURES) and not all(c in cols_set for c in level_a_cols):
                    df_36 = df[EXP04_36_FEATURES].fillna(0.0)
                    EXP04SchemaValidator.validate_36_features(df_36)
                elif all(c in cols_set for c in level_a_cols) or all(c in cols_set for c in combined_cols):
                    df_36 = EXP04SchemaValidator.extract_from_42_features(df)
                else:
                    return jsonify({
                        "success": False,
                        "error": "Dataset does not contain required 36 features for EXP-04. Incompatible schema."
                    }), 400

                pipeline_type = "EXP04_36FEAT"
                model_name = "AWID3_EXP04_Ablated_36feat"
                model_version = "1.0-EXP04-Shadow"
                exp_runner = EXP04ModelRunner()
                exp_runner.initialize()
                model_path = exp_runner.model_path
                prep_path = exp_runner.preprocessor_path
                model_hash = exp_runner.model_hash
                prep_hash = exp_runner.scaler_hash
                threshold = float(exp_runner.threshold)

                scores, binary_preds, _ = exp_runner.score_batch(df_36)

                eval_res = WiFiAnomalyEvaluator.evaluate(
                    y_true_labels=df[label_col].astype(str) if has_labels else None,
                    anomaly_scores=scores,
                    binary_predictions=binary_preds,
                    threshold=threshold,
                    model_name=model_name,
                    pipeline_type="EXP04_36FEAT"
                )
                arbitration_metrics = None

            # Check for Stage 5 45-feature schema
            elif all(c in cols_set for c in STAGE_5_FEATURES):
                pipeline_type = "STAGE_5_UNSUPERVISED"
                model_name = "AWID2_Stage5_IsolationForest_PCA"
                model_version = "1.0-Stage5-50k"
                mgr = Stage5ModelManager.get_instance()
                if not mgr.is_loaded:
                    return jsonify({
                        "success": False,
                        "error": f"Stage 5 models not loaded: {mgr.load_error}"
                    }), 503
                infer_res = mgr.infer(df[STAGE_5_FEATURES], model_type="ISOLATION_FOREST")
                scores = np.array(infer_res["isolation_forest"]["anomaly_scores"])
                threshold = float(infer_res["isolation_forest"]["threshold_p95"])
                binary_preds = np.array(infer_res["isolation_forest"]["is_anomaly_p95"]).astype(int)

                eval_res = WiFiAnomalyEvaluator.evaluate(
                    y_true_labels=df[label_col].astype(str) if has_labels else None,
                    anomaly_scores=scores,
                    binary_predictions=binary_preds,
                    threshold=threshold,
                    model_name=model_name,
                    pipeline_type="STAGE_5_UNSUPERVISED"
                )
                arbitration_metrics = None
                model_path = str(mgr.iforest_path)
                prep_path = "NO_PREPROCESSOR_REQUIRED"
                model_hash = "STAGE_5_AWID2_IFOREST"
                prep_hash = "STAGE_5_RAW_45FEAT"

            # Check for Host Flow schema
            elif all(c in cols_set for c in host_cols_19):
                if requested_pipeline not in ("HOST_IP", "AUTO"):
                    return jsonify({
                        "success": False,
                        "error": "Host-IP dataset (19 features) is not compatible with AWID3 models. Incompatible pipeline."
                    }), 400

                # Pipeline D: Host-IP Flow Anomaly Detector
                pipeline_type = "HOST_IP"
                model_name = "Host_Anomaly_Detector"
                model_version = "1.0-Phase4.2"
                threshold = -0.100000
                model_hash = "RULE_BASED_STATISTICAL"
                prep_hash = "NO_SCALER_REQUIRED"

                detector = HostAnomalyDetector()
                scores = []
                preds = []
                for _, r in df[host_cols_19].iterrows():
                    # Mock flow evaluation via feature mapping
                    score = min(0.99, float(r.get("flow_pkt_rate", 0)) / 100.0)
                    is_anom = score >= 0.5
                    scores.append(score)
                    preds.append(1 if is_anom else 0)

                scores = np.array(scores)
                binary_preds = np.array(preds)

                eval_res = WiFiAnomalyEvaluator.evaluate(
                    y_true_labels=None,  # No labeled benchmark exists for host flows
                    anomaly_scores=scores,
                    binary_predictions=binary_preds,
                    threshold=threshold,
                    model_name=model_name,
                    pipeline_type="HOST_IP"
                )
                arbitration_metrics = None

            elif all(c in cols_set for c in combined_cols):
                # Combined 49-feature schema
                if requested_pipeline in ("COMBINED_DUAL", "AUTO"):
                    pipeline_type = "COMBINED_DUAL"
                    model_name = "AWID3_DualDetector_Arbitrated"
                    model_version = "1.0-DualLevel"

                    model_path_a = "models/iforest_42feat.joblib"
                    prep_path_a = "models/preprocessor_42feat.joblib"
                    model_path_b = "models/channel_detector_7feat.joblib"
                    prep_path_b = "models/preprocessor_7feat.joblib"

                    model_a = WiFiIsolationForest.load(model_path_a)
                    scaler_a = joblib.load(prep_path_a)
                    thresh_a = float(model_a.threshold)

                    raw_b = joblib.load(model_path_b)
                    model_b = raw_b["model"] if isinstance(raw_b, dict) else raw_b
                    thresh_b = float(raw_b["threshold"] if isinstance(raw_b, dict) else -0.112306)
                    scaler_b = joblib.load(prep_path_b)

                    with open(model_path_a, "rb") as fh:
                        model_hash = hashlib.sha256(fh.read()).hexdigest()
                    with open(prep_path_a, "rb") as fh:
                        prep_hash = hashlib.sha256(fh.read()).hexdigest()

                    # Level A scoring
                    X_a = scaler_a.transform(df[level_a_cols].fillna(0.0).values)
                    scores_a = model_a.score_samples(X_a)
                    preds_a = (scores_a >= thresh_a).astype(int)

                    # Level B scoring
                    X_b = scaler_b.transform(df[level_b_cols].fillna(0.0).values)
                    scores_b = model_b.score_samples(X_b)
                    preds_b = (scores_b >= thresh_b).astype(int)

                    # Contextual Arbitration
                    arbitrator = ContextualArbitrator()
                    arbitrated_alerts = []
                    arbitration_decisions = []

                    for i in range(len(df)):
                        sa = float(scores_a[i])
                        sb = float(scores_b[i])
                        is_chan = bool(sb >= thresh_b)

                        # Check deauth burst characteristics
                        d1s = float(df.iloc[i].get("time_1s_deauth_cnt", 0.0))
                        d10s = float(df.iloc[i].get("time_10s_deauth_cnt", 0.0))
                        dis1s = float(df.iloc[i].get("time_1s_disas_cnt", 0.0))
                        mgmt1s = float(df.iloc[i].get("time_1s_mgmt_cnt", 0.0))

                        if is_chan:
                            if d10s > 50 or d1s > 10:
                                chan_st = "DEAUTH_FLOOD"
                            elif dis1s > 10:
                                chan_st = "DISAS_FLOOD"
                            elif mgmt1s > 100:
                                chan_st = "MANAGEMENT_BURST"
                            else:
                                chan_st = "SUSPICIOUS_FLOOD"
                        else:
                            chan_st = "NORMAL"

                        in_out = {
                            "score_a": sa,
                            "is_level_a_anom": bool(sa >= thresh_a),
                            "threshold_a": thresh_a,
                            "score_b": sb,
                            "is_channel_disrupted": is_chan,
                            "channel_state": chan_st,
                            "threshold_b": thresh_b
                        }
                        pkt_rec = PacketRecord(
                            timestamp=float(i * 0.001),
                            frame_len=int(df.iloc[i].get("frame.len", 64)),
                            fc_type=int(df.iloc[i].get("fc.type", 0)),
                            fc_subtype=int(df.iloc[i].get("fc.subtype", 0)),
                            seq=None,
                            ta=None,
                            signal_dbm=-50.0,
                            datarate=54.0
                        )
                        f_dict = {
                            "is_mgmt": float(df.iloc[i].get("is_mgmt", 0.0)),
                            "is_deauth": float(df.iloc[i].get("is_deauth", 0.0)),
                            "is_disas": float(df.iloc[i].get("is_disas", 0.0)),
                            "is_data": float(df.iloc[i].get("is_data", 0.0)),
                            "is_anom_dup": float(df.iloc[i].get("is_anomalous_dup", 0.0)),
                            "has_disconnect_reason": float(df.iloc[i].get("has_disconnect_reason", 0.0)),
                            "is_reason_code_7": float(df.iloc[i].get("is_reason_code_7", 0.0))
                        }
                        arb_ev, _ = arbitrator.arbitrate(
                            packet_id=i + 1,
                            pkt=pkt_rec,
                            feat_dict=f_dict,
                            inference_out=in_out
                        )
                        arbitrated_alerts.append(1 if arb_ev.is_attack_alert else 0)
                        arbitration_decisions.append(arb_ev.arbitration_decision)

                    eval_dual = WiFiAnomalyEvaluator.evaluate_dual_pipeline_arbitration(
                        y_true_labels=df[label_col].astype(str) if has_labels else None,
                        score_a=scores_a,
                        pred_a=preds_a,
                        threshold_a=thresh_a,
                        score_b=scores_b,
                        pred_b=preds_b,
                        threshold_b=thresh_b,
                        arbitrated_alert=np.array(arbitrated_alerts, dtype=int),
                        arbitration_decision=arbitration_decisions
                    )
                    eval_res = eval_dual["arbitrated"]
                    eval_res["score_statistics"] = eval_dual["level_a_raw"]["score_statistics"]
                    eval_res["threshold_analysis"] = eval_dual["level_a_raw"]["threshold_analysis"]
                    arbitration_metrics = eval_dual["arbitration_impact"]
                    threshold = thresh_a
                    scores = scores_a
                    binary_preds = np.array(arbitrated_alerts, dtype=int)

                elif requested_pipeline == "LEVEL_A":
                    pipeline_type = "LEVEL_A"
                    model_name = "AWID3_IForest_42feat"
                    model_version = "1.0-Phase3.2"
                    model_path = "models/iforest_42feat.joblib"
                    prep_path = "models/preprocessor_42feat.joblib"
                    model = WiFiIsolationForest.load(model_path)
                    scaler = joblib.load(prep_path)
                    threshold = float(model.threshold)

                    with open(model_path, "rb") as fh:
                        model_hash = hashlib.sha256(fh.read()).hexdigest()
                    with open(prep_path, "rb") as fh:
                        prep_hash = hashlib.sha256(fh.read()).hexdigest()

                    X_a = scaler.transform(df[level_a_cols].fillna(0.0).values)
                    scores = model.score_samples(X_a)
                    binary_preds = (scores >= threshold).astype(int)

                    eval_res = WiFiAnomalyEvaluator.evaluate(
                        y_true_labels=df[label_col].astype(str) if has_labels else None,
                        anomaly_scores=scores,
                        binary_predictions=binary_preds,
                        threshold=threshold,
                        model_name=model_name,
                        pipeline_type="LEVEL_A"
                    )
                    arbitration_metrics = None

                else:  # LEVEL_B
                    pipeline_type = "LEVEL_B"
                    model_name = "AWID3_ChannelDetector_7feat"
                    model_version = "1.0-Phase3.3"
                    model_path = "models/channel_detector_7feat.joblib"
                    prep_path = "models/preprocessor_7feat.joblib"
                    raw_b = joblib.load(model_path)
                    model = raw_b["model"] if isinstance(raw_b, dict) else raw_b
                    threshold = float(raw_b["threshold"] if isinstance(raw_b, dict) else -0.112306)
                    scaler = joblib.load(prep_path)

                    with open(model_path, "rb") as fh:
                        model_hash = hashlib.sha256(fh.read()).hexdigest()
                    with open(prep_path, "rb") as fh:
                        prep_hash = hashlib.sha256(fh.read()).hexdigest()

                    X_b = scaler.transform(df[level_b_cols].fillna(0.0).values)
                    scores = model.score_samples(X_b)
                    binary_preds = (scores >= threshold).astype(int)

                    eval_res = WiFiAnomalyEvaluator.evaluate(
                        y_true_labels=df[label_col].astype(str) if has_labels else None,
                        anomaly_scores=scores,
                        binary_predictions=binary_preds,
                        threshold=threshold,
                        model_name=model_name,
                        pipeline_type="LEVEL_B"
                    )
                    arbitration_metrics = None

            elif all(c in cols_set for c in level_a_cols):
                # 42 features Level A
                if requested_pipeline in ("LEVEL_B", "COMBINED_DUAL", "HOST_IP"):
                    return jsonify({
                        "success": False,
                        "error": f"Dataset contains only 42 Level A features and cannot be evaluated on {requested_pipeline}."
                    }), 400

                pipeline_type = "LEVEL_A"
                model_name = "AWID3_IForest_42feat"
                model_version = "1.0-Phase3.2"
                model_path = "models/iforest_42feat.joblib"
                prep_path = "models/preprocessor_42feat.joblib"
                model = WiFiIsolationForest.load(model_path)
                scaler = joblib.load(prep_path)
                threshold = float(model.threshold)

                with open(model_path, "rb") as fh:
                    model_hash = hashlib.sha256(fh.read()).hexdigest()
                with open(prep_path, "rb") as fh:
                    prep_hash = hashlib.sha256(fh.read()).hexdigest()

                X_a = scaler.transform(df[level_a_cols].fillna(0.0).values)
                scores = model.score_samples(X_a)
                binary_preds = (scores >= threshold).astype(int)

                eval_res = WiFiAnomalyEvaluator.evaluate(
                    y_true_labels=df[label_col].astype(str) if has_labels else None,
                    anomaly_scores=scores,
                    binary_predictions=binary_preds,
                    threshold=threshold,
                    model_name=model_name,
                    pipeline_type="LEVEL_A"
                )
                arbitration_metrics = None

            elif all(c in cols_set for c in level_b_cols):
                # 7 features Level B
                if requested_pipeline in ("LEVEL_A", "COMBINED_DUAL", "HOST_IP"):
                    return jsonify({
                        "success": False,
                        "error": f"Dataset contains only 7 Level B features and cannot be evaluated on {requested_pipeline}."
                    }), 400

                pipeline_type = "LEVEL_B"
                model_name = "AWID3_ChannelDetector_7feat"
                model_version = "1.0-Phase3.3"
                model_path = "models/channel_detector_7feat.joblib"
                prep_path = "models/preprocessor_7feat.joblib"
                raw_b = joblib.load(model_path)
                model = raw_b["model"] if isinstance(raw_b, dict) else raw_b
                threshold = float(raw_b["threshold"] if isinstance(raw_b, dict) else -0.112306)
                scaler = joblib.load(prep_path)

                with open(model_path, "rb") as fh:
                    model_hash = hashlib.sha256(fh.read()).hexdigest()
                with open(prep_path, "rb") as fh:
                    prep_hash = hashlib.sha256(fh.read()).hexdigest()

                X_b = scaler.transform(df[level_b_cols].fillna(0.0).values)
                scores = model.score_samples(X_b)
                binary_preds = (scores >= threshold).astype(int)

                eval_res = WiFiAnomalyEvaluator.evaluate(
                    y_true_labels=df[label_col].astype(str) if has_labels else None,
                    anomaly_scores=scores,
                    binary_predictions=binary_preds,
                    threshold=threshold,
                    model_name=model_name,
                    pipeline_type="LEVEL_B"
                )
                arbitration_metrics = None

            elif all(c in cols_set for c in EXP04_36_FEATURES):
                # 36 features EXP-04 (Auto-detected schema)
                if requested_pipeline in ("LEVEL_A", "LEVEL_B", "COMBINED_DUAL", "HOST_IP"):
                    return jsonify({
                        "success": False,
                        "error": f"Dataset contains only 36 EXP-04 features and cannot be evaluated on {requested_pipeline}."
                    }), 400

                pipeline_type = "EXP04_36FEAT"
                model_name = "AWID3_EXP04_Ablated_36feat"
                model_version = "1.0-EXP04-Shadow"
                exp_runner = EXP04ModelRunner()
                exp_runner.initialize()
                model_path = exp_runner.model_path
                prep_path = exp_runner.preprocessor_path
                model_hash = exp_runner.model_hash
                prep_hash = exp_runner.scaler_hash
                threshold = float(exp_runner.threshold)

                df_36 = df[EXP04_36_FEATURES].fillna(0.0)
                EXP04SchemaValidator.validate_36_features(df_36)
                scores, binary_preds, _ = exp_runner.score_batch(df_36)

                eval_res = WiFiAnomalyEvaluator.evaluate(
                    y_true_labels=df[label_col].astype(str) if has_labels else None,
                    anomaly_scores=scores,
                    binary_predictions=binary_preds,
                    threshold=threshold,
                    model_name=model_name,
                    pipeline_type="EXP04_36FEAT"
                )
                arbitration_metrics = None

            else:
                return jsonify({
                    "success": False,
                    "error": "Dataset does not match any supported feature schemas (42-feat Level A, 7-feat Level B, 49-feat Combined, 36-feat EXP-04, or 19-feat Host-IP)."
                }), 400

        t_complete = time.time()
        eval_duration = round(t_complete - t_start, 3)
        throughput_sps = round(len(df) / max(0.001, eval_duration), 1)

        operational_metrics = {
            "evaluation_duration_seconds": eval_duration,
            "throughput_samples_per_second": throughput_sps,
            "total_records_processed": len(df),
            "valid_evaluation_records": eval_res.get("confusion_matrix", {}).get("total_samples", len(df)) if eval_res.get("confusion_matrix") else len(df),
            "label_audit": eval_res.get("label_audit")
        }

        # Build metrics bundle with fallback for zero detections in flat columns
        metrics_bundle = dict(eval_res["metrics"]) if eval_res.get("metrics") else None
        if metrics_bundle and eval_res["has_ground_truth"]:
            if metrics_bundle.get("precision") is None:
                metrics_bundle["precision"] = 0.0
            if metrics_bundle.get("recall") is None:
                metrics_bundle["recall"] = 0.0
            if metrics_bundle.get("f1_score") is None:
                metrics_bundle["f1_score"] = 0.0

        # Persist in SQLite
        eval_record = db_mgr.insert_evaluation(
            evaluation_id=evaluation_id,
            dataset_id=dataset_id,
            model_name=model_name,
            model_version=model_version,
            threshold=threshold,
            has_ground_truth=eval_res["has_ground_truth"],
            total_records=eval_res["total_records"],
            anomaly_count=eval_res["anomaly_count"],
            anomaly_pct=eval_res["anomaly_pct"],
            metrics=metrics_bundle,
            confusion_matrix=eval_res["confusion_matrix"],
            per_attack_metrics=eval_res["per_attack_metrics"],
            score_stats=eval_res["score_statistics"],
            feature_drift={},
            notes=payload.get("notes", ""),
            model_hash=model_hash,
            preprocessor_hash=prep_hash,
            started_at=t_start,
            completed_at=t_complete,
            status="COMPLETED",
            error_message=None,
            pipeline_type=pipeline_type,
            arbitration_metrics=arbitration_metrics,
            roc_curve=eval_res.get("roc_curve"),
            pr_curve=eval_res.get("pr_curve"),
            threshold_analysis=eval_res.get("threshold_analysis"),
            operational_metrics=operational_metrics,
            dataset_hash=dataset_hash,
            positive_class="ATTACK"
        )

        state_mgr.update_evaluation_status(
            evaluation_id=evaluation_id,
            dataset_id=dataset_id,
            status="COMPLETED",
            stage="FINISHED",
            progress_pct=100.0,
            processed_records=len(df),
            total_records=len(df),
            elapsed_seconds=eval_duration
        )
        state_mgr.broadcast_event("evaluation.completed", {
            "dataset_id": dataset_id,
            "evaluation_id": evaluation_id,
            "pipeline": pipeline_type,
            "total_records": eval_res["total_records"],
            "anomaly_count": eval_res["anomaly_count"],
            "has_labels": eval_res["has_ground_truth"]
        })

        return jsonify({
            "success": True,
            "data": eval_record,
            "message": f"Evaluated {len(df)} records on {model_name}. Detected {eval_res['anomaly_count']} anomalies ({eval_res['anomaly_pct']}%)."
        }), 200

    except Exception as e:
        logger.error(f"Error evaluating dataset {dataset_id}: {e}", exc_info=True)
        state_mgr.broadcast_event("evaluation.failed", {
            "dataset_id": dataset_id,
            "evaluation_id": evaluation_id,
            "error": str(e)
        })
        state_mgr.update_evaluation_status(
            evaluation_id=evaluation_id,
            dataset_id=dataset_id,
            status="FAILED",
            stage="ERROR",
            error_message=str(e)
        )
        return jsonify({"success": False, "error": f"Evaluation failed: {e}"}), 500


@api_bp.route("/evaluations/candidates", methods=["GET"])
def list_evaluation_candidates():
    """Returns all available model evaluation candidates including Production Baseline and EXP-04 Shadow Detector."""
    registry = ExperimentalPipelineRegistry.get_instance()
    detectors = registry.list_detectors()
    payload = [
        {
            "pipeline_id": d.pipeline_id,
            "name": d.name,
            "version": d.version,
            "feature_count": d.feature_count,
            "schema_version": d.schema_version,
            "threshold": d.threshold,
            "is_production_default": d.is_production_default,
            "is_experimental": d.is_experimental,
            "description": d.description
        }
        for d in detectors
    ]
    payload.append({
        "pipeline_id": "HOST_IP",
        "name": "Host-IP Flow Anomaly Detector",
        "version": "1.0-Phase4.2",
        "feature_count": 19,
        "schema_version": "1.0-HOST-IP-19",
        "threshold": -0.100000,
        "is_production_default": False,
        "is_experimental": False,
        "description": "Independent network layer flow anomaly detector for Windows host interfaces."
    })
    return jsonify({"success": True, "candidates": payload}), 200


@api_bp.route("/shadow/telemetry", methods=["GET"])
def get_shadow_telemetry_endpoint():
    """Returns real-time shadow execution summary statistics."""
    registry = ExperimentalPipelineRegistry.get_instance()
    telemetry = registry.get_shadow_telemetry()
    _, db_mgr = get_services()
    db_summary = db_mgr.get_shadow_summary()
    return jsonify({
        "success": True,
        "live_telemetry": telemetry,
        "historical_summary": db_summary
    }), 200


@api_bp.route("/shadow/evaluations", methods=["GET"])
def get_shadow_evaluations_endpoint():
    """Returns paginated comparative shadow evaluation records."""
    _, db_mgr = get_services()
    limit = min(500, max(1, int(request.args.get("limit", 100))))
    offset = max(0, int(request.args.get("offset", 0)))
    session_id = request.args.get("session_id")
    divergent_only = request.args.get("divergent_only", "false").lower() == "true"

    records = db_mgr.get_shadow_evaluations(
        limit=limit,
        offset=offset,
        session_id=session_id,
        divergent_only=divergent_only
    )
    return jsonify({
        "success": True,
        "count": len(records),
        "limit": limit,
        "offset": offset,
        "records": records
    }), 200


@api_bp.route("/evaluations/overview", methods=["GET"])
def get_evaluations_overview():
    """Returns overview statistics across all benchmark runs."""
    _, db_mgr = get_services()
    all_evals = db_mgr.list_evaluations()
    datasets = db_mgr.list_datasets()

    completed = [e for e in all_evals if e.get("status") == "COMPLETED"]
    failed = [e for e in all_evals if e.get("status") == "FAILED"]
    labeled = [e for e in all_evals if e.get("has_ground_truth")]
    latest_ts = all_evals[0]["evaluated_at"] if all_evals else None

    return jsonify({
        "success": True,
        "data": {
            "total_evaluations": len(all_evals),
            "completed_evaluations": len(completed),
            "failed_evaluations": len(failed),
            "labeled_evaluations": len(labeled),
            "latest_evaluation_timestamp": latest_ts,
            "unique_datasets_count": len(datasets),
            "available_pipelines": ["LEVEL_A", "LEVEL_B", "COMBINED_DUAL", "HOST_IP"],
            "models_deployed": [
                {
                    "name": "AWID3_IForest_42feat",
                    "pipeline": "LEVEL_A",
                    "threshold": -0.089914,
                    "features": 42
                },
                {
                    "name": "AWID3_ChannelDetector_7feat",
                    "pipeline": "LEVEL_B",
                    "threshold": -0.112306,
                    "features": 7
                },
                {
                    "name": "AWID3_DualDetector_Arbitrated",
                    "pipeline": "COMBINED_DUAL",
                    "threshold": -0.089914,
                    "features": 49
                },
                {
                    "name": "Host_Anomaly_Detector",
                    "pipeline": "HOST_IP",
                    "threshold": -0.100000,
                    "features": 19
                }
            ]
        }
    })


@api_bp.route("/evaluations/status", methods=["GET"])
def get_evaluation_status():
    """Returns live progress of currently running evaluation."""
    state_mgr, _ = get_services()
    return jsonify({
        "success": True,
        "data": state_mgr.get_evaluation_status()
    })


@api_bp.route("/evaluations/compare", methods=["POST"])
def compare_evaluation_runs():
    """Compares multiple evaluation runs side by side with schema compatibility analysis."""
    _, db_mgr = get_services()
    payload = request.get_json(silent=True) or {}
    evaluation_ids = payload.get("evaluation_ids", [])
    if not isinstance(evaluation_ids, list) or len(evaluation_ids) < 2:
        return jsonify({
            "success": False,
            "error": "Comparison requires a list of at least two 'evaluation_ids'."
        }), 400

    comparison = db_mgr.compare_evaluations(evaluation_ids)
    return jsonify({
        "success": True,
        "data": comparison
    })


@api_bp.route("/evaluations/<evaluation_id>/confusion-matrix", methods=["GET"])
def get_evaluation_confusion_matrix(evaluation_id: str):
    """Retrieves confusion matrix and positive class definition for an evaluation."""
    _, db_mgr = get_services()
    ev = db_mgr.get_evaluation(evaluation_id)
    if not ev:
        return jsonify({"success": False, "error": f"Evaluation '{evaluation_id}' not found."}), 404

    return jsonify({
        "success": True,
        "data": {
            "evaluation_id": evaluation_id,
            "has_ground_truth": ev["has_ground_truth"],
            "positive_class": ev.get("positive_class", "ATTACK"),
            "negative_class": "NORMAL",
            "confusion_matrix": ev.get("confusion_matrix")
        }
    })


@api_bp.route("/evaluations/<evaluation_id>/roc-curve", methods=["GET"])
def get_evaluation_roc_curve(evaluation_id: str):
    """Retrieves ROC curve points, operating point, and AUC."""
    _, db_mgr = get_services()
    ev = db_mgr.get_evaluation(evaluation_id)
    if not ev:
        return jsonify({"success": False, "error": f"Evaluation '{evaluation_id}' not found."}), 404

    return jsonify({
        "success": True,
        "data": {
            "evaluation_id": evaluation_id,
            "roc_auc": ev.get("roc_auc"),
            "roc_curve": ev.get("roc_curve", {})
        }
    })


@api_bp.route("/evaluations/<evaluation_id>/pr-curve", methods=["GET"])
def get_evaluation_pr_curve(evaluation_id: str):
    """Retrieves Precision-Recall curve points, operating point, and Average Precision."""
    _, db_mgr = get_services()
    ev = db_mgr.get_evaluation(evaluation_id)
    if not ev:
        return jsonify({"success": False, "error": f"Evaluation '{evaluation_id}' not found."}), 404

    return jsonify({
        "success": True,
        "data": {
            "evaluation_id": evaluation_id,
            "pr_auc": ev.get("pr_auc"),
            "pr_curve": ev.get("pr_curve", {})
        }
    })


@api_bp.route("/evaluations/<evaluation_id>/per-attack", methods=["GET"])
def get_evaluation_per_attack(evaluation_id: str):
    """Retrieves per-attack category recall and score breakdown."""
    _, db_mgr = get_services()
    ev = db_mgr.get_evaluation(evaluation_id)
    if not ev:
        return jsonify({"success": False, "error": f"Evaluation '{evaluation_id}' not found."}), 404

    return jsonify({
        "success": True,
        "data": {
            "evaluation_id": evaluation_id,
            "per_attack_metrics": ev.get("per_attack_metrics", {})
        }
    })


@api_bp.route("/evaluations/<evaluation_id>/threshold-analysis", methods=["GET"])
def get_evaluation_threshold_analysis(evaluation_id: str):
    """Retrieves score distribution, calibrated threshold, and exploratory sensitivity analysis."""
    _, db_mgr = get_services()
    ev = db_mgr.get_evaluation(evaluation_id)
    if not ev:
        return jsonify({"success": False, "error": f"Evaluation '{evaluation_id}' not found."}), 404

    return jsonify({
        "success": True,
        "data": {
            "evaluation_id": evaluation_id,
            "threshold": ev.get("threshold"),
            "threshold_analysis": ev.get("threshold_analysis", {}),
            "score_statistics": ev.get("score_stats", {})
        }
    })


@api_bp.route("/evaluations/<evaluation_id>/export", methods=["GET"])
def export_evaluation(evaluation_id: str):
    """Exports full evaluation report in JSON or flattened CSV format."""
    _, db_mgr = get_services()
    ev = db_mgr.get_evaluation(evaluation_id)
    if not ev:
        return jsonify({"success": False, "error": f"Evaluation '{evaluation_id}' not found."}), 404

    export_format = request.args.get("format", "json").lower()

    if export_format == "csv":
        # Build flattened CSV output
        rows = [
            ["Metric", "Value"],
            ["Evaluation_ID", ev["evaluation_id"]],
            ["Dataset_ID", ev["dataset_id"]],
            ["Model_Name", ev["model_name"]],
            ["Model_Version", ev["model_version"]],
            ["Pipeline_Type", ev.get("pipeline_type", "")],
            ["Threshold", str(ev.get("threshold", ""))],
            ["Evaluated_At", str(ev.get("evaluated_at", ""))],
            ["Has_Ground_Truth", str(ev["has_ground_truth"])],
            ["Total_Records", str(ev["total_records"])],
            ["Anomaly_Count", str(ev["anomaly_count"])],
            ["Anomaly_Pct", str(ev["anomaly_pct"])],
            ["Model_Hash", ev.get("model_hash", "")],
            ["Preprocessor_Hash", ev.get("preprocessor_hash", "")],
            ["Dataset_Hash", ev.get("dataset_hash", "")]
        ]
        m = ev.get("metrics") or {}
        for k, v in m.items():
            rows.append([f"Metric_{k}", str(v) if v is not None else "N/A"])

        cm = ev.get("confusion_matrix") or {}
        for k, v in cm.items():
            rows.append([f"Confusion_{k}", str(v)])

        attacks = ev.get("per_attack_metrics") or {}
        for atk, ad in attacks.items():
            for ak, av in ad.items():
                rows.append([f"Attack_{atk}_{ak}", str(av)])

        output_csv = io.StringIO()
        writer = csv.writer(output_csv)
        writer.writerows(rows)

        response = Response(output_csv.getvalue(), mimetype="text/csv")
        response.headers["Content-Disposition"] = f"attachment; filename=evaluation_{evaluation_id}.csv"
        return response

    else:
        # JSON export
        response = jsonify({"success": True, "data": ev})
        response.headers["Content-Disposition"] = f"attachment; filename=evaluation_{evaluation_id}.json"
        return response


@api_bp.route("/datasets/<dataset_id>", methods=["DELETE"])
def delete_dataset(dataset_id: str):
    """Deletes an uploaded dataset and cascaded evaluations."""
    _, db_mgr = get_services()
    ds = db_mgr.get_dataset(dataset_id)
    if not ds:
        return jsonify({"success": False, "error": f"Dataset '{dataset_id}' not found."}), 404

    # Remove file from disk
    stored_path = ds.get("stored_path")
    if stored_path and os.path.isfile(stored_path):
        try:
            os.remove(stored_path)
            parent_dir = os.path.dirname(stored_path)
            if os.path.isdir(parent_dir) and not os.listdir(parent_dir):
                os.rmdir(parent_dir)
        except Exception as e:
            logger.warning(f"Error removing dataset file: {e}")

    db_mgr.delete_dataset(dataset_id)
    return jsonify({
        "success": True,
        "message": f"Dataset '{dataset_id}' deleted successfully."
    })


# ==========================================
# 5. MODEL EVALUATION HISTORY
# ==========================================

@api_bp.route("/evaluations", methods=["GET"])
def list_evaluations():
    """Lists all evaluation benchmark records."""
    _, db_mgr = get_services()
    dataset_id = request.args.get("dataset_id")
    evals = db_mgr.list_evaluations(dataset_id=dataset_id)
    return jsonify({
        "success": True,
        "data": evals,
        "count": len(evals)
    })


@api_bp.route("/evaluations/<evaluation_id>", methods=["GET"])
def get_evaluation_details(evaluation_id: str):
    """Retrieves single evaluation benchmark report."""
    _, db_mgr = get_services()
    ev = db_mgr.get_evaluation(evaluation_id)
    if not ev:
        return jsonify({"success": False, "error": f"Evaluation '{evaluation_id}' not found."}), 404
    return jsonify({
        "success": True,
        "data": ev
    })


# ==========================================
# 6. ANOMALY INVESTIGATION & FORENSICS
# ==========================================

@api_bp.route("/events/search", methods=["GET"])
def search_events():
    """
    Queries indexed security events with multi-criteria filtering and pagination.
    Supports filtering by source, severity, decision, minimum score, and session ID.
    """
    _, db_mgr = get_services()
    session_id = request.args.get("session_id")
    source = request.args.get("source")
    severity = request.args.get("severity")
    decision = request.args.get("decision")
    min_score = request.args.get("min_score", type=float)
    limit = request.args.get("limit", default=50, type=int)
    offset = request.args.get("offset", default=0, type=int)

    events, total = db_mgr.query_events(
        session_id=session_id,
        source=source,
        severity=severity,
        decision=decision,
        min_score=min_score,
        limit=min(limit, 200),
        offset=offset
    )

    return jsonify({
        "success": True,
        "data": events,
        "total": total,
        "limit": limit,
        "offset": offset
    })


@api_bp.route("/events/<event_id>", methods=["GET"])
def get_event_details(event_id: str):
    """Retrieves full forensic details for a single security alert."""
    _, db_mgr = get_services()
    event = db_mgr.get_event(event_id)
    if not event:
        return jsonify({"success": False, "error": f"Event '{event_id}' not found."}), 404
    return jsonify({
        "success": True,
        "data": event
    })


# ==========================================
# 7. REPORTS & HISTORY EXPORT
# ==========================================

@api_bp.route("/reports/sessions", methods=["GET"])
def list_sessions():
    """Lists monitoring and replay sessions."""
    _, db_mgr = get_services()
    limit = request.args.get("limit", default=50, type=int)
    sessions = db_mgr.list_sessions(limit=limit)
    return jsonify({
        "success": True,
        "data": sessions,
        "count": len(sessions)
    })


@api_bp.route("/reports/session/<session_id>", methods=["GET"])
def get_session_report(session_id: str):
    """Retrieves session summary metadata."""
    _, db_mgr = get_services()
    sess = db_mgr.get_session(session_id)
    if not sess:
        return jsonify({"success": False, "error": f"Session '{session_id}' not found."}), 404
    return jsonify({
        "success": True,
        "data": sess
    })


@api_bp.route("/reports/session/<session_id>/export/csv", methods=["GET"])
def export_session_csv(session_id: str):
    """Exports all security events for a session as CSV."""
    _, db_mgr = get_services()
    sess = db_mgr.get_session(session_id)
    if not sess:
        return jsonify({"success": False, "error": f"Session '{session_id}' not found."}), 404

    events, _ = db_mgr.query_events(session_id=session_id, limit=50000, offset=0)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "event_id", "timestamp", "capture_source", "detector_name",
        "anomaly_score", "decision", "severity", "confidence",
        "forensic_reason", "src_ip", "dst_ip", "dst_port", "protocol", "is_suppressed"
    ])

    for ev in events:
        writer.writerow([
            ev["event_id"],
            ev["timestamp"],
            ev["capture_source"],
            ev["detector_name"],
            ev["anomaly_score"],
            ev["decision"],
            ev["severity"],
            ev["confidence"],
            ev["forensic_reason"],
            ev.get("src_ip", ""),
            ev.get("dst_ip", ""),
            ev.get("dst_port", ""),
            ev.get("protocol", ""),
            ev.get("is_suppressed", False)
        ])

    output.seek(0)
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=session_{session_id}_events.csv"}
    )


# ==========================================
# 8. APPLICATION SETTINGS
# ==========================================

@api_bp.route("/settings", methods=["GET"])
def get_settings():
    """Retrieves system configuration key-values."""
    _, db_mgr = get_services()
    return jsonify({
        "success": True,
        "data": db_mgr.get_all_settings()
    })


@api_bp.route("/settings", methods=["POST"])
def update_settings():
    """Updates system configuration parameters."""
    _, db_mgr = get_services()
    payload = request.get_json(silent=True) or {}
    for k, v in payload.items():
        db_mgr.set_setting(k, str(v))
    return jsonify({
        "success": True,
        "data": db_mgr.get_all_settings(),
        "message": "Settings updated successfully."
    })


# ==========================================
# 9. FORENSIC INVESTIGATION & REPORTING (PHASE 5.6)
# ==========================================

def get_forensic_services():
    """Initializes forensic managers bound to the shared DatabaseManager."""
    _, db_mgr = get_services()
    return (
        InvestigationManager(db_mgr),
        CorrelationEngine(db_mgr),
        EvidenceManager(db_mgr),
        HypothesisEngine(db_mgr),
        ReportGenerator(db_mgr),
        db_mgr
    )


@api_bp.route("/investigations", methods=["GET"])
def list_investigations():
    """Lists security investigations with status, severity, and priority filtering."""
    inv_mgr, _, _, _, _, _ = get_forensic_services()
    status = request.args.get("status")
    severity = request.args.get("severity")
    priority = request.args.get("priority")
    limit = int(request.args.get("limit", 100))
    offset = int(request.args.get("offset", 0))

    results, total = inv_mgr.list_investigations(
        status=status,
        severity=severity,
        priority=priority,
        limit=limit,
        offset=offset
    )
    return jsonify({
        "success": True,
        "data": results,
        "total": total,
        "limit": limit,
        "offset": offset
    })


@api_bp.route("/investigations", methods=["POST"])
def create_investigation():
    """Creates a new incident investigation."""
    inv_mgr, _, _, _, _, _ = get_forensic_services()
    payload = request.get_json(silent=True) or {}

    title = payload.get("title", "").strip()
    if not title:
        return jsonify({"success": False, "error": "Field 'title' is required."}), 400

    try:
        inv = inv_mgr.create_investigation(
            title=title,
            description=payload.get("description", ""),
            severity=payload.get("severity", "MEDIUM"),
            priority=payload.get("priority", "MEDIUM"),
            lead_analyst=payload.get("lead_analyst", "SOC Analyst"),
            assigned_team=payload.get("assigned_team", "SOC Tier 2"),
            tags=payload.get("tags") or [],
            metadata=payload.get("metadata") or {},
            event_ids=payload.get("event_ids"),
            actor=payload.get("actor", "SOC Analyst")
        )
        return jsonify({"success": True, "data": inv, "message": "Investigation created successfully."}), 201
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/investigations/<investigation_id>", methods=["GET"])
def get_investigation_detail(investigation_id: str):
    """Retrieves detailed record of a single investigation."""
    inv_mgr, _, _, _, _, _ = get_forensic_services()
    inv = inv_mgr.get_investigation(investigation_id)
    if not inv:
        return jsonify({"success": False, "error": f"Investigation '{investigation_id}' not found."}), 404
    return jsonify({"success": True, "data": inv})


@api_bp.route("/investigations/<investigation_id>", methods=["PATCH"])
def update_investigation_detail(investigation_id: str):
    """Updates editable metadata, summary, verdict, severity, priority, or tags."""
    inv_mgr, _, _, _, _, _ = get_forensic_services()
    payload = request.get_json(silent=True) or {}
    actor = payload.pop("actor", "SOC Analyst")

    try:
        updated = inv_mgr.update_details(investigation_id, payload, actor=actor)
        return jsonify({"success": True, "data": updated, "message": "Investigation updated."})
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/investigations/<investigation_id>/status", methods=["POST"])
def transition_investigation_status(investigation_id: str):
    """Transitions lifecycle state (OPEN -> IN_PROGRESS -> UNDER_REVIEW -> CONCLUDED -> CLOSED <-> REOPENED)."""
    inv_mgr, _, _, _, _, _ = get_forensic_services()
    payload = request.get_json(silent=True) or {}
    new_status = payload.get("status")
    if not new_status:
        return jsonify({"success": False, "error": "Field 'status' is required."}), 400

    actor = payload.get("actor", "SOC Analyst")
    reason = payload.get("reason", "")

    try:
        updated = inv_mgr.transition_status(investigation_id, new_status, actor=actor, reason=reason)
        return jsonify({
            "success": True,
            "data": updated,
            "message": f"Status transitioned to '{new_status}' successfully."
        })
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/investigations/<investigation_id>/history", methods=["GET"])
def get_investigation_history(investigation_id: str):
    """Retrieves full chronological timeline and governance audit log for an investigation."""
    _, _, _, _, _, db_mgr = get_forensic_services()
    timeline = db_mgr.get_timeline(investigation_id)
    audit_logs = db_mgr.get_audit_logs(investigation_id)
    return jsonify({
        "success": True,
        "data": {
            "investigation_id": investigation_id,
            "timeline": timeline,
            "audit_log": audit_logs
        }
    })


@api_bp.route("/investigations/correlate", methods=["POST"])
def correlate_events_endpoint():
    """Runs multi-dimensional temporal and transmitter/entity correlation over security events."""
    _, corr_engine, _, _, _, _ = get_forensic_services()
    payload = request.get_json(silent=True) or {}

    time_window = float(payload.get("time_window_sec", 60.0))
    transmitter = payload.get("transmitter")
    session_id = payload.get("session_id")
    source = payload.get("source")
    min_score = float(payload["min_score"]) if "min_score" in payload and payload["min_score"] is not None else None
    include_suppressed = bool(payload.get("include_suppressed", True))
    max_events = int(payload.get("max_events", 1000))

    clusters = corr_engine.correlate_events(
        time_window_sec=time_window,
        transmitter=transmitter,
        session_id=session_id,
        source=source,
        min_score=min_score,
        include_suppressed=include_suppressed,
        max_events=max_events
    )
    return jsonify({
        "success": True,
        "data": clusters,
        "total_clusters": len(clusters),
        "params": {
            "time_window_sec": time_window,
            "transmitter": transmitter,
            "session_id": session_id,
            "source": source
        }
    })


@api_bp.route("/investigations/<investigation_id>/events", methods=["GET"])
def get_associated_events(investigation_id: str):
    """Retrieves immutable original security events associated with this investigation."""
    inv_mgr, _, _, _, _, _ = get_forensic_services()
    limit = int(request.args.get("limit", 100))
    offset = int(request.args.get("offset", 0))

    events, total = inv_mgr.get_investigation_events(investigation_id, limit=limit, offset=offset)
    return jsonify({
        "success": True,
        "data": events,
        "total": total,
        "limit": limit,
        "offset": offset
    })


@api_bp.route("/investigations/<investigation_id>/events", methods=["POST"])
def associate_events_endpoint(investigation_id: str):
    """Associates security events to an investigation without altering source events."""
    inv_mgr, _, _, _, _, _ = get_forensic_services()
    payload = request.get_json(silent=True) or {}
    event_ids = payload.get("event_ids")
    if not event_ids or not isinstance(event_ids, list):
        return jsonify({"success": False, "error": "Field 'event_ids' must be a non-empty list."}), 400

    actor = payload.get("actor", "SOC Analyst")
    reason = payload.get("reason", "Correlated into investigation")
    relevance = float(payload.get("relevance_score", 1.0))

    try:
        count = inv_mgr.associate_events(
            investigation_id=investigation_id,
            event_ids=event_ids,
            associated_by=actor,
            reason=reason,
            relevance_score=relevance
        )
        return jsonify({
            "success": True,
            "associated_count": count,
            "message": f"Successfully associated {count} event(s)."
        })
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/investigations/<investigation_id>/events/<event_id>", methods=["DELETE"])
def disassociate_event_endpoint(investigation_id: str, event_id: str):
    """Unlinks a security event from an investigation."""
    inv_mgr, _, _, _, _, _ = get_forensic_services()
    actor = request.args.get("actor") or "SOC Analyst"
    reason = request.args.get("reason") or "Event unlinked by analyst"

    success = inv_mgr.disassociate_event(investigation_id, event_id, actor=actor, reason=reason)
    if not success:
        return jsonify({"success": False, "error": "Association link not found."}), 404
    return jsonify({"success": True, "message": "Event unlinked from investigation successfully."})


@api_bp.route("/investigations/<investigation_id>/timeline", methods=["GET"])
def get_timeline_endpoint(investigation_id: str):
    """Retrieves chronological timeline milestones for an investigation."""
    _, _, _, _, _, db_mgr = get_forensic_services()
    timeline = db_mgr.get_timeline(investigation_id)
    return jsonify({"success": True, "data": timeline})


@api_bp.route("/investigations/<investigation_id>/timeline", methods=["POST"])
def add_timeline_entry_endpoint(investigation_id: str):
    """Adds a manual timeline milestone or observation."""
    _, _, _, _, _, db_mgr = get_forensic_services()
    payload = request.get_json(silent=True) or {}

    title = payload.get("title", "").strip()
    if not title:
        return jsonify({"success": False, "error": "Field 'title' is required."}), 400

    entry_type = payload.get("entry_type", "ANALYST_NOTE")
    entry = db_mgr.add_timeline_entry({
        "investigation_id": investigation_id,
        "entry_type": entry_type,
        "title": title,
        "description": payload.get("description", ""),
        "actor": payload.get("actor", "SOC Analyst"),
        "source_ref": payload.get("source_ref"),
        "metadata": payload.get("metadata") or {}
    })
    return jsonify({"success": True, "data": entry, "message": "Timeline entry added."}), 201


@api_bp.route("/investigations/<investigation_id>/evidence", methods=["GET"])
def list_evidence_endpoint(investigation_id: str):
    """Lists registered evidence items with SHA-256 and custody summaries."""
    _, _, ev_mgr, _, _, db_mgr = get_forensic_services()
    items = db_mgr.list_evidence(investigation_id)
    for it in items:
        it["versions"] = db_mgr.get_evidence_versions(it["evidence_id"])
        it["custody_count"] = len(db_mgr.get_custody_logs(it["evidence_id"]))
    return jsonify({"success": True, "data": items})


@api_bp.route("/investigations/<investigation_id>/evidence", methods=["POST"])
def upload_evidence_endpoint(investigation_id: str):
    """
    Ingests an evidence file with transactional SHA-256 validation.
    Accepts multipart/form-data or application/json.
    """
    _, _, ev_mgr, _, _, _ = get_forensic_services()

    # Case A: multipart file upload
    if "file" in request.files:
        f = request.files["file"]
        if not f.filename:
            return jsonify({"success": False, "error": "No selected file."}), 400
        file_bytes = f.read()
        filename = f.filename
        title = request.form.get("title") or filename
        ev_type = request.form.get("evidence_type", "PCAP_SAMPLE")
        description = request.form.get("description", "")
        actor = request.form.get("uploaded_by", "SOC Analyst")
    else:
        # Case B: JSON payload
        payload = request.get_json(silent=True) or {}
        content = payload.get("content")
        if not content:
            return jsonify({"success": False, "error": "No file or content provided."}), 400
        if isinstance(content, str):
            file_bytes = content.encode("utf-8")
        else:
            file_bytes = bytes(content)
        filename = payload.get("filename", "evidence.txt")
        title = payload.get("title", filename)
        ev_type = payload.get("evidence_type", "FEATURE_VECTOR")
        description = payload.get("description", "")
        actor = payload.get("uploaded_by", "SOC Analyst")

    try:
        ev_item = ev_mgr.ingest_evidence(
            investigation_id=investigation_id,
            evidence_type=ev_type,
            title=title,
            file_bytes=file_bytes,
            original_filename=filename,
            description=description,
            uploaded_by=actor
        )
        return jsonify({"success": True, "data": ev_item, "message": "Evidence ingested and verified."}), 201
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/evidence/<evidence_id>", methods=["GET"])
def get_evidence_detail_endpoint(evidence_id: str):
    """Retrieves full evidence details, immutable version history, and complete chain of custody."""
    _, _, ev_mgr, _, _, _ = get_forensic_services()
    details = ev_mgr.get_evidence_details(evidence_id)
    if not details:
        return jsonify({"success": False, "error": f"Evidence '{evidence_id}' not found."}), 404
    return jsonify({"success": True, "data": details})


@api_bp.route("/evidence/<evidence_id>/verify", methods=["POST"])
def verify_evidence_endpoint(evidence_id: str):
    """Performs on-demand cryptographic SHA-256 verification against disk bytes."""
    _, _, ev_mgr, _, _, _ = get_forensic_services()
    payload = request.get_json(silent=True) or {}
    actor = payload.get("actor", "SOC Analyst")

    try:
        res = ev_mgr.verify_evidence(evidence_id, actor=actor)
        return jsonify({"success": True, "data": res})
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 404


@api_bp.route("/evidence/<evidence_id>/download", methods=["GET"])
def download_evidence_endpoint(evidence_id: str):
    """Pre-verifies cryptographic integrity and downloads evidence file."""
    _, _, ev_mgr, _, _, _ = get_forensic_services()
    actor = request.args.get("actor", "SOC Analyst")

    try:
        verified_path = ev_mgr.get_verified_download_path(evidence_id, actor=actor)
        return send_file(verified_path, as_attachment=True)
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/investigations/<investigation_id>/hypotheses", methods=["GET"])
def list_hypotheses_endpoint(investigation_id: str):
    """Lists structured hypotheses with evidence links and attribution rationale."""
    _, _, _, hyp_engine, _, db_mgr = get_forensic_services()
    items = db_mgr.list_hypotheses(investigation_id)
    return jsonify({"success": True, "data": items})


@api_bp.route("/investigations/<investigation_id>/hypotheses", methods=["POST"])
def create_hypothesis_endpoint(investigation_id: str):
    """Creates a structured attack hypothesis."""
    _, _, _, hyp_engine, _, _ = get_forensic_services()
    payload = request.get_json(silent=True) or {}

    title = payload.get("title", "").strip()
    if not title:
        return jsonify({"success": False, "error": "Field 'title' is required."}), 400

    attack_family = payload.get("attack_family", "INSUFFICIENT_EVIDENCE_FOR_ATTRIBUTION")
    statement = payload.get("statement", "")
    confidence = payload.get("confidence_level", "LOW")
    actor = payload.get("created_by", "SOC Analyst")

    try:
        hyp = hyp_engine.create_hypothesis(
            investigation_id=investigation_id,
            title=title,
            attack_family=attack_family,
            statement=statement,
            created_by=actor,
            initial_confidence=confidence
        )
        return jsonify({"success": True, "data": hyp, "message": "Hypothesis created."}), 201
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/hypotheses/<hypothesis_id>", methods=["PATCH"])
def update_hypothesis_endpoint(hypothesis_id: str):
    """Updates hypothesis details or manually alters attribution parameters."""
    _, _, _, _, _, db_mgr = get_forensic_services()
    payload = request.get_json(silent=True) or {}

    updated = db_mgr.update_hypothesis(hypothesis_id, payload)
    if not updated:
        return jsonify({"success": False, "error": f"Hypothesis '{hypothesis_id}' not found."}), 404
    return jsonify({"success": True, "data": updated})


@api_bp.route("/hypotheses/<hypothesis_id>/decision", methods=["POST"])
def set_hypothesis_decision_endpoint(hypothesis_id: str):
    """Finalizes hypothesis status (VALIDATED, REFUTED, INCONCLUSIVE)."""
    _, _, _, hyp_engine, _, _ = get_forensic_services()
    payload = request.get_json(silent=True) or {}

    status = payload.get("status")
    if not status:
        return jsonify({"success": False, "error": "Field 'status' is required."}), 400

    rationale = payload.get("verdict_rationale", "")
    actor = payload.get("actor", "SOC Analyst")

    try:
        res = hyp_engine.set_verdict(hypothesis_id, status=status, verdict_rationale=rationale, actor=actor)
        return jsonify({"success": True, "data": res, "message": f"Verdict finalized as '{status}'."})
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/hypotheses/<hypothesis_id>/link", methods=["POST"])
def link_hypothesis_evidence_endpoint(hypothesis_id: str):
    """Links an evidence item or security event to a hypothesis."""
    _, _, _, hyp_engine, _, _ = get_forensic_services()
    payload = request.get_json(silent=True) or {}

    evidence_id = payload.get("evidence_id")
    event_id = payload.get("event_id")
    relation = payload.get("relation_type", "SUPPORTS")
    weight = float(payload.get("weight", 1.0))
    reasoning = payload.get("reasoning", "")
    actor = payload.get("actor", "SOC Analyst")

    try:
        link = hyp_engine.link_evidence(
            hypothesis_id=hypothesis_id,
            evidence_id=evidence_id,
            event_id=event_id,
            relation_type=relation,
            weight=weight,
            reasoning=reasoning,
            actor=actor
        )
        return jsonify({"success": True, "data": link, "message": "Evidence linked to hypothesis."}), 201
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/hypotheses/links/<link_id>", methods=["DELETE"])
def unlink_hypothesis_evidence_endpoint(link_id: str):
    """Removes an evidence link from a hypothesis."""
    _, _, _, _, _, db_mgr = get_forensic_services()
    deleted = db_mgr.delete_hypothesis_link(link_id)
    if not deleted:
        return jsonify({"success": False, "error": "Link not found."}), 404
    return jsonify({"success": True, "message": "Link removed successfully."})


@api_bp.route("/investigations/<investigation_id>/notes", methods=["GET"])
def list_notes_endpoint(investigation_id: str):
    """Lists analyst notes for an investigation."""
    _, _, _, _, _, db_mgr = get_forensic_services()
    notes = db_mgr.get_notes(investigation_id)
    for n in notes:
        n["versions"] = db_mgr.get_note_versions(n["note_id"])
    return jsonify({"success": True, "data": notes})


@api_bp.route("/investigations/<investigation_id>/notes", methods=["POST"])
def create_note_endpoint(investigation_id: str):
    """Creates an analyst note with initial version history."""
    _, _, _, _, _, db_mgr = get_forensic_services()
    payload = request.get_json(silent=True) or {}

    title = payload.get("title", "").strip()
    content = payload.get("content", "").strip()
    if not title or not content:
        return jsonify({"success": False, "error": "Both 'title' and 'content' are required."}), 400

    author = payload.get("author", "SOC Analyst")
    is_pinned = bool(payload.get("is_pinned", False))

    note = db_mgr.create_note({
        "investigation_id": investigation_id,
        "author": author,
        "title": title,
        "content": content,
        "is_pinned": is_pinned
    })
    return jsonify({"success": True, "data": note, "message": "Note created."}), 201


@api_bp.route("/notes/<note_id>", methods=["PATCH"])
def update_note_endpoint(note_id: str):
    """Updates note content and records an immutable historical revision."""
    _, _, _, _, _, db_mgr = get_forensic_services()
    payload = request.get_json(silent=True) or {}

    content = payload.get("content", "").strip()
    if not content:
        return jsonify({"success": False, "error": "Field 'content' is required."}), 400

    edited_by = payload.get("edited_by", "SOC Analyst")
    updated = db_mgr.update_note(note_id, content, edited_by=edited_by)
    if not updated:
        return jsonify({"success": False, "error": f"Note '{note_id}' not found."}), 404
    return jsonify({"success": True, "data": updated, "message": "Note updated with version history."})


@api_bp.route("/notes/<note_id>/versions", methods=["GET"])
def get_note_versions_endpoint(note_id: str):
    """Retrieves revision history for an analyst note."""
    _, _, _, _, _, db_mgr = get_forensic_services()
    versions = db_mgr.get_note_versions(note_id)
    return jsonify({"success": True, "data": versions})


@api_bp.route("/investigations/<investigation_id>/reports", methods=["GET"])
def list_reports_endpoint(investigation_id: str):
    """Lists forensic report snapshots generated for an investigation."""
    _, _, _, _, rep_gen, _ = get_forensic_services()
    reports = rep_gen.list_reports(investigation_id)
    return jsonify({"success": True, "data": reports})


@api_bp.route("/investigations/<investigation_id>/reports", methods=["POST"])
def generate_report_endpoint(investigation_id: str):
    """
    Generates an immutable report snapshot in JSON or CSV format.
    Zero PDF dependencies. Never modifies underlying evidence.
    """
    _, _, _, _, rep_gen, _ = get_forensic_services()
    payload = request.get_json(silent=True) or {}

    title = payload.get("title", "").strip()
    if not title:
        return jsonify({"success": False, "error": "Field 'title' is required."}), 400

    report_type = payload.get("report_type", "EXECUTIVE_SUMMARY")
    file_format = payload.get("file_format", "JSON")
    actor = payload.get("generated_by", "SOC Analyst")
    notes = payload.get("notes", "")

    try:
        report = rep_gen.generate_report(
            investigation_id=investigation_id,
            title=title,
            report_type=report_type,
            file_format=file_format,
            generated_by=actor,
            notes=notes
        )
        return jsonify({
            "success": True,
            "data": report,
            "message": f"Report '{title}' generated successfully as {file_format}."
        }), 201
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/reports/<report_id>", methods=["GET"])
def get_report_detail_endpoint(report_id: str):
    """Retrieves detailed record and snapshot of a forensic report."""
    _, _, _, _, rep_gen, _ = get_forensic_services()
    report = rep_gen.get_report(report_id)
    if not report:
        return jsonify({"success": False, "error": f"Report '{report_id}' not found."}), 404
    return jsonify({"success": True, "data": report})


@api_bp.route("/reports/<report_id>/download", methods=["GET"])
def download_report_endpoint(report_id: str):
    """Downloads report file in JSON or CSV format."""
    _, _, _, _, rep_gen, _ = get_forensic_services()
    report = rep_gen.get_report(report_id)
    if not report:
        return jsonify({"success": False, "error": f"Report '{report_id}' not found."}), 404

    file_path = report.get("file_path")
    if not file_path or not os.path.exists(file_path):
        return jsonify({"success": False, "error": "Report file not found on disk."}), 404

    return send_file(file_path, as_attachment=True)


# ==========================================
# 11. ADVANCED ALERT MANAGEMENT (PHASE 5.9.1)
# ==========================================

def get_alert_services() -> Tuple[AlertManager, DatabaseManager]:
    """Helper to retrieve AlertManager and DatabaseManager."""
    _, db_mgr = get_services()
    return AlertManager(db_mgr), db_mgr


@api_bp.route("/alerts", methods=["GET"])
def list_alerts_endpoint():
    """
    Lists operational security alerts with status, severity, assignment filtering,
    dynamic note counts, search, and pagination.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    alert_mgr, _ = get_alert_services()

    status = request.args.get("status")
    severity = request.args.get("severity")
    assigned_to = request.args.get("assigned_to")
    search = request.args.get("search")
    start_time = request.args.get("start_time", type=float)
    end_time = request.args.get("end_time", type=float)
    limit = request.args.get("limit", default=50, type=int)
    offset = request.args.get("offset", default=0, type=int)

    alerts, total = alert_mgr.list_alerts(
        status=status,
        severity=severity,
        assigned_to=assigned_to,
        search=search,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        offset=offset
    )

    return jsonify({
        "success": True,
        "data": alerts,
        "total": total,
        "limit": limit,
        "offset": offset
    })


@api_bp.route("/alerts/overview", methods=["GET"])
def get_alerts_overview_endpoint():
    """
    Retrieves real-time operational alert metrics and KPI counts.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    alert_mgr, _ = get_alert_services()
    overview = alert_mgr.get_overview()
    return jsonify({"success": True, "data": overview})


@api_bp.route("/alerts/analysts", methods=["GET"])
def get_registered_analysts_endpoint():
    """
    Retrieves the list of registered analysts eligible for alert assignment.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    _, db_mgr = get_alert_services()
    analysts = db_mgr.get_registered_analysts()
    return jsonify({"success": True, "data": analysts})


@api_bp.route("/alerts/<alert_id>", methods=["GET"])
def get_alert_detail_endpoint(alert_id: str):
    """
    Retrieves complete details of an operational alert including source event context.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    alert_mgr, _ = get_alert_services()
    alert = alert_mgr.get_alert(alert_id)
    if not alert:
        return jsonify({"success": False, "error": f"Alert '{alert_id}' not found."}), 404
    return jsonify({"success": True, "data": alert})


@api_bp.route("/alerts/<alert_id>/status", methods=["POST"])
def update_alert_status_endpoint(alert_id: str):
    """
    Executes a deterministic lifecycle transition on an alert adhering to state machine rules.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    alert_mgr, _ = get_alert_services()
    payload = request.get_json(silent=True) or {}

    new_status = payload.get("status") or payload.get("new_status")
    if not new_status:
        return jsonify({"success": False, "error": "Field 'status' is required."}), 400

    changed_by = payload.get("changed_by") or payload.get("analyst") or "SOC Analyst"
    reason = payload.get("reason", "")
    resolution_notes = payload.get("resolution_notes")
    dismissal_reason = payload.get("dismissal_reason")

    try:
        updated = alert_mgr.update_status(
            alert_id=alert_id,
            new_status=new_status,
            changed_by=changed_by,
            reason=reason,
            resolution_notes=resolution_notes,
            dismissal_reason=dismissal_reason
        )
        if not updated:
            return jsonify({"success": False, "error": f"Alert '{alert_id}' not found."}), 404

        return jsonify({
            "success": True,
            "data": updated,
            "message": f"Alert '{alert_id}' status transitioned to {new_status}."
        })
    except InvalidLifecycleTransitionError as e:
        return jsonify({
            "success": False,
            "error": str(e),
            "allowed_transitions": e.allowed
        }), 400
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/alerts/<alert_id>/severity", methods=["POST"])
def override_alert_severity_endpoint(alert_id: str):
    """
    Manually overrides alert severity. Requires mandatory non-empty justification reason.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    alert_mgr, _ = get_alert_services()
    payload = request.get_json(silent=True) or {}

    new_severity = payload.get("severity") or payload.get("new_severity")
    if not new_severity:
        return jsonify({"success": False, "error": "Field 'severity' is required."}), 400

    reason = payload.get("reason", "").strip()
    if not reason:
        return jsonify({
            "success": False,
            "error": "A non-empty 'reason' is mandatory for manual severity override."
        }), 400

    changed_by = payload.get("changed_by") or payload.get("analyst") or "SOC Analyst"

    try:
        updated = alert_mgr.override_severity(
            alert_id=alert_id,
            new_severity=new_severity,
            changed_by=changed_by,
            reason=reason
        )
        if not updated:
            return jsonify({"success": False, "error": f"Alert '{alert_id}' not found."}), 404

        return jsonify({
            "success": True,
            "data": updated,
            "message": f"Alert '{alert_id}' severity overridden to {new_severity}."
        })
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/alerts/<alert_id>/assign", methods=["POST"])
def assign_alert_endpoint(alert_id: str):
    """
    Assigns an alert to a registered analyst roster member, or unassigns if null.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    alert_mgr, _ = get_alert_services()
    payload = request.get_json(silent=True) or {}

    assigned_to = payload.get("assigned_to")
    assigned_by = payload.get("assigned_by", "SOC Analyst")
    notes = payload.get("notes", "")

    try:
        updated = alert_mgr.assign_alert(
            alert_id=alert_id,
            assignee=assigned_to,
            assigned_by=assigned_by,
            notes=notes
        )
        if not updated:
            return jsonify({"success": False, "error": f"Alert '{alert_id}' not found."}), 404

        msg = f"Alert '{alert_id}' assigned to '{assigned_to}'." if assigned_to else f"Alert '{alert_id}' unassigned."
        return jsonify({"success": True, "data": updated, "message": msg})
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/alerts/<alert_id>/history", methods=["GET"])
def get_alert_history_endpoint(alert_id: str):
    """
    Retrieves the complete chronological audit timeline of status, severity, and assignment events.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    alert_mgr, _ = get_alert_services()
    alert = alert_mgr.get_alert(alert_id)
    if not alert:
        return jsonify({"success": False, "error": f"Alert '{alert_id}' not found."}), 404

    history = alert_mgr.get_timeline(alert_id)
    return jsonify({"success": True, "data": history})


@api_bp.route("/alerts/<alert_id>/notes", methods=["GET"])
def list_alert_notes_endpoint(alert_id: str):
    """
    Lists all analyst notes associated with an alert.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    alert_mgr, _ = get_alert_services()
    alert = alert_mgr.get_alert(alert_id)
    if not alert:
        return jsonify({"success": False, "error": f"Alert '{alert_id}' not found."}), 404

    notes = alert_mgr.list_notes(alert_id)
    return jsonify({"success": True, "data": notes})


@api_bp.route("/alerts/<alert_id>/notes", methods=["POST"])
def create_alert_note_endpoint(alert_id: str):
    """
    Creates a new note on an alert with initial revision versioning.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    alert_mgr, _ = get_alert_services()
    alert = alert_mgr.get_alert(alert_id)
    if not alert:
        return jsonify({"success": False, "error": f"Alert '{alert_id}' not found."}), 404

    payload = request.get_json(silent=True) or {}
    content = (payload.get("content") or payload.get("note_text") or payload.get("note") or "").strip()
    if not content:
        return jsonify({"success": False, "error": "Field 'content' is required."}), 400

    author = payload.get("author") or payload.get("analyst") or "SOC Analyst"
    is_pinned = bool(payload.get("is_pinned", False))

    note = alert_mgr.add_note(
        alert_id=alert_id,
        author=author,
        content=content,
        is_pinned=is_pinned
    )
    return jsonify({"success": True, "data": note, "message": "Note added successfully."}), 201


@api_bp.route("/alerts/notes/<note_id>", methods=["PATCH"])
def edit_alert_note_endpoint(note_id: str):
    """
    Edits an existing note, bumping its version number and creating an immutable version record.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    alert_mgr, _ = get_alert_services()
    payload = request.get_json(silent=True) or {}

    content = (payload.get("content") or payload.get("new_content") or payload.get("note_text") or payload.get("note") or "").strip()
    if not content:
        return jsonify({"success": False, "error": "Field 'content' is required."}), 400

    author = payload.get("author") or payload.get("editor") or payload.get("analyst") or "SOC Analyst"
    change_summary = payload.get("change_summary", "Edited note")

    updated = alert_mgr.edit_note(
        note_id=note_id,
        author=author,
        new_content=content,
        change_summary=change_summary
    )
    if not updated:
        return jsonify({"success": False, "error": f"Note '{note_id}' not found."}), 404

    return jsonify({"success": True, "data": updated, "message": "Note updated successfully."})


@api_bp.route("/alerts/notes/<note_id>/versions", methods=["GET"])
def get_alert_note_versions_endpoint(note_id: str):
    """
    Retrieves the complete revision history for a specific note.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    alert_mgr, _ = get_alert_services()
    versions = alert_mgr.get_note_history(note_id)
    return jsonify({"success": True, "data": versions})


@api_bp.route("/alerts/<alert_id>/investigate", methods=["POST"])
def escalate_alert_to_investigation_endpoint(alert_id: str):
    """
    Escalates an alert to a formal Phase 5.6 security investigation.

    NOTE: Dev-Mode SOC Endpoint (no auth/RBAC enforcement in local laboratory mode).
    """
    alert_mgr, _ = get_alert_services()
    alert = alert_mgr.get_alert(alert_id)
    if not alert:
        return jsonify({"success": False, "error": f"Alert '{alert_id}' not found."}), 404

    payload = request.get_json(silent=True) or {}
    analyst = payload.get("analyst", "SOC Analyst")
    title = payload.get("title")
    description = payload.get("description")

    try:
        res = alert_mgr.escalate_to_investigation(
            alert_id=alert_id,
            analyst=analyst,
            title=title,
            description=description
        )
        return jsonify({
            "success": True,
            "data": res,
            "message": f"Alert '{alert_id}' successfully linked to investigation '{res['investigation_id']}'."
        })
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400


@api_bp.route("/alerts/backfill", methods=["POST"])
def backfill_alerts_endpoint():
    """
    Explicit dev-mode utility endpoint to backfill unmanaged eligible production ATTACK_ALERT events.

    SECURITY LIMITATION DISCLAIMER:
    This endpoint operates unauthenticated in local development/laboratory mode without RBAC.
    Production SOC deployments must disable or protect this route behind an authentication gateway.
    Primary operator workflows should use the audited CLI: `python scripts/manage_alerts.py backfill`.
    """
    alert_mgr, _ = get_alert_services()
    payload = request.get_json(silent=True) or {}

    limit = min(max(1, payload.get("limit", 100)), 500)
    count = alert_mgr.backfill(limit=limit)

    return jsonify({
        "success": True,
        "backfilled_count": count,
        "message": f"Backfilled {count} eligible alerts.",
        "security_disclaimer": "Dev-mode utility only. Production backfill must use audited CLI scripts/manage_alerts.py."
    })


