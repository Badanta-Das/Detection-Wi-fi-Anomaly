"""
src/config.py

Centralized Configuration Management System
Wi-Fi Network Anomaly Detection System — SOC Platform (Phase 5.7)

Provides unified, structured configuration management across all modules:
  - Dynamic project root resolution (portable, no machine-specific hardcoding in logic).
  - Environment variable overrides with sensible defaults.
  - Cross-platform path handling with pathlib.Path.
  - Strict path validation (fail-fast, never silently substituting missing models/datasets).
  - Namespaced configuration dataclasses for:
      * Paths & Storage
      * Machine Learning Models & Provenance
      * SQLite Database & WAL
      * Packet Capture & Replay
      * Streaming & Arbitration
      * REST API & Flask
      * Logging
"""

import os
import sys
import logging
from pathlib import Path
from dataclasses import dataclass, field
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)

# Base Project Root Resolution
_FILE_DIR = Path(__file__).resolve().parent
DEFAULT_PROJECT_ROOT = _FILE_DIR.parent

PROJECT_ROOT = Path(os.environ.get("SOC_PROJECT_ROOT", str(DEFAULT_PROJECT_ROOT))).resolve()


@dataclass(frozen=True)
class PathConfig:
    """Central directory and file paths."""
    root_dir: Path = PROJECT_ROOT
    data_dir: Path = field(default_factory=lambda: PROJECT_ROOT / "data")
    evidence_dir: Path = field(default_factory=lambda: Path(os.environ.get("SOC_EVIDENCE_DIR", str(PROJECT_ROOT / "data" / "evidence"))))
    reports_data_dir: Path = field(default_factory=lambda: Path(os.environ.get("SOC_REPORTS_DIR", str(PROJECT_ROOT / "data" / "reports"))))
    uploads_dir: Path = field(default_factory=lambda: Path(os.environ.get("SOC_UPLOADS_DIR", str(PROJECT_ROOT / "data" / "uploads"))))
    pcap_dir: Path = field(default_factory=lambda: Path(os.environ.get("SOC_PCAP_DIR", str(PROJECT_ROOT / "data" / "pcap"))))
    backups_dir: Path = field(default_factory=lambda: Path(os.environ.get("SOC_BACKUPS_DIR", str(PROJECT_ROOT / "data" / "backups"))))
    logs_dir: Path = field(default_factory=lambda: Path(os.environ.get("SOC_LOGS_DIR", str(PROJECT_ROOT / "logs"))))
    reports_phase5_dir: Path = field(default_factory=lambda: PROJECT_ROOT / "reports" / "phase5")

    # AWID3 Dataset Location (Preserves existing dataset location, overridable via env)
    awid3_dir: Path = field(default_factory=lambda: Path(os.environ.get(
        "AWID3_DATASET_DIR",
        r"D:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset"
    )).resolve())

    def ensure_directories(self) -> None:
        """Create required runtime writeable directories if they do not exist."""
        for d in [self.data_dir, self.evidence_dir, self.reports_data_dir, self.uploads_dir, self.pcap_dir, self.backups_dir, self.logs_dir]:
            try:
                d.mkdir(parents=True, exist_ok=True)
                test_probe = d / ".write_probe"
                test_probe.touch()
                test_probe.unlink()
            except Exception as e:
                raise PermissionError(f"[!] Actionable Error: Directory '{d}' is not writeable or cannot be created: {e}") from e


@dataclass(frozen=True)
class ModelConfig:
    """Trained machine learning models and feature schema definitions."""
    models_dir: Path = field(default_factory=lambda: Path(os.environ.get("SOC_MODELS_DIR", str(PROJECT_ROOT / "models"))))

    # Artifact paths
    iforest_42feat_path: Path = field(default_factory=lambda: Path(os.environ.get("SOC_MODELS_DIR", str(PROJECT_ROOT / "models"))) / "iforest_42feat.joblib")
    channel_detector_7feat_path: Path = field(default_factory=lambda: Path(os.environ.get("SOC_MODELS_DIR", str(PROJECT_ROOT / "models"))) / "channel_detector_7feat.joblib")
    preprocessor_42feat_path: Path = field(default_factory=lambda: Path(os.environ.get("SOC_MODELS_DIR", str(PROJECT_ROOT / "models"))) / "preprocessor_42feat.joblib")
    preprocessor_7feat_path: Path = field(default_factory=lambda: Path(os.environ.get("SOC_MODELS_DIR", str(PROJECT_ROOT / "models"))) / "preprocessor_7feat.joblib")
    integrity_manifest_path: Path = field(default_factory=lambda: PROJECT_ROOT / "reports" / "phase5" / "phase5_5_integrity_manifest.json")

    # Calibrated thresholds (Phase 5.5 locked)
    level_a_threshold: float = -0.089914
    level_b_threshold: float = -0.112306

    # Feature schema dimensions
    level_a_features_count: int = 42
    level_b_features_count: int = 7
    combined_features_count: int = 49
    host_ip_features_count: int = 19
    schema_version: str = "1.0-AWID3"

    def validate_artifacts(self) -> None:
        """Strictly validates that required model binaries exist on disk.
        Fails fast instead of silently substituting placeholders.
        """
        required = [
            ("Level A Model", self.iforest_42feat_path),
            ("Level B Model", self.channel_detector_7feat_path),
            ("Level A Preprocessor", self.preprocessor_42feat_path),
            ("Level B Preprocessor", self.preprocessor_7feat_path),
        ]
        for name, p in required:
            if not p.is_file():
                raise FileNotFoundError(
                    f"[!] Critical Model File Missing: {name} at '{p}'. "
                    f"Model substitution is strictly forbidden."
                )


@dataclass(frozen=True)
class DatabaseConfig:
    """SQLite persistence configuration."""
    db_path: Path = field(default_factory=lambda: Path(os.environ.get(
        "SOC_DATABASE_PATH",
        str(PROJECT_ROOT / "reports" / "phase5" / "dashboard.db")
    )).resolve())
    timeout_seconds: float = 15.0
    busy_timeout_ms: int = 15000
    journal_mode: str = "WAL"
    synchronous: str = "NORMAL"
    foreign_keys: bool = True


@dataclass(frozen=True)
class CaptureConfig:
    """Packet capture and replay parameters."""
    default_interface: Optional[str] = os.environ.get("SOC_CAPTURE_INTERFACE", None)
    filter_virtual_adapters: bool = True
    default_packet_rate: int = 50
    max_replay_rate: int = 5000
    supported_linktypes: tuple = (105, 127)  # LINKTYPE_IEEE802_11, LINKTYPE_IEEE802_11_RADIOTAP


@dataclass(frozen=True)
class StreamingConfig:
    """Real-time streaming and event arbitration parameters."""
    queue_maxsize: int = 1000
    telemetry_window_seconds: float = 1.0
    correlation_window_seconds: float = 60.0
    backpressure_threshold: int = 800

    # Operational Alert Profile (Tuned for False-Positive Suppression)
    # Defaults to Balanced SOC Profile: p99.9 Tier 1, p99.0 Tier 2 base, K=8 streak, 15s lease
    active_profile_name: str = os.environ.get("SOC_ALERT_PROFILE", "balanced_soc")
    tier1_threshold_percentile: float = float(os.environ.get("SOC_TIER1_PERCENTILE", "99.9"))
    tier2_threshold_percentile: float = float(os.environ.get("SOC_TIER2_PERCENTILE", "99.0"))
    consecutive_streak_k: int = int(os.environ.get("SOC_STREAK_K", "8"))
    dedup_lease_seconds: float = float(os.environ.get("SOC_DEDUP_LEASE_SECONDS", "15.0"))


def _parse_port(env_val: str) -> int:
    try:
        p = int(env_val)
        if not (1 <= p <= 65535):
            raise ValueError(f"Port {p} out of valid range (1 - 65535)")
        return p
    except Exception as e:
        raise ValueError(f"[!] Actionable Error: Invalid SOC_API_PORT '{env_val}': {e}") from e


@dataclass(frozen=True)
class ApiConfig:
    """Flask web application configuration."""
    host: str = os.environ.get("SOC_API_HOST", "127.0.0.1")
    port: int = field(default_factory=lambda: _parse_port(os.environ.get("SOC_API_PORT", "5000")))
    debug: bool = os.environ.get("SOC_DEBUG", "0").lower() in ("1", "true", "yes")
    max_content_length: int = 500 * 1024 * 1024  # 500 MB max upload


@dataclass(frozen=True)
class SystemConfig:
    """Master Application Configuration."""
    paths: PathConfig = field(default_factory=PathConfig)
    models: ModelConfig = field(default_factory=ModelConfig)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    capture: CaptureConfig = field(default_factory=CaptureConfig)
    streaming: StreamingConfig = field(default_factory=StreamingConfig)
    api: ApiConfig = field(default_factory=ApiConfig)

    def initialize(self) -> None:
        """Initialize and validate application prerequisites."""
        self.paths.ensure_directories()
        self.models.validate_artifacts()


# Global Singleton Configuration Instance
config = SystemConfig()
