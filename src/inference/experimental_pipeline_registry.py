"""
Experimental Pipeline Registry & Shadow Execution Engine
========================================================
Maintains registration, metadata, and lifecycle for both the production
baseline and experimental detectors (EXP-04).

Key Architectural Invariants:
- Production baseline detector is ALWAYS default and authoritative.
- Experimental detectors are isolated and cannot overwrite production decisions or alerts.
- Provides unified shadow scoring where production and candidate run concurrently on identical inputs.
- Tracks and quantifies decision divergence without altering event arbitration.

Phase: 5.8.4
"""

import time
import logging
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass, field
import numpy as np
import pandas as pd

from src.inference.model_runner import ModelRunner
from src.inference.experimental_model_runner import EXP04ModelRunner
from src.inference.event_arbitrator import ContextualArbitrator, AnomalyEvent
from src.capture.packet_capture import PacketRecord
from src.features.exp04_schema import EXP04SchemaValidator, EXP04_36_FEATURES

logger = logging.getLogger(__name__)


@dataclass
class DetectorMetadata:
    """Metadata describing a registered detection pipeline."""
    pipeline_id: str
    name: str
    version: str
    feature_count: int
    schema_version: str
    threshold: float
    is_production_default: bool
    is_experimental: bool
    description: str


@dataclass
class ShadowScoringResult:
    """
    Unified record capturing concurrent independent scoring of an identical packet
    by both the production baseline and the EXP-04 candidate detector.
    """
    timestamp: float
    packet_id: int

    # Production Baseline Outcomes (Authoritative)
    prod_score: float
    prod_is_anomaly: bool
    prod_threshold: float
    prod_channel_disrupted: bool
    prod_channel_state: str
    prod_arbitration_decision: str
    prod_is_alert: bool
    prod_model_version: str
    prod_model_hash: str

    # EXP-04 Candidate Outcomes (Shadow)
    exp04_score: float
    exp04_is_anomaly: bool
    exp04_threshold: float
    exp04_model_version: str
    exp04_model_hash: str
    exp04_schema_version: str

    # Shadow Comparison & Divergence
    is_divergent: bool                     # True if Level A production anomaly != EXP-04 anomaly
    divergence_type: str                   # "AGREEMENT", "PROD_ONLY", "EXP04_ONLY"
    score_delta: float                     # exp04_score - prod_score
    capture_source: str = "live"
    metadata: Dict[str, Any] = field(default_factory=dict)


class ExperimentalPipelineRegistry:
    """
    Central registry and shadow execution coordinator for production and experimental models.
    """

    _instance: Optional["ExperimentalPipelineRegistry"] = None

    def __init__(
        self,
        prod_runner: Optional[ModelRunner] = None,
        exp04_runner: Optional[EXP04ModelRunner] = None,
        arbitrator: Optional[ContextualArbitrator] = None
    ):
        self.prod_runner = prod_runner or ModelRunner()
        self.exp04_runner = exp04_runner or EXP04ModelRunner()
        self.arbitrator = arbitrator or ContextualArbitrator()

        self._is_initialized = False
        self._shadow_enabled = True

        # Telemetry counters
        self.total_shadow_processed = 0
        self.total_divergent_frames = 0
        self.prod_only_anomalies = 0
        self.exp04_only_anomalies = 0

    @classmethod
    def get_instance(cls) -> "ExperimentalPipelineRegistry":
        """Singleton accessor."""
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def initialize(self) -> None:
        """Initializes both production and experimental detection engines."""
        if not self.prod_runner.is_initialized:
            logger.info("Initializing Production Baseline Runner...")
            self.prod_runner.initialize()

        if not self.exp04_runner.is_initialized:
            logger.info("Initializing EXP-04 Candidate Runner...")
            self.exp04_runner.initialize()

        self._is_initialized = True
        logger.info("[✓] ExperimentalPipelineRegistry fully initialized with dual inference support.")

    def list_detectors(self) -> List[DetectorMetadata]:
        """Lists all registered detectors and their operational status."""
        prod_thresh = self.prod_runner.level_a_threshold if self.prod_runner.is_initialized else -0.089914
        exp04_thresh = self.exp04_runner.threshold if self.exp04_runner.is_initialized else -0.077281

        return [
            DetectorMetadata(
                pipeline_id="PROD_BASELINE",
                name="Production Dual-Level Baseline (Control)",
                version="1.0-Phase3.2/3.3",
                feature_count=42,
                schema_version="1.0-AWID3",
                threshold=prod_thresh,
                is_production_default=True,
                is_experimental=False,
                description="Authoritative production detector combining 42-feature Level A IF and 7-feature Channel Detector."
            ),
            DetectorMetadata(
                pipeline_id="EXP_04",
                name="Candidate EXP-04 (Ablated 36-Feature IF)",
                version="1.0-EXP04-Ablated-36feat",
                feature_count=36,
                schema_version="1.0-EXP04-36FEAT",
                threshold=exp04_thresh,
                is_production_default=False,
                is_experimental=True,
                description="Validated experimental candidate pruning 6 collinear/drifting features for +2.29% precision and +22.4% throughput."
            )
        ]

    def execute_shadow_scoring(
        self,
        feat_42_arr: np.ndarray,
        feat_7_arr: np.ndarray,
        feat_dict: Dict[str, Any],
        packet_id: int = 1,
        pkt_record: Optional[PacketRecord] = None,
        capture_source: str = "live"
    ) -> Tuple[AnomalyEvent, Optional[ShadowScoringResult]]:
        """
        Executes production scoring and, if shadow mode is enabled, runs the EXP-04 candidate concurrently.

        Returns:
            Tuple of:
            - AnomalyEvent: The authoritative production security event (MUST be used for SOC logging).
            - Optional[ShadowScoringResult]: Separate shadow record containing comparative telemetry.
        """
        if not self._is_initialized:
            self.initialize()

        # 1. Authoritative Production Scoring
        prod_res = self.prod_runner.score_features(feat_42_arr, feat_7_arr, feat_dict)

        # Production Contextual Arbitration
        if pkt_record is None:
            pkt_record = PacketRecord(
                timestamp=time.time(),
                frame_len=int(feat_dict.get("frame_len", 64)),
                fc_type=int(feat_dict.get("fc_type", 0)),
                fc_subtype=int(feat_dict.get("fc_subtype", 0)),
                seq=None,
                ta=None
            )

        prod_event, _ = self.arbitrator.arbitrate(
            packet_id=packet_id,
            pkt=pkt_record,
            feat_dict=feat_dict,
            inference_out=prod_res
        )

        shadow_record: Optional[ShadowScoringResult] = None

        # 2. Independent EXP-04 Shadow Scoring (Isolated)
        if self._shadow_enabled:
            try:
                if feat_42_arr is not None and len(feat_42_arr) == 42:
                    exp04_vec = EXP04SchemaValidator.extract_from_42_array(feat_42_arr)
                else:
                    exp04_vec = EXP04SchemaValidator.extract_from_streaming_dict(feat_dict)
                exp04_res = self.exp04_runner.score_sample(exp04_vec)

                # Compute Divergence
                prod_anom = prod_res["is_level_a_anom"]
                exp04_anom = exp04_res["is_anomaly"]
                is_divergent = bool(prod_anom != exp04_anom)

                if is_divergent:
                    div_type = "PROD_ONLY" if prod_anom else "EXP04_ONLY"
                else:
                    div_type = "AGREEMENT"

                # Telemetry update
                self.total_shadow_processed += 1
                if is_divergent:
                    self.total_divergent_frames += 1
                    if prod_anom:
                        self.prod_only_anomalies += 1
                    else:
                        self.exp04_only_anomalies += 1

                shadow_record = ShadowScoringResult(
                    timestamp=pkt_record.timestamp,
                    packet_id=packet_id,
                    prod_score=prod_res["score_a"],
                    prod_is_anomaly=prod_res["is_level_a_anom"],
                    prod_threshold=prod_res["threshold_a"],
                    prod_channel_disrupted=prod_res["is_channel_disrupted"],
                    prod_channel_state=prod_res["channel_state"],
                    prod_arbitration_decision=prod_event.arbitration_decision,
                    prod_is_alert=prod_event.is_attack_alert,
                    prod_model_version="1.0-Phase3.2",
                    prod_model_hash="497e42ca28cae4928d83aba8cb1f6eacc0f48cd23f13aff53fad3d63326d0e75",
                    exp04_score=exp04_res["score"],
                    exp04_is_anomaly=exp04_res["is_anomaly"],
                    exp04_threshold=exp04_res["threshold"],
                    exp04_model_version=exp04_res["detector_version"],
                    exp04_model_hash=exp04_res["model_hash"],
                    exp04_schema_version=exp04_res["schema_version"],
                    is_divergent=is_divergent,
                    divergence_type=div_type,
                    score_delta=round(exp04_res["score"] - prod_res["score_a"], 6),
                    capture_source=capture_source
                )

            except Exception as e:
                logger.error(f"EXP-04 shadow scoring exception on packet {packet_id}: {e}", exc_info=True)

        return prod_event, shadow_record

    def get_shadow_telemetry(self) -> Dict[str, Any]:
        """Returns shadow execution summary statistics."""
        tot = self.total_shadow_processed
        div = self.total_divergent_frames
        agree = tot - div
        agree_rate = (agree / tot * 100.0) if tot > 0 else 100.0

        return {
            "shadow_enabled": self._shadow_enabled,
            "total_packets_processed": tot,
            "divergent_packets": div,
            "agreement_rate_pct": round(agree_rate, 2),
            "production_only_anomalies": self.prod_only_anomalies,
            "exp04_only_anomalies": self.exp04_only_anomalies
        }
