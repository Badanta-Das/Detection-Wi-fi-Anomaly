"""
Micro-Batched Model Inference Runner — Phase 4.1
Extends the single-sample ModelRunner with configurable batch accumulation.

Design Principles:
- Feature extraction REMAINS per-packet and incremental (unchanged from Phase 4).
- Only the model scoring step is batched: score_samples() called once per batch.
- Guarantees per-packet score ordering: scores are returned in submission order.
- Flush() drains any partial batch at end-of-stream.
- Preserves ALL individual scores; never aggregates or merges.
- Thread-safe for use in synchronous benchmarks (not designed for multi-producer concurrency).
"""

import logging
import numpy as np
import pandas as pd
from typing import Dict, Any, List, Optional, Tuple

from src.inference.model_runner import ModelRunner
from src.streaming.streaming_feature_engine import LEVEL_B_7_COLUMNS

logger = logging.getLogger(__name__)


class BatchModelRunner:
    """
    Accumulates feature vectors from multiple packets and scores them as a single batch.

    Usage pattern:
        runner = BatchModelRunner(batch_size=64)
        runner.initialize()

        for pkt in stream:
            feat_42, feat_7, feat_dict = engine.process_packet(pkt)
            results = runner.submit(feat_42, feat_7, feat_dict)
            # results is [] if batch not yet full, or list[dict] when batch fires
            for r in results:
                arbitrate_and_log(r, pkt)

        # Flush residual partial batch at end of stream
        for r in runner.flush():
            arbitrate_and_log(r, None)
    """

    def __init__(
        self,
        base_runner: Optional[ModelRunner] = None,
        batch_size: int = 64
    ):
        """
        Args:
            base_runner: Initialized ModelRunner to delegate model loading.
                         If None, a new ModelRunner is created with default paths.
            batch_size: Number of packets to accumulate before calling score_samples().
                        batch_size=1 gives identical behaviour to single-sample scoring.
        """
        if batch_size < 1:
            raise ValueError(f"batch_size must be >= 1, got {batch_size}")
        self.batch_size = batch_size
        self._base_runner = base_runner if base_runner is not None else ModelRunner()

        # Accumulators
        self._feat_42_buf: List[np.ndarray] = []   # shape (42,) each
        self._feat_7_buf: List[np.ndarray] = []    # shape (7,) each
        self._feat_dict_buf: List[Dict[str, float]] = []

        # Stats
        self.total_submitted: int = 0
        self.total_scored: int = 0
        self.batch_fire_count: int = 0
        self.flush_count: int = 0

    def initialize(self) -> None:
        """Initialises the underlying ModelRunner (loads models from disk)."""
        if not self._base_runner.is_initialized:
            self._base_runner.initialize()
        logger.info(
            f"BatchModelRunner ready. batch_size={self.batch_size}, "
            f"Level A threshold={self._base_runner.level_a_threshold:.6f}, "
            f"Level B threshold={self._base_runner.level_b_threshold:.6f}"
        )

    @property
    def is_initialized(self) -> bool:
        return self._base_runner.is_initialized

    @property
    def level_a_threshold(self) -> float:
        return self._base_runner.level_a_threshold

    @property
    def level_b_threshold(self) -> float:
        return self._base_runner.level_b_threshold

    def submit(
        self,
        feat_42_arr: np.ndarray,
        feat_7_arr: np.ndarray,
        feat_dict: Dict[str, float]
    ) -> List[Dict[str, Any]]:
        """
        Accepts one packet's feature vectors and returns scored results when the batch fires.

        Returns:
            Empty list if batch not yet full.
            List of inference dicts (one per packet in submission order) when batch fires.
        """
        if not self._base_runner.is_initialized:
            raise RuntimeError("BatchModelRunner is not initialized. Call initialize() first.")

        self._feat_42_buf.append(feat_42_arr.copy())
        self._feat_7_buf.append(feat_7_arr.copy())
        self._feat_dict_buf.append(feat_dict)
        self.total_submitted += 1

        if len(self._feat_42_buf) >= self.batch_size:
            return self._score_batch()
        return []

    def flush(self) -> List[Dict[str, Any]]:
        """
        Scores any remaining buffered packets immediately.
        Must be called at end-of-stream to process the residual partial batch.
        """
        if not self._feat_42_buf:
            return []
        self.flush_count += 1
        logger.debug(f"BatchModelRunner flush: {len(self._feat_42_buf)} residual packets.")
        return self._score_batch()

    def _score_batch(self) -> List[Dict[str, Any]]:
        """
        Internal: runs batched scoring on the accumulated buffer.
        Returns one inference dict per packet in original submission order.
        """
        n = len(self._feat_42_buf)
        self.batch_fire_count += 1

        # ---- Level A: batch RobustScaler + score_samples ----
        X_42 = np.vstack(self._feat_42_buf)           # (n, 42)
        X_42_sc = self._base_runner.level_a_prep.transform(X_42)   # (n, 42) scaled
        scores_a = self._base_runner.level_a_model.score_samples(X_42_sc)  # (n,)

        # ---- Level B: batch RobustScaler + channel detect ----
        X_7 = np.vstack(self._feat_7_buf)             # (n, 7)
        X_7_df = pd.DataFrame(X_7, columns=LEVEL_B_7_COLUMNS)
        X_7_sc = self._base_runner.level_b_prep.transform(X_7_df)  # (n, 7) scaled

        chan_states = self._base_runner.level_b_model.detect_channel_state(
            X_7_sc, raw_channel_df=X_7_df
        )  # list of n dicts

        thresh_a = self._base_runner.level_a_threshold
        thresh_b = self._base_runner.level_b_threshold

        results: List[Dict[str, Any]] = []
        for i in range(n):
            score_a = float(scores_a[i])
            chan_info = chan_states[i]
            score_b = float(chan_info["channel_score"])
            results.append({
                "score_a": score_a,
                "is_level_a_anom": bool(score_a >= thresh_a),
                "threshold_a": thresh_a,
                "score_b": score_b,
                "is_channel_disrupted": bool(chan_info["is_channel_disrupted"]),
                "channel_state": str(chan_info["channel_state"]),
                "threshold_b": thresh_b,
                "channel_evidence": chan_info.get("evidence", {}),
                "_feat_dict": self._feat_dict_buf[i],  # pass-through for arbitration
            })

        self.total_scored += n

        # Clear buffers
        self._feat_42_buf.clear()
        self._feat_7_buf.clear()
        self._feat_dict_buf.clear()

        return results

    def get_stats(self) -> Dict[str, Any]:
        return {
            "batch_size": self.batch_size,
            "total_submitted": self.total_submitted,
            "total_scored": self.total_scored,
            "batch_fire_count": self.batch_fire_count,
            "flush_count": self.flush_count,
            "pending_in_buffer": len(self._feat_42_buf),
        }
