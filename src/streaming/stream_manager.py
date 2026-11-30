"""
Unified Wi-Fi Streaming Pipeline Manager
Coordinates capture providers, streaming feature engineering, dual-level inference,
contextual arbitration, and event logging into a seamless real-time processing engine.
"""

import time
import logging
from typing import Dict, Any, Optional, Callable

from src.capture.packet_capture import BasePacketCapture
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.inference.model_runner import ModelRunner
from src.inference.event_arbitrator import ContextualArbitrator
from src.storage.event_logger import EventLogger
from src.streaming.event_processor import EventProcessor

logger = logging.getLogger(__name__)


class StreamManager:
    """
    Top-level lifecycle coordinator for the real-time Wi-Fi anomaly detection system.
    """

    def __init__(
        self,
        output_dir: str = "reports/phase4/logs",
        level_a_model_path: str = "models/iforest_42feat.joblib",
        level_b_model_path: str = "models/channel_detector_7feat.joblib",
        level_a_prep_path: str = "models/preprocessor_42feat.joblib",
        level_b_prep_path: str = "models/preprocessor_7feat.joblib",
        max_queue_size: int = 10000
    ):
        self.feature_engine = StreamingFeatureEngine()
        self.model_runner = ModelRunner(
            level_a_model_path=level_a_model_path,
            level_b_model_path=level_b_model_path,
            level_a_prep_path=level_a_prep_path,
            level_b_prep_path=level_b_prep_path
        )
        self.arbitrator = ContextualArbitrator()
        self.event_logger = EventLogger(output_dir=output_dir)

        self.processor = EventProcessor(
            feature_engine=self.feature_engine,
            model_runner=self.model_runner,
            arbitrator=self.arbitrator,
            event_logger=self.event_logger,
            max_queue_size=max_queue_size
        )

    def reset(self) -> None:
        """Resets all internal states for a fresh stream."""
        self.feature_engine.reset()
        self.arbitrator = ContextualArbitrator()
        self.processor.arbitrator = self.arbitrator

    def run_stream(
        self,
        capture: BasePacketCapture,
        progress_interval: int = 5000,
        on_packet_callback: Optional[Callable[[Dict[str, Any]], None]] = None
    ) -> Dict[str, Any]:
        """
        Runs the streaming pipeline over the provided capture source.
        Processes packets synchronously for deterministic metrics and logging.
        """
        self.reset()
        if not self.model_runner.is_initialized:
            self.model_runner.initialize()
        self.event_logger.open()

        logger.info("Starting streaming pipeline processing...")
        t_start = time.perf_counter()

        capture.open()
        try:
            pkt_count = 0
            while True:
                pkt = capture.read_packet()
                if pkt is None:
                    break

                arb_event, raw_event = self.processor.process_packet_synchronous(pkt)
                pkt_count += 1

                if on_packet_callback is not None:
                    on_packet_callback({
                        "packet_id": pkt_count,
                        "arbitrated_decision": arb_event.arbitration_decision,
                        "channel_state": arb_event.channel_state,
                        "score_a": arb_event.score_a,
                        "score_b": arb_event.score_b
                    })

                if progress_interval > 0 and pkt_count % progress_interval == 0:
                    elapsed = time.perf_counter() - t_start
                    pps = pkt_count / elapsed if elapsed > 0 else 0
                    logger.info(
                        f"Processed {pkt_count:,} frames | Rate: {pps:,.1f} pkts/s | "
                        f"Channel: {arb_event.channel_state} | Alerts: {self.arbitrator.arbitrated_alerts_count}"
                    )

        finally:
            capture.close()
            self.event_logger.close()

        total_elapsed = time.perf_counter() - t_start
        self.processor.start_time = t_start
        self.processor.stop_time = t_start + total_elapsed

        metrics = self.processor.get_performance_metrics()
        logger.info(
            f"Streaming completed: {metrics['total_processed']:,} frames in {metrics['elapsed_seconds']}s "
            f"({metrics['throughput_packets_per_second']:,} pkts/s). "
            f"Mean latency: {metrics['latency_microseconds']['mean']:.2f} µs."
        )
        return metrics
