"""
Bounded Queue Event Processor & Real-Time Performance Monitor
Manages high-throughput pipeline execution with bounded memory, queue overflow tracking,
worker threading, and precise latency percentile (P50, P95, P99) and throughput measurements.
"""

import time
import queue
import threading
import logging
from typing import Dict, Any, Optional, List, Tuple
import numpy as np

from src.capture.packet_capture import PacketRecord
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.inference.model_runner import ModelRunner
from src.inference.batch_model_runner import BatchModelRunner
from src.inference.event_arbitrator import ContextualArbitrator, AnomalyEvent
from src.storage.event_logger import EventLogger
from src.features.exp04_schema import EXP04SchemaValidator

logger = logging.getLogger(__name__)


class EventProcessor:
    """
    Core pipeline orchestrator with bounded queue, thread-safe ingestion,
    overflow tracking, backpressure signalling, micro-batch inference support,
    and granular latency and throughput performance metrics.
    """

    def __init__(
        self,
        feature_engine: StreamingFeatureEngine,
        model_runner: ModelRunner,
        arbitrator: ContextualArbitrator,
        event_logger: EventLogger,
        max_queue_size: int = 10000,
        batch_size: int = 1,
        enable_shadow: bool = False,
        shadow_evaluator: Optional[Any] = None,
        async_shadow: bool = True,
        max_shadow_queue_size: int = 10000,
        shadow_batch_size: int = 64
    ):
        self.feature_engine = feature_engine
        self.model_runner = model_runner
        self.arbitrator = arbitrator
        self.event_logger = event_logger
        self.max_queue_size = max_queue_size
        self.batch_size = max(1, batch_size)
        self.enable_shadow = enable_shadow
        self.shadow_evaluator = shadow_evaluator
        self.async_shadow = async_shadow
        self.max_shadow_queue_size = max_shadow_queue_size
        self.shadow_batch_size = max(1, shadow_batch_size)
        self.shadow_results: List[Any] = []

        # Shadow asynchronous queue & worker
        self._shadow_queue = queue.Queue(maxsize=self.max_shadow_queue_size)
        self._shadow_thread: Optional[threading.Thread] = None

        # Shadow performance & overflow metrics
        self.shadow_total_submitted = 0
        self.shadow_total_evaluated = 0
        self.shadow_queue_dropped = 0
        self.shadow_queue_high_water_mark = 0
        self.shadow_processing_errors = 0
        self.shadow_divergent_count = 0
        self.shadow_prod_only_count = 0
        self.shadow_exp04_only_count = 0

        # Micro-batch inference runner
        self.batch_runner = BatchModelRunner(
            base_runner=model_runner,
            batch_size=self.batch_size
        )

        self._queue = queue.Queue(maxsize=max_queue_size)
        self._worker_thread: Optional[threading.Thread] = None
        self._is_running = False

        # Metrics tracking
        self.total_enqueued = 0
        self.total_processed = 0
        self.total_dropped = 0
        self.max_queue_backlog = 0

        # Detailed overflow and backpressure registry
        self.queue_overflow_events: List[Dict[str, Any]] = []

        self.start_time: Optional[float] = None
        self.stop_time: Optional[float] = None

        # Latency samples (microseconds)
        self.latencies_us: List[float] = []

    @property
    def is_congested(self) -> bool:
        """Returns True if queue occupancy is at or above 80% (backpressure warning)."""
        return self._queue.qsize() >= int(0.80 * self.max_queue_size)

    @property
    def queue_fill_pct(self) -> float:
        """Current queue occupancy percentage (0.0 to 100.0)."""
        return (self._queue.qsize() / self.max_queue_size) * 100.0

    @property
    def queue_high_water_mark_pct(self) -> float:
        """Peak queue fill percentage reached during execution."""
        return (self.max_queue_backlog / self.max_queue_size) * 100.0

    def get_overflow_report(self) -> Dict[str, Any]:
        """Returns a structured audit of all queue overflow and packet-drop occurrences."""
        return {
            "max_queue_capacity": self.max_queue_size,
            "peak_queue_depth": self.max_queue_backlog,
            "peak_queue_fill_pct": round(self.queue_high_water_mark_pct, 2),
            "total_enqueued": self.total_enqueued,
            "total_processed": self.total_processed,
            "total_dropped": self.total_dropped,
            "packet_loss_rate_pct": round((self.total_dropped / max(1, self.total_enqueued + self.total_dropped)) * 100.0, 4),
            "overflow_event_count": len(self.queue_overflow_events),
            "overflow_events_sample": self.queue_overflow_events[:20]
        }

    def start(self) -> None:
        """Starts background pipeline consumer and shadow evaluation threads."""
        if not self.model_runner.is_initialized:
            self.model_runner.initialize()
        self.event_logger.open()

        self._is_running = True
        self.start_time = time.time()
        self._worker_thread = threading.Thread(target=self._consumer_loop, daemon=True)
        self._worker_thread.start()

        if self.enable_shadow and self.async_shadow and self.shadow_evaluator is not None:
            self._shadow_thread = threading.Thread(target=self._shadow_worker_loop, daemon=True)
            self._shadow_thread.start()
            logger.info(f"Asynchronous shadow evaluation thread started with queue capacity: {self.max_shadow_queue_size}")

        logger.info(f"EventProcessor started with bounded queue capacity: {self.max_queue_size}")

    def stop(self, wait_drain: bool = True) -> None:
        """Gracefully shuts down the pipeline, draining queues if requested."""
        logger.info("Stopping EventProcessor...")
        if wait_drain:
            while not self._queue.empty():
                time.sleep(0.01)

        self._is_running = False
        if self._worker_thread is not None:
            self._worker_thread.join(timeout=3.0)
            self._worker_thread = None

        if wait_drain and self._shadow_thread is not None:
            while not self._shadow_queue.empty():
                time.sleep(0.01)

        if self._shadow_thread is not None:
            self._shadow_thread.join(timeout=3.0)
            self._shadow_thread = None

        self.stop_time = time.time()
        self.event_logger.close()
        logger.info("EventProcessor stopped successfully.")

    def submit_packet(self, pkt: PacketRecord) -> bool:
        """
        Submits an incoming frame into the bounded queue.
        If queue is saturated, records overflow event, increments drop count,
        and returns False (preventing memory exhaustion).
        """
        self.total_enqueued += 1
        q_len = self._queue.qsize()
        if q_len > self.max_queue_backlog:
            self.max_queue_backlog = q_len

        try:
            self._queue.put_nowait(pkt)
            return True
        except queue.Full:
            self.total_dropped += 1
            overflow_record = {
                "timestamp": time.time(),
                "dropped_count": self.total_dropped,
                "queue_backlog": q_len,
                "max_capacity": self.max_queue_size,
                "reason": "BOUNDED_QUEUE_CAPACITY_EXCEEDED"
            }
            if len(self.queue_overflow_events) < 1000:
                self.queue_overflow_events.append(overflow_record)
            logger.warning(
                f"Queue overflow! Dropped packet. Total dropped: {self.total_dropped} "
                f"(Queue backlog: {q_len}/{self.max_queue_size})"
            )
            return False

    def process_packet_synchronous(self, pkt: PacketRecord) -> Tuple[AnomalyEvent, Optional[AnomalyEvent]]:
        """
        Executes feature extraction, inference, arbitration, and logging synchronously for a single packet.
        Used for determinism, test suites, and benchmark measurements.
        """
        t0 = time.perf_counter()
        self.total_processed += 1

        # 1. Incremental Streaming Feature Extraction
        feat_42_arr, feat_7_arr, feat_dict = self.feature_engine.process_packet(pkt)

        # 2. Dual-Level Inference
        inference_out = self.model_runner.score_features(feat_42_arr, feat_7_arr, feat_dict)

        # 3. Contextual Arbitration
        arb_event, raw_event = self.arbitrator.arbitrate(
            packet_id=self.total_processed,
            pkt=pkt,
            feat_dict=feat_dict,
            inference_out=inference_out
        )

        # Phase 5.8.5: Optimized Non-interfering Shadow Scoring
        if self.enable_shadow and self.shadow_evaluator is not None:
            try:
                # O(1) direct slice from 42-feature array (<50 ns)
                if feat_42_arr is not None and len(feat_42_arr) == 42:
                    f36_vec = EXP04SchemaValidator.extract_from_42_array(feat_42_arr)
                else:
                    f36_vec = EXP04SchemaValidator.extract_from_streaming_dict(feat_dict)

                prod_score = inference_out.get("score_a", 0.0)
                prod_is_anom = inference_out.get("is_level_a_anom", False)

                if self.async_shadow and self._shadow_thread is not None and self._shadow_thread.is_alive():
                    # Non-blocking async queue insertion (<1 microsecond)
                    try:
                        self._shadow_queue.put_nowait({
                            "packet_id": self.total_processed,
                            "timestamp": pkt.timestamp,
                            "f36_vec": f36_vec,
                            "prod_score": prod_score,
                            "prod_is_anom": prod_is_anom
                        })
                        self.shadow_total_submitted += 1
                        q_sz = self._shadow_queue.qsize()
                        if q_sz > self.shadow_queue_high_water_mark:
                            self.shadow_queue_high_water_mark = q_sz
                    except queue.Full:
                        self.shadow_queue_dropped += 1
                else:
                    # Synchronous optimized evaluation
                    shadow_rec = self.shadow_evaluator.score_sample(f36_vec)
                    exp04_is_anom = shadow_rec.get("is_anomaly", False)
                    is_div = bool(prod_is_anom != exp04_is_anom)
                    if is_div:
                        self.shadow_divergent_count += 1
                        if prod_is_anom:
                            self.shadow_prod_only_count += 1
                        else:
                            self.shadow_exp04_only_count += 1
                    self.shadow_total_evaluated += 1
                    self.shadow_results.append({
                        "packet_id": self.total_processed,
                        "timestamp": pkt.timestamp,
                        "prod_score": prod_score,
                        "prod_is_anom": prod_is_anom,
                        "exp04_score": shadow_rec.get("score"),
                        "exp04_is_anom": exp04_is_anom,
                        "is_divergent": is_div
                    })
                    if len(self.shadow_results) > 5000:
                        self.shadow_results.pop(0)
            except Exception as e:
                self.shadow_processing_errors += 1
                logger.debug(f"Shadow scoring error on packet: {e}")

        # 4. Storage Logging
        self.event_logger.log_arbitrated_event(arb_event)
        if raw_event is not None:
            self.event_logger.log_raw_anomaly_event(raw_event)

        latency_us = (time.perf_counter() - t0) * 1e6
        self.latencies_us.append(latency_us)

        return arb_event, raw_event

    def _consumer_loop(self) -> None:
        """Internal worker loop consuming from bounded queue."""
        while self._is_running or not self._queue.empty():
            try:
                pkt = self._queue.get(timeout=0.1)
            except queue.Empty:
                continue

            try:
                self.process_packet_synchronous(pkt)
            except Exception as e:
                logger.error(f"Error processing packet: {e}")
            finally:
                self._queue.task_done()

    def _shadow_worker_loop(self) -> None:
        """Background micro-batch evaluation worker for EXP-04 candidate detector."""
        batch_items = []
        batch_size = self.shadow_batch_size
        while self._is_running or not self._shadow_queue.empty():
            try:
                item = self._shadow_queue.get(timeout=0.05)
                batch_items.append(item)
                while len(batch_items) < batch_size:
                    try:
                        item = self._shadow_queue.get_nowait()
                        batch_items.append(item)
                    except queue.Empty:
                        break
            except queue.Empty:
                if not batch_items:
                    continue

            if batch_items:
                try:
                    X_36_arr = np.vstack([it["f36_vec"] for it in batch_items])
                    scores, preds, _ = self.shadow_evaluator.score_batch(X_36_arr)

                    for i, it in enumerate(batch_items):
                        p_anom = it["prod_is_anom"]
                        c_anom = bool(preds[i] == 1)
                        is_div = bool(p_anom != c_anom)

                        if is_div:
                            self.shadow_divergent_count += 1
                            if p_anom:
                                self.shadow_prod_only_count += 1
                            else:
                                self.shadow_exp04_only_count += 1

                        self.shadow_results.append({
                            "packet_id": it["packet_id"],
                            "timestamp": it["timestamp"],
                            "prod_score": it["prod_score"],
                            "prod_is_anom": p_anom,
                            "exp04_score": float(scores[i]),
                            "exp04_is_anom": c_anom,
                            "is_divergent": is_div
                        })
                        if len(self.shadow_results) > 5000:
                            self.shadow_results.pop(0)

                        self.shadow_total_evaluated += 1
                except Exception as e:
                    self.shadow_processing_errors += len(batch_items)
                    logger.debug(f"Shadow micro-batch error: {e}")
                finally:
                    for _ in batch_items:
                        self._shadow_queue.task_done()
                    batch_items.clear()

    def get_shadow_metrics(self) -> Dict[str, Any]:
        """Returns structured performance and backpressure metrics for the shadow pipeline."""
        q_depth = self._shadow_queue.qsize()
        tot_sub = max(1, self.shadow_total_submitted)
        return {
            "shadow_enabled": self.enable_shadow,
            "async_mode": self.async_shadow and self._shadow_thread is not None,
            "queue_capacity": self.max_shadow_queue_size,
            "current_queue_depth": q_depth,
            "peak_queue_depth": self.shadow_queue_high_water_mark,
            "peak_queue_fill_pct": round((self.shadow_queue_high_water_mark / self.max_shadow_queue_size) * 100.0, 2),
            "total_submitted": self.shadow_total_submitted,
            "total_evaluated": self.shadow_total_evaluated,
            "queue_dropped_evaluations": self.shadow_queue_dropped,
            "drop_rate_pct": round((self.shadow_queue_dropped / tot_sub) * 100.0, 4),
            "processing_errors": self.shadow_processing_errors,
            "divergent_decisions": self.shadow_divergent_count,
            "prod_only_alerts": self.shadow_prod_only_count,
            "exp04_only_alerts": self.shadow_exp04_only_count
        }

    def get_performance_metrics(self) -> Dict[str, Any]:
        """Calculates exact throughput, latency distribution, and queue statistics."""
        elapsed = 0.0
        if self.start_time is not None:
            t_end = self.stop_time if self.stop_time is not None else time.time()
            elapsed = max(1e-4, t_end - self.start_time)

        throughput_pps = self.total_processed / elapsed if elapsed > 0 else 0.0

        if self.latencies_us:
            lat_arr = np.array(self.latencies_us)
            mean_lat = float(np.mean(lat_arr))
            p50_lat = float(np.percentile(lat_arr, 50))
            p95_lat = float(np.percentile(lat_arr, 95))
            p99_lat = float(np.percentile(lat_arr, 99))
            min_lat = float(np.min(lat_arr))
            max_lat = float(np.max(lat_arr))
        else:
            mean_lat = p50_lat = p95_lat = p99_lat = min_lat = max_lat = 0.0

        return {
            "elapsed_seconds": round(elapsed, 4),
            "total_enqueued": self.total_enqueued,
            "total_processed": self.total_processed,
            "total_dropped": self.total_dropped,
            "packet_loss_rate_pct": round((self.total_dropped / max(1, self.total_enqueued + self.total_dropped)) * 100.0, 4),
            "max_queue_backlog": self.max_queue_backlog,
            "queue_high_water_mark_pct": round(self.queue_high_water_mark_pct, 2),
            "overflow_event_count": len(self.queue_overflow_events),
            "throughput_packets_per_second": round(throughput_pps, 1),
            "latency_microseconds": {
                "mean": round(mean_lat, 2),
                "p50": round(p50_lat, 2),
                "p95": round(p95_lat, 2),
                "p99": round(p99_lat, 2),
                "min": round(min_lat, 2),
                "max": round(max_lat, 2)
            },
            "arbitration_summary": {
                "raw_level_a_anomalies": self.arbitrator.raw_anomalies_count,
                "arbitrated_attack_alerts": self.arbitrator.arbitrated_alerts_count,
                "victim_degraded_assigned": self.arbitrator.victim_degraded_count,
                "collateral_alarms_suppressed": self.arbitrator.suppressed_alarms_count
            },
            "shadow_metrics": self.get_shadow_metrics() if self.enable_shadow else None
        }
