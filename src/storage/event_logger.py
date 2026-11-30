"""
High-Performance Event Storage and Audit Logger
Persists structured streaming detection events into separate JSONL logs:
1. Arbitrated Event Stream (contextual decisions for SIEM / Security Operations)
2. Raw Anomaly Stream (unfiltered Level A decisions for forensic auditing)
"""

import os
import json
import logging
from typing import Dict, Any, Optional
from dataclasses import asdict

from src.inference.event_arbitrator import AnomalyEvent

logger = logging.getLogger(__name__)


class EventLogger:
    """
    Buffered JSONL event logger for real-time Wi-Fi anomaly events.
    Maintains clean separation between raw and arbitrated streams.
    """

    def __init__(
        self,
        output_dir: str = "reports/phase4/logs",
        arbitrated_filename: str = "arbitrated_events.jsonl",
        raw_filename: str = "raw_anomalies.jsonl",
        buffer_size: int = 100
    ):
        self.output_dir = output_dir
        self.arbitrated_path = os.path.join(output_dir, arbitrated_filename)
        self.raw_path = os.path.join(output_dir, raw_filename)
        self.buffer_size = buffer_size

        self._arb_file = None
        self._raw_file = None

        self._arb_buffer = []
        self._raw_buffer = []

        self.total_arbitrated_logged = 0
        self.total_raw_logged = 0

    def open(self) -> None:
        """Opens log files and prepares write buffers."""
        os.makedirs(self.output_dir, exist_ok=True)
        self._arb_file = open(self.arbitrated_path, "a", encoding="utf-8")
        self._raw_file = open(self.raw_path, "a", encoding="utf-8")
        logger.info(f"EventLogger opened. Arbitrated: {self.arbitrated_path}, Raw: {self.raw_path}")

    def close(self) -> None:
        """Flushes remaining buffers and closes files."""
        self.flush()
        if self._arb_file is not None:
            self._arb_file.close()
            self._arb_file = None
        if self._raw_file is not None:
            self._raw_file.close()
            self._raw_file = None
        logger.info(
            f"EventLogger closed. Total logged: {self.total_arbitrated_logged} arbitrated, {self.total_raw_logged} raw."
        )

    def log_arbitrated_event(self, event: AnomalyEvent) -> None:
        """Buffers an arbitrated event for persistence."""
        if self._arb_file is None:
            return
        data = asdict(event)
        self._arb_buffer.append(json.dumps(data) + "\n")
        self.total_arbitrated_logged += 1
        if len(self._arb_buffer) >= self.buffer_size:
            self._arb_file.writelines(self._arb_buffer)
            self._arb_file.flush()
            self._arb_buffer.clear()

    def log_raw_anomaly_event(self, event: AnomalyEvent) -> None:
        """Buffers a raw Level A anomaly event for audit trail."""
        if self._raw_file is None:
            return
        data = asdict(event)
        self._raw_buffer.append(json.dumps(data) + "\n")
        self.total_raw_logged += 1
        if len(self._raw_buffer) >= self.buffer_size:
            self._raw_file.writelines(self._raw_buffer)
            self._raw_file.flush()
            self._raw_buffer.clear()

    def flush(self) -> None:
        """Forces immediate disk flush of all buffered events."""
        if self._arb_file is not None and self._arb_buffer:
            self._arb_file.writelines(self._arb_buffer)
            self._arb_file.flush()
            self._arb_buffer.clear()
        if self._raw_file is not None and self._raw_buffer:
            self._raw_file.writelines(self._raw_buffer)
            self._raw_file.flush()
            self._raw_buffer.clear()
