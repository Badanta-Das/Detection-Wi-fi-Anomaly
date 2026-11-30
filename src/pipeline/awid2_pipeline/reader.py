"""
AWID2 Streaming CSV Reader Module
Reads dual CLS and ATK CSV files concurrently in memory-bounded streaming chunks,
synchronizing record pairs and handling upstream mid-stream truncation gracefully.
"""

from pathlib import Path
from typing import Generator, Dict, List, Any, Optional, Tuple
import logging

from .config import TRUNCATION_SENTINEL

logger = logging.getLogger("awid2_pipeline.reader")


class DualStreamCSVReader:
    """
    Concurrent streaming reader for synchronized AWID2 CLS and ATK file pairs.
    Preserves strict record alignment and handles truncated ATK sessions without crashing.
    """

    def __init__(self, cls_file_path: Path, atk_file_path: Path, session_id: str, chunk_size: int = 20000):
        self.cls_file_path = Path(cls_file_path)
        self.atk_file_path = Path(atk_file_path)
        self.session_id = session_id
        self.chunk_size = chunk_size
        self.total_cls_rows_read = 0
        self.total_atk_rows_read = 0
        self.atk_truncated = False

    def stream_chunks(self) -> Generator[Dict[str, Any], None, None]:
        """
        Yields structured chunks containing:
        - 'raw_fields': List of raw comma-split field lists (from CLS stream)
        - 'cls_labels': List of macro ground-truth labels (Column 154)
        - 'atk_labels': List of micro ground-truth labels (Column 154 or sentinel)
        - 'provenance': List of (source_file, source_row_index, session_id)
        """
        if not self.cls_file_path.exists():
            raise FileNotFoundError(f"CLS source file not found: {self.cls_file_path}")

        atk_available = self.atk_file_path.exists()
        if not atk_available:
            logger.warning(f"ATK file {self.atk_file_path} missing; all ATK labels will be '{TRUNCATION_SENTINEL}'")

        cls_file = open(self.cls_file_path, "r", encoding="utf-8", errors="replace")
        atk_file = open(self.atk_file_path, "r", encoding="utf-8", errors="replace") if atk_available else None

        try:
            chunk_raw: List[List[str]] = []
            chunk_cls_labels: List[str] = []
            chunk_atk_labels: List[str] = []
            chunk_prov: List[Tuple[str, int, str]] = []

            rel_cls_path = str(self.cls_file_path.name)

            while True:
                cls_line = cls_file.readline()
                if not cls_line:
                    break  # End of CLS file

                row_idx = self.total_cls_rows_read
                self.total_cls_rows_read += 1

                cls_parts = cls_line.rstrip("\r\n").split(",")
                cls_label = cls_parts[-1] if len(cls_parts) > 154 else "normal"

                # Read matching ATK line if still available and not truncated
                atk_label = TRUNCATION_SENTINEL
                if atk_file is not None and not self.atk_truncated:
                    atk_line = atk_file.readline()
                    if not atk_line:
                        # Reached physical EOF on ATK file
                        self.atk_truncated = True
                        logger.info(f"Session {self.session_id}: ATK stream reached EOF at row {row_idx}. Activating '{TRUNCATION_SENTINEL}' for remaining CLS frames.")
                    else:
                        atk_parts = atk_line.rstrip("\r\n").split(",")
                        if len(atk_parts) > 154:
                            atk_label = atk_parts[-1]
                            self.total_atk_rows_read += 1
                        else:
                            # Partial / malformed line at EOF (e.g., Session 9 truncated mid-line)
                            self.atk_truncated = True
                            logger.warning(f"Session {self.session_id}: Incomplete ATK line at row {row_idx} ({len(atk_parts)} cols). Activating '{TRUNCATION_SENTINEL}'.")

                chunk_raw.append(cls_parts)
                chunk_cls_labels.append(cls_label)
                chunk_atk_labels.append(atk_label)
                chunk_prov.append((rel_cls_path, row_idx, self.session_id))

                if len(chunk_raw) >= self.chunk_size:
                    yield {
                        "raw_fields": chunk_raw,
                        "cls_labels": chunk_cls_labels,
                        "atk_labels": chunk_atk_labels,
                        "provenance": chunk_prov,
                        "chunk_size": len(chunk_raw)
                    }
                    chunk_raw = []
                    chunk_cls_labels = []
                    chunk_atk_labels = []
                    chunk_prov = []

            # Yield remaining rows in final chunk
            if chunk_raw:
                yield {
                    "raw_fields": chunk_raw,
                    "cls_labels": chunk_cls_labels,
                    "atk_labels": chunk_atk_labels,
                    "provenance": chunk_prov,
                    "chunk_size": len(chunk_raw)
                }

        finally:
            cls_file.close()
            if atk_file is not None:
                atk_file.close()
