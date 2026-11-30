"""
AWID2 Incremental Parquet Writer Module
Streams transformed feature vectors and ground-truth labels into physically separated,
highly compressed Parquet files with Zstandard level 7 compression.
"""

from pathlib import Path
from typing import Dict, List, Any, Optional
import hashlib
import pandas as pd
import logging

try:
    import pyarrow as pa
    import pyarrow.parquet as pq
    HAS_PYARROW = True
except ImportError:
    pa = None
    pq = None
    HAS_PYARROW = False

from .config import (
    PARQUET_COMPRESSION_CODEC,
    PARQUET_COMPRESSION_LEVEL,
    PARQUET_ROW_GROUP_SIZE,
    FEATURE_NAMES
)

logger = logging.getLogger("awid2_pipeline.writer")


class PartitionParquetWriter:
    """
    Manages three physically decoupled Parquet sinks per partition:
    1. features.parquet (Features matrix + row_id, session_id, timestamp)
    2. labels_cls.parquet (Macro-class ground truth + provenance)
    3. labels_atk.parquet (Micro-class ground truth + provenance)
    """

    def __init__(self, output_dir: Path):
        if not HAS_PYARROW:
            raise ImportError(
                "pyarrow is required for Parquet writing. Please install pyarrow ('pip install pyarrow') before Stage 2.1 execution."
            )
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.features_path = self.output_dir / "features.parquet"
        self.labels_cls_path = self.output_dir / "labels_cls.parquet"
        self.labels_atk_path = self.output_dir / "labels_atk.parquet"

        self.writer_feat: Optional[pq.ParquetWriter] = None
        self.writer_cls: Optional[pq.ParquetWriter] = None
        self.writer_atk: Optional[pq.ParquetWriter] = None

        self.total_rows_written: int = 0

    def write_chunk(
        self,
        features_df: pd.DataFrame,
        cls_labels: List[str],
        atk_labels: List[str],
        provenance: List[tuple],
        timestamps: List[float],
        start_row_id: int
    ):
        """
        Writes a streaming chunk into the three physical Parquet sinks.
        Guarantees strict row_id alignment across all three files.
        """
        n_rows = len(features_df)
        if n_rows == 0:
            return

        row_ids = list(range(start_row_id, start_row_id + n_rows))
        source_files = [p[0] for p in provenance]
        source_row_indices = [p[1] for p in provenance]
        session_ids = [p[2] for p in provenance]

        # 1. Prepare features Table (strictly devoid of labels)
        feat_dict: Dict[str, Any] = {
            "row_id": pa.array(row_ids, type=pa.int64()),
            "session_id": pa.array(session_ids, type=pa.string()),
            "timestamp": pa.array(timestamps, type=pa.float64())
        }
        for col in FEATURE_NAMES:
            feat_dict[col] = pa.array(features_df[col].values, type=pa.float32())
        feat_table = pa.Table.from_pydict(feat_dict)

        # 2. Prepare labels_cls Table
        cls_table = pa.Table.from_pydict({
            "row_id": pa.array(row_ids, type=pa.int64()),
            "session_id": pa.array(session_ids, type=pa.string()),
            "timestamp": pa.array(timestamps, type=pa.float64()),
            "source_file": pa.array(source_files, type=pa.string()),
            "source_row_index": pa.array(source_row_indices, type=pa.int64()),
            "label_cls": pa.array(cls_labels, type=pa.string())
        })

        # 3. Prepare labels_atk Table
        atk_table = pa.Table.from_pydict({
            "row_id": pa.array(row_ids, type=pa.int64()),
            "session_id": pa.array(session_ids, type=pa.string()),
            "timestamp": pa.array(timestamps, type=pa.float64()),
            "source_file": pa.array(source_files, type=pa.string()),
            "source_row_index": pa.array(source_row_indices, type=pa.int64()),
            "label_atk": pa.array(atk_labels, type=pa.string())
        })

        # Lazy writer initialization
        if self.writer_feat is None:
            self.writer_feat = pq.ParquetWriter(
                self.features_path,
                feat_table.schema,
                compression=PARQUET_COMPRESSION_CODEC,
                compression_level=PARQUET_COMPRESSION_LEVEL
            )
        if self.writer_cls is None:
            self.writer_cls = pq.ParquetWriter(
                self.labels_cls_path,
                cls_table.schema,
                compression=PARQUET_COMPRESSION_CODEC,
                compression_level=PARQUET_COMPRESSION_LEVEL
            )
        if self.writer_atk is None:
            self.writer_atk = pq.ParquetWriter(
                self.labels_atk_path,
                atk_table.schema,
                compression=PARQUET_COMPRESSION_CODEC,
                compression_level=PARQUET_COMPRESSION_LEVEL
            )

        # Append row groups
        self.writer_feat.write_table(feat_table)
        self.writer_cls.write_table(cls_table)
        self.writer_atk.write_table(atk_table)

        self.total_rows_written += n_rows

    def close(self) -> Dict[str, Any]:
        """Closes all open Parquet writers, flushes buffers, and calculates file hashes."""
        if self.writer_feat is not None:
            self.writer_feat.close()
            self.writer_feat = None
        if self.writer_cls is not None:
            self.writer_cls.close()
            self.writer_cls = None
        if self.writer_atk is not None:
            self.writer_atk.close()
            self.writer_atk = None

        logger.info(f"Closed Parquet writers for {self.output_dir}. Total rows: {self.total_rows_written:,}")

        manifest = {
            "output_directory": str(self.output_dir),
            "total_rows_written": self.total_rows_written,
            "files": {}
        }

        for path in [self.features_path, self.labels_cls_path, self.labels_atk_path]:
            if path.exists():
                size_bytes = path.stat().st_size
                sha256 = self._compute_sha256(path)
                manifest["files"][path.name] = {
                    "size_bytes": size_bytes,
                    "sha256": sha256
                }

        return manifest

    @staticmethod
    def _compute_sha256(filepath: Path) -> str:
        """Computes SHA-256 digest of a written file."""
        hasher = hashlib.sha256()
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest()
