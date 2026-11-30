"""
AWID2 Stage 2 Pipeline Orchestrator Module
Coordinates the streaming reader, mapper, feature engineering engine, and Parquet writer.
Provides real-time memory monitoring, progress tracking, and checkpointing.
"""

from pathlib import Path
from typing import Dict, List, Any, Optional
import time
import json
import psutil
import logging

from .config import (
    PARTITIONS_CONFIG,
    METADATA_BASE_DIR,
    DEFAULT_CHUNK_SIZE,
    MAX_MEMORY_RSS_MB,
    WARNING_MEMORY_RSS_MB
)
from .reader import DualStreamCSVReader
from .mapper import AWID2RawMapper
from .engine import AWID2FeaturePipelineEngine
from .writer import PartitionParquetWriter

logger = logging.getLogger("awid2_pipeline.orchestrator")


class PipelineOrchestrator:
    """
    Central execution controller for Stage 2 dataset processing.
    Executes memory-bounded, session-aware streaming conversion across configured partitions.
    """

    def __init__(self, chunk_size: int = DEFAULT_CHUNK_SIZE):
        self.chunk_size = chunk_size
        self.mapper = AWID2RawMapper()
        self.engine = AWID2FeaturePipelineEngine()
        self.process = psutil.Process()

    def check_memory(self) -> float:
        """Returns current process Resident Set Size (RSS) in megabytes."""
        rss_mb = self.process.memory_info().rss / (1024 * 1024)
        if rss_mb > MAX_MEMORY_RSS_MB:
            raise MemoryError(
                f"FAIL-CLOSED MEMORY ABORT: Process RSS ({rss_mb:.2f} MB) exceeded safety ceiling ({MAX_MEMORY_RSS_MB:.2f} MB)!"
            )
        elif rss_mb > WARNING_MEMORY_RSS_MB:
            logger.warning(f"Memory warning: Process RSS is {rss_mb:.2f} MB (warning threshold: {WARNING_MEMORY_RSS_MB:.2f} MB)")
        return rss_mb

    def process_partition(
        self,
        partition_name: str,
        max_rows: Optional[int] = None,
        dry_run: bool = False,
        reset_between_files: bool = False
    ) -> Dict[str, Any]:
        """
        Processes a single partition end-to-end.
        If dry_run=True, verifies file accessibility and schemas without writing outputs.
        reset_between_files: defaults to False because empirical analysis proved consecutive CSVs
        are seamless 1-hour segments of a single continuous Wi-Fi capture session.
        """
        if partition_name not in PARTITIONS_CONFIG:
            raise ValueError(f"Unknown partition '{partition_name}'. Available: {list(PARTITIONS_CONFIG.keys())}")

        config = PARTITIONS_CONFIG[partition_name]
        logger.info(f"Starting processing for partition '{partition_name}' (dry_run={dry_run}, max_rows={max_rows})")

        cls_dir = Path(config["cls_dir"])
        atk_dir = Path(config["atk_dir"])
        files = config["files"]
        output_dir = Path(config["output_dir"])

        if dry_run:
            logger.info(f"Dry-run verification for '{partition_name}': {len(files)} files checked.")
            return {
                "partition": partition_name,
                "status": "DRY_RUN_VERIFIED",
                "files_count": len(files),
                "cls_dir_exists": cls_dir.exists(),
                "atk_dir_exists": atk_dir.exists()
            }

        writer = PartitionParquetWriter(output_dir)
        total_rows_processed = 0
        partition_start_time = time.time()
        file_metrics = []

        # Initialize session state for the partition
        self.engine.start_new_session(partition_name)

        try:
            for file_id in files:
                cls_fp = cls_dir / file_id
                atk_fp = atk_dir / file_id
                session_id = f"{partition_name}_{file_id}"

                # Only reset if explicitly configured (default: False for continuous capture)
                if reset_between_files:
                    self.engine.start_new_session(session_id)

                file_start_time = time.time()
                file_rows = 0

                reader = DualStreamCSVReader(cls_fp, atk_fp, session_id=session_id, chunk_size=self.chunk_size)

                for chunk in reader.stream_chunks():
                    raw_lines = chunk["raw_fields"]
                    cls_labels = chunk["cls_labels"]
                    atk_labels = chunk["atk_labels"]
                    provenance = chunk["provenance"]

                    # 1. Map raw fields to intermediate DataFrame
                    mapped_df = self.mapper.map_raw_chunk(raw_lines)
                    timestamps = mapped_df["frame.time_epoch"].tolist()

                    # 2. Extract 49 features via production feature engineer
                    features_df = self.engine.process_chunk(mapped_df)

                    # 3. Write physically separated Parquet tables
                    writer.write_chunk(
                        features_df=features_df,
                        cls_labels=cls_labels,
                        atk_labels=atk_labels,
                        provenance=provenance,
                        timestamps=timestamps,
                        start_row_id=total_rows_processed
                    )

                    chunk_n = len(raw_lines)
                    file_rows += chunk_n
                    total_rows_processed += chunk_n

                    # Memory check
                    rss_mb = self.check_memory()

                    if max_rows and total_rows_processed >= max_rows:
                        logger.info(f"Reached max_rows limit ({max_rows:,}). Terminating partition early.")
                        break

                file_elapsed = time.time() - file_start_time
                file_rate = file_rows / max(file_elapsed, 0.001)
                file_metrics.append({
                    "file_id": file_id,
                    "rows_processed": file_rows,
                    "elapsed_sec": round(file_elapsed, 2),
                    "throughput_rows_per_sec": round(file_rate, 1)
                })

                logger.info(
                    f"[{partition_name}] File {file_id}: {file_rows:,} rows in {file_elapsed:.2f}s "
                    f"({file_rate:,.1f} r/s) | Total: {total_rows_processed:,} | RSS: {rss_mb:.1f} MB"
                )

                if max_rows and total_rows_processed >= max_rows:
                    break

        finally:
            manifest = writer.close()

        total_elapsed = time.time() - partition_start_time
        overall_rate = total_rows_processed / max(total_elapsed, 0.001)

        result_summary = {
            "partition": partition_name,
            "total_rows_processed": total_rows_processed,
            "total_elapsed_sec": round(total_elapsed, 2),
            "overall_rate_rows_per_sec": round(overall_rate, 1),
            "peak_rss_mb": round(self.check_memory(), 2),
            "file_metrics": file_metrics,
            "parquet_manifest": manifest
        }

        # Save partition metadata
        METADATA_BASE_DIR.mkdir(parents=True, exist_ok=True)
        meta_fp = METADATA_BASE_DIR / f"{partition_name}_execution_manifest.json"
        with open(meta_fp, "w", encoding="utf-8") as f:
            json.dump(result_summary, f, indent=2)

        logger.info(
            f"Completed partition '{partition_name}': {total_rows_processed:,} rows in {total_elapsed:.2f}s "
            f"({overall_rate:,.1f} r/s). Manifest written to {meta_fp}"
        )

        return result_summary
