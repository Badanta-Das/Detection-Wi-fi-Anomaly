"""
Evidence Manager and Chain of Custody Subsystem for Wi-Fi Anomaly Detection.
Enforces transactional file ingestion, immediate post-write SHA-256 verification,
tamper detection, versioning, and append-only chain-of-custody logging.
"""

import os
import time
import hashlib
import logging
import re
from typing import Dict, Any, List, Optional, Tuple
from src.dashboard.database import DatabaseManager

logger = logging.getLogger(__name__)

DEFAULT_EVIDENCE_ROOT = "data/evidence"

VALID_EVIDENCE_TYPES = {
    "PCAP_SAMPLE",
    "CSV_FRAME_LOG",
    "FEATURE_VECTOR",
    "HOST_LOG",
    "SCREENSHOT",
    "FORENSIC_EXTRACT",
    "METRIC_EXPORT"
}


class EvidenceIntegrityError(Exception):
    """Raised when an evidence file fails cryptographic SHA-256 verification."""
    pass


class EvidenceManager:
    """Manages forensic evidence artifacts and their append-only chain of custody."""

    def __init__(self, db: Optional[DatabaseManager] = None, storage_root: str = DEFAULT_EVIDENCE_ROOT):
        self.db = db or DatabaseManager()
        self.storage_root = os.path.abspath(storage_root)
        os.makedirs(self.storage_root, exist_ok=True)

    def _sanitize_filename(self, filename: str) -> str:
        """Sanitizes filename against path traversal and dangerous characters."""
        base = os.path.basename(filename)
        sanitized = re.sub(r'[^A-Za-z0-9_.-]', '_', base)
        return sanitized or "evidence.bin"

    def _calculate_sha256(self, file_path: str) -> str:
        """Calculates SHA-256 cryptographic digest of a file on disk."""
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()

    def _calculate_bytes_sha256(self, data: bytes) -> str:
        """Calculates SHA-256 cryptographic digest of in-memory bytes."""
        return hashlib.sha256(data).hexdigest()

    def ingest_evidence(
        self,
        investigation_id: str,
        evidence_type: str,
        title: str,
        file_bytes: bytes,
        original_filename: str,
        description: str = "",
        uploaded_by: str = "SOC Analyst",
        metadata: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Ingests an evidence file with transactional SHA-256 pre/post verification.
        Appends initial INGESTED custody entry and creates Version 1.
        """
        evidence_type = evidence_type.upper().strip()
        if evidence_type not in VALID_EVIDENCE_TYPES:
            raise ValueError(f"Invalid evidence_type '{evidence_type}'. Allowed: {VALID_EVIDENCE_TYPES}")

        # Ensure investigation exists
        inv = self.db.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' does not exist.")

        # Calculate pre-storage hash and size
        expected_hash = self._calculate_bytes_sha256(file_bytes)
        file_size = len(file_bytes)

        # Prepare storage directory
        inv_dir = os.path.join(self.storage_root, self._sanitize_filename(investigation_id))
        os.makedirs(inv_dir, exist_ok=True)

        now = time.time()
        ev_id = f"EV-{int(now)}-{hashlib.md5(f'{now}_{original_filename}'.encode()).hexdigest()[:6]}"
        safe_fname = self._sanitize_filename(original_filename)
        dest_filename = f"{ev_id}_v1_{safe_fname}"
        dest_path = os.path.join(inv_dir, dest_filename)

        # Transactional write
        with open(dest_path, "wb") as f:
            f.write(file_bytes)

        # Post-storage verification against actual disk bytes
        disk_hash = self._calculate_sha256(dest_path)
        if disk_hash != expected_hash:
            # Hash mismatch immediately after write: purge corrupted file
            try:
                os.remove(dest_path)
            except OSError:
                pass
            raise EvidenceIntegrityError(
                f"Post-storage SHA-256 verification failed! Expected: {expected_hash}, got: {disk_hash}"
            )

        # Persist master evidence item
        ev_item = self.db.create_evidence({
            "evidence_id": ev_id,
            "investigation_id": investigation_id,
            "evidence_type": evidence_type,
            "title": title.strip(),
            "description": description.strip(),
            "source_filename": safe_fname,
            "storage_path": dest_path,
            "file_size_bytes": file_size,
            "sha256_hash": disk_hash,
            "uploaded_at": now,
            "uploaded_by": uploaded_by,
            "is_verified": 1,
            "last_verified_at": now,
            "metadata": metadata or {}
        })

        # Add timeline milestone
        self.db.add_timeline_entry({
            "investigation_id": investigation_id,
            "entry_type": "EVIDENCE_ADDED",
            "title": f"Evidence Added: {title}",
            "description": f"Registered '{safe_fname}' ({evidence_type}, {file_size} bytes, SHA-256: {disk_hash[:12]}...).",
            "actor": uploaded_by,
            "source_ref": ev_id,
            "metadata": {"evidence_id": ev_id, "sha256": disk_hash}
        })

        # Add audit log
        self.db.add_audit_log({
            "investigation_id": investigation_id,
            "actor": uploaded_by,
            "action": "EVIDENCE_INGESTED",
            "entity_type": "EVIDENCE",
            "entity_id": ev_id,
            "details": {"title": title, "sha256": disk_hash, "size": file_size}
        })

        return ev_item

    def verify_evidence(self, evidence_id: str, actor: str = "SOC Analyst") -> Dict[str, Any]:
        """
        Re-reads the evidence file currently on disk and verifies its SHA-256 hash.
        Logs an append-only verification record in chain_of_custody.
        """
        ev = self.db.get_evidence(evidence_id)
        if not ev:
            raise ValueError(f"Evidence '{evidence_id}' not found.")

        stored_hash = ev["sha256_hash"]
        file_path = ev["storage_path"]

        if not os.path.exists(file_path):
            # File missing
            self.db.update_evidence(evidence_id, {"is_verified": 0})
            self.db.add_custody_log({
                "evidence_id": evidence_id,
                "action": "INTEGRITY_CHECK",
                "actor": actor,
                "sha256_snapshot": "FILE_NOT_FOUND",
                "verification_status": "HASH_MISMATCH",
                "notes": f"Evidence file missing on disk at '{file_path}'"
            })
            return {
                "evidence_id": evidence_id,
                "status": "FILE_NOT_FOUND",
                "is_verified": False,
                "expected_hash": stored_hash,
                "actual_hash": None
            }

        actual_hash = self._calculate_sha256(file_path)
        is_match = (actual_hash == stored_hash)
        now = time.time()

        if is_match:
            self.db.update_evidence(evidence_id, {"is_verified": 1, "last_verified_at": now})
            self.db.add_custody_log({
                "evidence_id": evidence_id,
                "action": "VERIFIED",
                "actor": actor,
                "sha256_snapshot": actual_hash,
                "verification_status": "VERIFIED_MATCH",
                "notes": "Cryptographic SHA-256 verified against disk bytes"
            })
        else:
            self.db.update_evidence(evidence_id, {"is_verified": 0, "last_verified_at": now})
            self.db.add_custody_log({
                "evidence_id": evidence_id,
                "action": "INTEGRITY_CHECK",
                "actor": actor,
                "sha256_snapshot": actual_hash,
                "verification_status": "HASH_MISMATCH",
                "notes": f"TAMPER ALERT: disk SHA-256 ({actual_hash}) does not match registered hash ({stored_hash})!"
            })
            logger.warning(f"Evidence tampering detected for {evidence_id}: {actual_hash} != {stored_hash}")

        return {
            "evidence_id": evidence_id,
            "status": "VERIFIED_MATCH" if is_match else "HASH_MISMATCH",
            "is_verified": is_match,
            "expected_hash": stored_hash,
            "actual_hash": actual_hash,
            "timestamp": now
        }

    def get_verified_download_path(self, evidence_id: str, actor: str = "SOC Analyst") -> str:
        """
        Validates evidence integrity prior to download/export.
        Logs a DOWNLOADED custody entry. Aborts if verification fails.
        """
        ev = self.db.get_evidence(evidence_id)
        if not ev:
            raise ValueError(f"Evidence '{evidence_id}' not found.")

        ver_res = self.verify_evidence(evidence_id, actor=actor)
        if not ver_res["is_verified"]:
            raise EvidenceIntegrityError(
                f"Download aborted: evidence integrity check failed for '{evidence_id}'! "
                f"Status: {ver_res['status']}"
            )

        # Log download action in chain of custody
        self.db.add_custody_log({
            "evidence_id": evidence_id,
            "action": "DOWNLOADED",
            "actor": actor,
            "sha256_snapshot": ev["sha256_hash"],
            "verification_status": "VERIFIED_MATCH",
            "notes": "Evidence verified and accessed for download"
        })

        return ev["storage_path"]

    def create_new_version(
        self,
        evidence_id: str,
        new_file_bytes: bytes,
        change_summary: str,
        created_by: str = "SOC Analyst"
    ) -> Dict[str, Any]:
        """
        Appends a new version to an existing evidence item, archiving prior version immutably.
        """
        ev = self.db.get_evidence(evidence_id)
        if not ev:
            raise ValueError(f"Evidence '{evidence_id}' not found.")

        investigation_id = ev["investigation_id"]
        expected_hash = self._calculate_bytes_sha256(new_file_bytes)
        file_size = len(new_file_bytes)

        # Determine next version
        existing_versions = self.db.get_evidence_versions(evidence_id)
        next_ver = len(existing_versions) + 1

        inv_dir = os.path.join(self.storage_root, self._sanitize_filename(investigation_id))
        safe_fname = self._sanitize_filename(ev["source_filename"] or "evidence.bin")
        dest_filename = f"{evidence_id}_v{next_ver}_{safe_fname}"
        dest_path = os.path.join(inv_dir, dest_filename)

        with open(dest_path, "wb") as f:
            f.write(new_file_bytes)

        disk_hash = self._calculate_sha256(dest_path)
        if disk_hash != expected_hash:
            try:
                os.remove(dest_path)
            except OSError:
                pass
            raise EvidenceIntegrityError(f"New version SHA-256 verification failed on write!")

        ver_res = self.db.create_evidence_version({
            "evidence_id": evidence_id,
            "storage_path": dest_path,
            "file_size_bytes": file_size,
            "sha256_hash": disk_hash,
            "created_by": created_by,
            "change_summary": change_summary
        })

        # Append custody log
        self.db.add_custody_log({
            "evidence_id": evidence_id,
            "action": "ANNOTATED",
            "actor": created_by,
            "sha256_snapshot": disk_hash,
            "verification_status": "VERIFIED_MATCH",
            "notes": f"Version {next_ver} created: {change_summary}"
        })

        return ver_res

    def get_evidence_details(self, evidence_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves evidence details, version history, and full chain of custody."""
        ev = self.db.get_evidence(evidence_id)
        if not ev:
            return None
        ev["versions"] = self.db.get_evidence_versions(evidence_id)
        ev["chain_of_custody"] = self.db.get_custody_logs(evidence_id)
        return ev
