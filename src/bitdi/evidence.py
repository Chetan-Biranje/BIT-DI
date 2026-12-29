"""M10: Content-addressed SHA-256 evidence blobs and hash-chained audit records."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any
import uuid

from bitdi.db import BitdiDB
from bitdi.models import TrustTier, canonical_json, utc_now_iso

GENESIS_HASH = "0" * 64


class EvidenceTamperError(Exception):
    """Raised when an evidence blob or hash chain fails integrity verification."""


def _compute_chain_hash(prev_hash: str, record: dict[str, Any]) -> str:
    h = hashlib.sha256()
    h.update(prev_hash.encode("ascii"))
    h.update(canonical_json(record))
    return h.hexdigest()


class EvidenceStore:
    """Append-only content-addressed evidence store (inspired by ARTEX evidence/store.go + hash chain)."""

    def __init__(self, db: BitdiDB, blob_dir: Path) -> None:
        self.db = db
        self.blob_dir = Path(blob_dir)
        (self.blob_dir / "blobs").mkdir(parents=True, exist_ok=True)

    def _blob_path(self, sha256_hex: str) -> Path:
        if len(sha256_hex) != 64 or any(c not in "0123456789abcdef" for c in sha256_hex):
            raise EvidenceTamperError(f"Invalid SHA-256 digest: {sha256_hex}")
        return self.blob_dir / "blobs" / sha256_hex[:2] / f"{sha256_hex}.bin"

    def _write_blob(self, payload: bytes) -> tuple[str, Path]:
        digest = hashlib.sha256(payload).hexdigest()
        path = self._blob_path(digest)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            existing = path.read_bytes()
            if len(existing) != len(payload) or hashlib.sha256(existing).hexdigest() != digest:
                raise EvidenceTamperError(f"Existing blob integrity mismatch for {digest}")
        else:
            path.write_bytes(payload)
        return digest, path

    def store(
        self,
        payload: bytes,
        source_module: str,
        collector_id: str,
        observed_at: str,
        trust_tier: TrustTier,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        digest, path = self._write_blob(payload)
        now = utc_now_iso()
        evidence_id = str(uuid.uuid4())
        meta = metadata or {}
        meta_json = canonical_json(meta).decode("utf-8")

        self.db.conn.execute(
            """
            INSERT OR IGNORE INTO evidence_blobs (sha256, size_bytes, storage_path, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (digest, len(payload), str(path), now),
        )

        prev_row = self.db.conn.execute(
            "SELECT chain_hash FROM evidence_records ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        prev_hash = prev_row["chain_hash"] if prev_row else GENESIS_HASH

        rec_body = {
            "id": evidence_id,
            "sha256": digest,
            "source_module": source_module,
            "collector_id": collector_id,
            "trust_tier": trust_tier.value if isinstance(trust_tier, TrustTier) else str(trust_tier),
            "observed_at": observed_at,
            "ingested_at": now,
            "metadata_json": meta_json,
        }
        chain_hash = _compute_chain_hash(prev_hash, rec_body)

        self.db.conn.execute(
            """
            INSERT INTO evidence_records
            (id, sha256, source_module, collector_id, trust_tier, observed_at, ingested_at,
             metadata_json, prev_chain_hash, chain_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec_body["id"],
                rec_body["sha256"],
                rec_body["source_module"],
                rec_body["collector_id"],
                rec_body["trust_tier"],
                rec_body["observed_at"],
                rec_body["ingested_at"],
                rec_body["metadata_json"],
                prev_hash,
                chain_hash,
            ),
        )
        self.db.conn.commit()
        return {**rec_body, "prev_chain_hash": prev_hash, "chain_hash": chain_hash}

    def get_verified_blob(self, evidence_id: str) -> bytes:
        row = self.db.conn.execute(
            """
            SELECT r.sha256, b.size_bytes, b.storage_path
            FROM evidence_records r
            JOIN evidence_blobs b ON b.sha256 = r.sha256
            WHERE r.id = ?
            """,
            (evidence_id,),
        ).fetchone()
        if row is None:
            raise EvidenceTamperError(f"Evidence record not found: {evidence_id}")

        path = Path(row["storage_path"])
        if not path.exists():
            raise EvidenceTamperError(f"Evidence blob missing for {evidence_id}")
        data = path.read_bytes()
        if len(data) != row["size_bytes"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise EvidenceTamperError(f"Evidence blob integrity verification failed for {evidence_id}")
        return data

    def verify_chain(self) -> dict[str, Any]:
        rows = self.db.conn.execute(
            "SELECT * FROM evidence_records ORDER BY rowid ASC"
        ).fetchall()
        expected_prev = GENESIS_HASH
        errors: list[str] = []

        for row in rows:
            if row["prev_chain_hash"] != expected_prev:
                errors.append(
                    f"Record {row['id']}: prev_chain_hash mismatch "
                    f"(expected {expected_prev[:8]}, got {row['prev_chain_hash'][:8]})"
                )
            rec_body = {
                "id": row["id"],
                "sha256": row["sha256"],
                "source_module": row["source_module"],
                "collector_id": row["collector_id"],
                "trust_tier": row["trust_tier"],
                "observed_at": row["observed_at"],
                "ingested_at": row["ingested_at"],
                "metadata_json": row["metadata_json"],
            }
            computed = _compute_chain_hash(row["prev_chain_hash"], rec_body)
            if computed != row["chain_hash"]:
                errors.append(f"Record {row['id']}: chain_hash mismatch")
            try:
                self.get_verified_blob(row["id"])
            except EvidenceTamperError as exc:
                errors.append(str(exc))
            expected_prev = row["chain_hash"]

        return {"ok": len(errors) == 0, "checked": len(rows), "errors": errors}
