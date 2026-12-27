"""M2: Asset Intelligence — HMAC-signed authorized asset inventory (Graph A)."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any
import uuid

from bitdi.db import BitdiDB
from bitdi.models import TrustTier, canonical_json, utc_now_iso


class AssetAuthError(Exception):
    """Raised when an asset inventory manifest fails operator signature verification."""


def _canonical_key(env_id: str, asset_type: str, name: str) -> str:
    return f"{env_id.strip().lower()}:{asset_type.strip().lower()}:{name.strip().lower()}"


class AssetRegistry:
    """Authoritative Graph A registry separating operator-signed assets from raw observations."""

    def __init__(self, db: BitdiDB, signing_key: bytes) -> None:
        if not signing_key:
            raise ValueError("signing_key must be non-empty")
        self.db = db
        self._signing_key = signing_key

    def sign_manifest(self, manifest: dict[str, Any]) -> str:
        return hmac.new(self._signing_key, canonical_json(manifest), hashlib.sha256).hexdigest()

    def ingest_manifest(self, manifest: dict[str, Any], signature: str) -> int:
        expected = self.sign_manifest(manifest)
        if not isinstance(signature, str) or not hmac.compare_digest(expected, signature):
            raise AssetAuthError("Invalid operator signature on asset manifest")

        env_id = str(manifest["env_id"])
        assets = manifest.get("assets", [])
        now = utc_now_iso()
        count = 0

        for item in assets:
            asset_type = str(item["asset_type"])
            name = str(item["name"]).strip()
            ckey = _canonical_key(env_id, asset_type, name)
            criticality = str(item.get("criticality", "medium"))
            owner = item.get("owner")
            asset_id = str(uuid.uuid4())
            self.db.conn.execute(
                """
                INSERT INTO assets
                (id, env_id, asset_type, name, canonical_key, criticality, owner,
                 authorized_bool, trust_tier, schema_version, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, 1, ?)
                ON CONFLICT(canonical_key) DO UPDATE SET
                    criticality = excluded.criticality,
                    owner = excluded.owner,
                    authorized_bool = 1,
                    trust_tier = excluded.trust_tier,
                    updated_at = excluded.updated_at
                """,
                (
                    asset_id,
                    env_id,
                    asset_type,
                    name,
                    ckey,
                    criticality,
                    owner,
                    TrustTier.OPERATOR_SIGNED.value,
                    now,
                ),
            )
            count += 1
        self.db.conn.commit()
        return count

    def register_observed(self, env_id: str, asset_type: str, name: str) -> str:
        """Register an unverified observed asset. Never grants authorized_bool=1."""
        ckey = _canonical_key(env_id, asset_type, name)
        existing = self.db.conn.execute(
            "SELECT id FROM assets WHERE canonical_key = ?",
            (ckey,),
        ).fetchone()
        if existing is not None:
            return existing["id"]

        asset_id = str(uuid.uuid4())
        self.db.conn.execute(
            """
            INSERT INTO assets
            (id, env_id, asset_type, name, canonical_key, criticality, owner,
             authorized_bool, trust_tier, schema_version, updated_at)
            VALUES (?, ?, ?, ?, ?, 'unknown', NULL, 0, ?, 1, ?)
            """,
            (
                asset_id,
                env_id,
                asset_type,
                name.strip(),
                ckey,
                TrustTier.DETERMINISTIC_SENSOR.value,
                utc_now_iso(),
            ),
        )
        self.db.conn.commit()
        return asset_id

    def get_by_canonical(self, env_id: str, asset_type: str, name: str) -> dict[str, Any] | None:
        ckey = _canonical_key(env_id, asset_type, name)
        row = self.db.conn.execute(
            "SELECT * FROM assets WHERE canonical_key = ?",
            (ckey,),
        ).fetchone()
        return dict(row) if row is not None else None

    def is_authorized(self, asset_id: str) -> bool:
        row = self.db.conn.execute(
            "SELECT authorized_bool FROM assets WHERE id = ?",
            (asset_id,),
        ).fetchone()
        return bool(row and row["authorized_bool"] == 1)
