"""M5: Threat Detection Engine — deterministic rule evaluation and alert deduplication."""

from __future__ import annotations

import json
from typing import Any
import uuid

from bitdi.db import BitdiDB
from bitdi.models import utc_now_iso

RULE_SSH_BRUTEFORCE = "BITDI-RULE-001-SSH-BRUTEFORCE"


def detect_ssh_bruteforce(db: BitdiDB, threshold: int = 5) -> list[dict[str, Any]]:
    """Deterministically detect repeated failed SSH logins per (asset_id, src_ip)."""
    rows = db.conn.execute(
        """
        SELECT asset_id, src_ip, COUNT(*) AS cnt, GROUP_CONCAT(evidence_id) AS ev_ids
        FROM auth_events
        WHERE action = 'ssh_login' AND result = 'failure' AND src_ip IS NOT NULL
        GROUP BY asset_id, src_ip
        HAVING COUNT(*) >= ?
        """,
        (threshold,),
    ).fetchall()

    created: list[dict[str, Any]] = []
    for row in rows:
        asset_id = row["asset_id"]
        src_ip = row["src_ip"]
        count = int(row["cnt"])
        evidence_ids = sorted(set(row["ev_ids"].split(","))) if row["ev_ids"] else []
        dedup_key = f"{RULE_SSH_BRUTEFORCE}:{asset_id}:{src_ip}"

        exists = db.conn.execute(
            "SELECT 1 FROM alerts WHERE dedup_key = ?",
            (dedup_key,),
        ).fetchone()
        if exists is not None:
            continue

        alert_id = str(uuid.uuid4())
        confidence = min(0.95, 0.5 + 0.08 * count)
        severity = "high" if count >= threshold * 2 else "medium"
        now = utc_now_iso()
        db.conn.execute(
            """
            INSERT INTO alerts
            (id, rule_id, dedup_key, asset_id, src_ip, confidence, severity_hint,
             evidence_ids_json, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
            """,
            (
                alert_id,
                RULE_SSH_BRUTEFORCE,
                dedup_key,
                asset_id,
                src_ip,
                confidence,
                severity,
                json.dumps(evidence_ids),
                now,
            ),
        )
        created.append(
            {
                "id": alert_id,
                "rule_id": RULE_SSH_BRUTEFORCE,
                "dedup_key": dedup_key,
                "asset_id": asset_id,
                "src_ip": src_ip,
                "confidence": confidence,
                "severity_hint": severity,
                "evidence_ids": evidence_ids,
                "status": "open",
                "created_at": now,
            }
        )
    db.conn.commit()
    return created
