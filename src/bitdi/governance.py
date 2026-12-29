"""M14: Governance Controller — fail-closed L1/L2/L3 policy engine, approvals, kill switch, audit chain."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any
import uuid

from bitdi.db import BitdiDB
from bitdi.models import AutonomyLevel, canonical_json, utc_now_iso

GENESIS_HASH = "0" * 64
REQUIRED_POLICY_KEYS = ("L1_allowed", "L2_allowed", "L3_allowed")


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    level: AutonomyLevel
    reason: str
    requires_approval: bool = False


def _audit_hash(prev_hash: str, body: dict[str, Any]) -> str:
    h = hashlib.sha256()
    h.update(prev_hash.encode("ascii"))
    h.update(canonical_json(body))
    return h.hexdigest()


class GovernanceController:
    """Non-bypassable fail-closed policy authority for BIT-DI."""

    def __init__(self, db: BitdiDB, policy: dict[str, Any] | None) -> None:
        self.db = db
        self._policy = policy

    def _valid_policy(self) -> bool:
        if not isinstance(self._policy, dict):
            return False
        for key in REQUIRED_POLICY_KEYS:
            val = self._policy.get(key)
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                return False
        return True

    def _append_audit(
        self,
        actor: str,
        action: str,
        level: AutonomyLevel,
        decision: str,
        reason: str,
    ) -> None:
        prev_row = self.db.conn.execute(
            "SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = prev_row["hash"] if prev_row else GENESIS_HASH
        ts = utc_now_iso()
        body = {
            "ts_utc": ts,
            "actor": actor,
            "action": action,
            "level": level.value,
            "decision": decision,
            "reason": reason,
        }
        entry_hash = _audit_hash(prev_hash, body)
        self.db.conn.execute(
            """
            INSERT INTO audit_log (ts_utc, actor, action, level, decision, reason, prev_hash, hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, actor, action, level.value, decision, reason, prev_hash, entry_hash),
        )
        self.db.conn.commit()

    def set_kill_switch(self, active: bool, reason: str, actor: str) -> None:
        self.db.conn.execute(
            """
            INSERT INTO kill_switch (id, active, reason, updated_by, updated_at)
            VALUES (1, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                active = excluded.active,
                reason = excluded.reason,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at
            """,
            (1 if active else 0, reason, actor, utc_now_iso()),
        )
        self.db.conn.commit()
        self._append_audit(actor, "set_kill_switch", AutonomyLevel.L3, "allow", f"active={active}:{reason}")

    def is_kill_switch_active(self) -> bool:
        row = self.db.conn.execute("SELECT active FROM kill_switch WHERE id = 1").fetchone()
        return bool(row and row["active"] == 1)

    def create_approval(self, action_digest: str, approver: str, ttl_seconds: int = 300) -> str:
        if not action_digest or not approver or ttl_seconds <= 0:
            raise ValueError("Invalid approval parameters")
        aid = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=ttl_seconds)
        self.db.conn.execute(
            """
            INSERT INTO approvals (id, action_digest, approver, created_at, expires_at, used)
            VALUES (?, ?, ?, ?, ?, 0)
            """,
            (aid, action_digest, approver, now.isoformat(), expires.isoformat()),
        )
        self.db.conn.commit()
        return aid

    def evaluate_action(
        self,
        actor: str,
        action: str,
        level: AutonomyLevel,
        approval_id: str | None = None,
        action_digest: str | None = None,
    ) -> PolicyDecision:
        if not self._valid_policy():
            dec = PolicyDecision(False, level, "invalid_policy_fail_closed")
            self._append_audit(actor, action, level, "deny", dec.reason)
            return dec

        if level in (AutonomyLevel.L2, AutonomyLevel.L3) and self.is_kill_switch_active():
            dec = PolicyDecision(False, level, "kill_switch_active")
            self._append_audit(actor, action, level, "deny", dec.reason)
            return dec

        allowed_list = set(self._policy[f"{level.value}_allowed"])  # type: ignore[index]
        if action not in allowed_list:
            dec = PolicyDecision(False, level, f"action_not_allowlisted:{level.value}")
            self._append_audit(actor, action, level, "deny", dec.reason)
            return dec

        if level == AutonomyLevel.L3:
            if not approval_id or not action_digest:
                dec = PolicyDecision(False, level, "approval_required", requires_approval=True)
                self._append_audit(actor, action, level, "deny", dec.reason)
                return dec
            row = self.db.conn.execute(
                "SELECT * FROM approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                dec = PolicyDecision(False, level, "approval_not_found", requires_approval=True)
                self._append_audit(actor, action, level, "deny", dec.reason)
                return dec
            if row["used"] == 1:
                dec = PolicyDecision(False, level, "approval_already_used", requires_approval=True)
                self._append_audit(actor, action, level, "deny", dec.reason)
                return dec
            if row["action_digest"] != action_digest:
                dec = PolicyDecision(False, level, "approval_digest_mismatch", requires_approval=True)
                self._append_audit(actor, action, level, "deny", dec.reason)
                return dec
            if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
                dec = PolicyDecision(False, level, "approval_expired", requires_approval=True)
                self._append_audit(actor, action, level, "deny", dec.reason)
                return dec
            self.db.conn.execute("UPDATE approvals SET used = 1 WHERE id = ?", (approval_id,))
            self.db.conn.commit()

        dec = PolicyDecision(True, level, "policy_allowed")
        self._append_audit(actor, action, level, "allow", dec.reason)
        return dec

    def verify_audit_chain(self) -> bool:
        rows = self.db.conn.execute("SELECT * FROM audit_log ORDER BY seq ASC").fetchall()
        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return False
            body = {
                "ts_utc": row["ts_utc"],
                "actor": row["actor"],
                "action": row["action"],
                "level": row["level"],
                "decision": row["decision"],
                "reason": row["reason"],
            }
            if _audit_hash(row["prev_hash"], body) != row["hash"]:
                return False
            expected_prev = row["hash"]
        return True
