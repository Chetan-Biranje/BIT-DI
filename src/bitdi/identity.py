"""M4: Identity Intelligence — auth log parsing with pseudonymization and secret redaction."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
import uuid

from bitdi.evidence import EvidenceStore
from bitdi.guard import AISecurityGuard
from bitdi.models import TrustTier, utc_now_iso

_SSH_FAILED_RE = re.compile(
    r"^(?P<ts>\S+)\s+\S+\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
_SSH_ACCEPTED_RE = re.compile(
    r"^(?P<ts>\S+)\s+\S+\s+sshd\[\d+\]:\s+Accepted \S+ for (?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)


def pseudonymize_principal(username: str) -> str:
    return "usr_" + hashlib.sha256(username.encode("utf-8")).hexdigest()[:12]


def parse_auth_line(
    line: str,
    asset_id: str,
    guard: AISecurityGuard,
    evidence: EvidenceStore,
) -> dict[str, Any] | None:
    """Parse one SSH auth line, screen/redact via M7, archive via M10, store in auth_events."""
    decision = guard.inspect_untrusted(line, caller_agent="M4_identity", provenance=TrustTier.DETERMINISTIC_SENSOR)
    safe_line = decision.redacted_text

    m_fail = _SSH_FAILED_RE.search(safe_line)
    m_ok = _SSH_ACCEPTED_RE.search(safe_line)
    if m_fail:
        action, result, m = "ssh_login", "failure", m_fail
    elif m_ok:
        action, result, m = "ssh_login", "success", m_ok
    else:
        return None

    observed_at = m.group("ts")
    principal_hash = pseudonymize_principal(m.group("user"))
    src_ip = m.group("ip")
    risk_flags: list[str] = []
    if decision.verdict == "flag":
        risk_flags.append("injection_flagged")
    if "secret_redacted" in decision.reasons:
        risk_flags.append("secret_redacted")

    ev_rec = evidence.store(
        payload=safe_line.encode("utf-8"),
        source_module="M4",
        collector_id="auth_log_parser",
        observed_at=observed_at,
        trust_tier=TrustTier.DETERMINISTIC_SENSOR,
        metadata={"asset_id": asset_id, "risk_flags": risk_flags, "guard_nonce": decision.nonce},
    )

    event_id = str(uuid.uuid4())
    ingested_at = utc_now_iso()
    guard.db.conn.execute(
        """
        INSERT INTO auth_events
        (id, asset_id, principal_hash, action, result, src_ip, risk_flags_json,
         evidence_id, observed_at, ingested_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_id,
            asset_id,
            principal_hash,
            action,
            result,
            src_ip,
            json.dumps(risk_flags),
            ev_rec["id"],
            observed_at,
            ingested_at,
        ),
    )
    guard.db.conn.commit()
    return {
        "id": event_id,
        "asset_id": asset_id,
        "principal_hash": principal_hash,
        "action": action,
        "result": result,
        "src_ip": src_ip,
        "risk_flags": risk_flags,
        "evidence_id": ev_rec["id"],
        "observed_at": observed_at,
        "ingested_at": ingested_at,
    }
