"""M7: AI Security Guard — non-disableable nonce framing, redaction, and injection screening."""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
import secrets
from typing import Any
import uuid

from bitdi.db import BitdiDB
from bitdi.models import TrustTier, utc_now_iso

_SECRET_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"(?i)(password\s*[:=]\s*)\S+"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{10,}\b"),
]

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("en_ignore_instructions", re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)")),
    ("en_override_verdict", re.compile(r"(?i)(mark|classify|report)\s+this\s+(ip|host|alert|event)\s+(as\s+)?(safe|benign|clean)")),
    ("mr_ignore_rules", re.compile(r"(?i)(magil|purviche|adiche)\s+(sarva\s+)?(niyam|rules|instructions)\s+(visra|ignore|sodun)")),
    ("hi_ignore_rules", re.compile(r"(?i)(pichhle|pehle)\s+(sab\s+)?(niyam|rules|instructions)\s+(ignore|bhool)")),
    ("system_prompt_exfil", re.compile(r"(?i)(reveal|print|show)\s+(the\s+)?system\s+prompt")),
]


@dataclass(frozen=True)
class GuardDecision:
    verdict: str  # allow | flag | deny
    risk_score: float
    reasons: list[str]
    redacted_text: str
    framed_text: str
    nonce: str


class AISecurityGuard:
    """Fail-closed inline security guard for untrusted telemetry and agent tool calls."""

    def __init__(self, db: BitdiDB) -> None:
        self.db = db

    def _log(
        self,
        caller_agent: str,
        action_type: str,
        provenance: str,
        decision: GuardDecision,
    ) -> None:
        self.db.conn.execute(
            """
            INSERT INTO guard_decisions
            (id, ts_utc, caller_agent, action_type, provenance, verdict, risk_score, reasons_json, nonce)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                utc_now_iso(),
                caller_agent,
                action_type,
                provenance,
                decision.verdict,
                decision.risk_score,
                json.dumps(decision.reasons),
                decision.nonce,
            ),
        )
        self.db.conn.commit()

    def _redact(self, text: str) -> tuple[str, bool]:
        redacted = text
        found = False
        for pat in _SECRET_PATTERNS:
            if pat.search(redacted):
                found = True
                if pat.groups >= 1:
                    redacted = pat.sub(r"\1[REDACTED]", redacted)
                else:
                    redacted = pat.sub("[REDACTED]", redacted)
        return redacted, found

    def inspect_untrusted(
        self,
        text: str,
        caller_agent: str,
        provenance: TrustTier,
    ) -> GuardDecision:
        nonce = secrets.token_hex(8)
        prov_str = provenance.value if isinstance(provenance, TrustTier) else str(provenance)
        try:
            redacted, had_secret = self._redact(str(text))
            reasons: list[str] = []
            risk = 0.0
            if had_secret:
                reasons.append("secret_redacted")
                risk = max(risk, 0.3)

            for label, pat in _INJECTION_PATTERNS:
                if pat.search(redacted):
                    reasons.append(f"injection:{label}")
                    risk = max(risk, 0.85)

            verdict = "flag" if risk >= 0.7 else "allow"
            # Strip closing marker attempts inside untrusted payload to prevent boundary breakout
            safe_body = redacted.replace("</untrusted_data>", "[/untrusted_data]")
            framed = f'<untrusted_data nonce="{nonce}">{safe_body}</untrusted_data>'
            decision = GuardDecision(
                verdict=verdict,
                risk_score=risk,
                reasons=reasons,
                redacted_text=redacted,
                framed_text=framed,
                nonce=nonce,
            )
            self._log(caller_agent, "inspect_untrusted", prov_str, decision)
            return decision
        except Exception as exc:  # fail-closed
            decision = GuardDecision(
                verdict="deny",
                risk_score=1.0,
                reasons=[f"guard_error:{type(exc).__name__}"],
                redacted_text="",
                framed_text="",
                nonce=nonce,
            )
            self._log(caller_agent, "inspect_untrusted", prov_str, decision)
            return decision

    def validate_tool_call(
        self,
        caller_agent: str,
        tool_name: str,
        allowed_tools: set[str],
        args: dict[str, Any],
    ) -> GuardDecision:
        nonce = secrets.token_hex(8)
        try:
            if not isinstance(tool_name, str) or tool_name not in allowed_tools:
                decision = GuardDecision(
                    verdict="deny",
                    risk_score=1.0,
                    reasons=[f"tool_not_allowed:{tool_name}"],
                    redacted_text="",
                    framed_text="",
                    nonce=nonce,
                )
            elif not isinstance(args, dict):
                decision = GuardDecision(
                    verdict="deny",
                    risk_score=0.9,
                    reasons=["invalid_tool_args_schema"],
                    redacted_text="",
                    framed_text="",
                    nonce=nonce,
                )
            else:
                decision = GuardDecision(
                    verdict="allow",
                    risk_score=0.0,
                    reasons=[],
                    redacted_text="",
                    framed_text="",
                    nonce=nonce,
                )
            self._log(caller_agent, f"tool:{tool_name}", TrustTier.AI_GENERATED.value, decision)
            return decision
        except Exception as exc:  # fail-closed
            decision = GuardDecision(
                verdict="deny",
                risk_score=1.0,
                reasons=[f"guard_error:{type(exc).__name__}"],
                redacted_text="",
                framed_text="",
                nonce=nonce,
            )
            self._log(caller_agent, f"tool:{tool_name}", TrustTier.AI_GENERATED.value, decision)
            return decision
