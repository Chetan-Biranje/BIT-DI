"""M9: Risk Intelligence — deterministic, auditable risk scoring formula."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import uuid

from bitdi.db import BitdiDB
from bitdi.models import canonical_json, utc_now_iso

FORMULA_VERSION = "m9-v1.0"

_SEVERITY_WEIGHTS: dict[str, float] = {
    "low": 20.0,
    "medium": 45.0,
    "high": 70.0,
    "critical": 90.0,
}

_CRITICALITY_MULTIPLIERS: dict[str, float] = {
    "unknown": 0.9,
    "low": 0.7,
    "medium": 1.0,
    "high": 1.2,
    "critical": 1.4,
}


@dataclass(frozen=True)
class RiskScore:
    score: float
    band: str  # low | medium | high | critical
    factors: dict[str, Any]
    formula_version: str = FORMULA_VERSION


def _band_for_score(score: float) -> str:
    if score >= 80.0:
        return "critical"
    if score >= 60.0:
        return "high"
    if score >= 35.0:
        return "medium"
    return "low"


def compute_risk_score(
    severity_hint: str,
    asset_criticality: str,
    confidence: float,
    has_injection_flag: bool = False,
) -> RiskScore:
    """Compute a deterministic risk score in [0, 100], monotonic in severity, criticality, and confidence."""
    sev_key = severity_hint.strip().lower()
    crit_key = asset_criticality.strip().lower()
    base = _SEVERITY_WEIGHTS.get(sev_key, _SEVERITY_WEIGHTS["medium"])
    mult = _CRITICALITY_MULTIPLIERS.get(crit_key, _CRITICALITY_MULTIPLIERS["unknown"])
    conf = max(0.0, min(1.0, float(confidence)))

    raw_score = base * mult * (0.5 + 0.5 * conf)
    injection_bonus = 12.0 if has_injection_flag else 0.0
    score = round(max(0.0, min(100.0, raw_score + injection_bonus)), 2)

    factors = {
        "severity_hint": sev_key,
        "severity_base": base,
        "asset_criticality": crit_key,
        "criticality_multiplier": mult,
        "confidence": conf,
        "injection_bonus": injection_bonus,
    }
    return RiskScore(score=score, band=_band_for_score(score), factors=factors)


def store_risk_score(db: BitdiDB, target_node_id: str, risk: RiskScore) -> str:
    """Persist an auditable risk score snapshot into risk_scores."""
    rid = str(uuid.uuid4())
    db.conn.execute(
        """
        INSERT INTO risk_scores (id, target_node_id, score, band, factors_json, formula_version, ts_utc)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            rid,
            target_node_id,
            risk.score,
            risk.band,
            canonical_json(risk.factors).decode("utf-8"),
            risk.formula_version,
            utc_now_iso(),
        ),
    )
    db.conn.commit()
    return rid
