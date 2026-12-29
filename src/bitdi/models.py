"""Shared enums, timestamps, and canonical serialization helpers for BIT-DI."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import json
from typing import Any


class TrustTier(str, Enum):
    OPERATOR_SIGNED = "operator_signed"
    DETERMINISTIC_SENSOR = "deterministic_sensor"
    EXTERNAL_FEED = "external_feed"
    AI_GENERATED = "ai_generated"


class AutonomyLevel(str, Enum):
    L1 = "L1"  # Read-only monitoring, detection, investigation, evidence
    L2 = "L2"  # Bounded, allowlisted, reversible defensive controls
    L3 = "L3"  # Human approval required (isolation, account/config/recovery)


def canonical_json(obj: Any) -> bytes:
    """Return deterministic UTF-8 canonical JSON bytes for hashing/signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()
