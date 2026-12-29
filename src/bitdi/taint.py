"""CaMeL-inspired taint tracking and capability enforcement for BIT-DI.

Guarantees deterministically that untrusted data (logs, external feeds, LLM outputs)
cannot choose privileged L2/L3 control parameters even if text-based prompt-injection
filters are bypassed.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any

from bitdi.models import AutonomyLevel, TrustTier

_UNTRUSTED_TIERS = frozenset({TrustTier.EXTERNAL_FEED, TrustTier.AI_GENERATED})


@dataclass(frozen=True)
class TaintedValue:
    value: Any
    origin: str
    trust_tier: TrustTier
    tainted: bool
    value_sha256: str


@dataclass(frozen=True)
class CapabilityDecision:
    allowed: bool
    reason: str
    blocked_params: list[str]


def wrap_value(value: Any, origin: str, trust_tier: TrustTier, tainted: bool | None = None) -> TaintedValue:
    """Wrap any value with provenance and taint bit. Unknown/external/AI tiers default tainted=True."""
    digest = hashlib.sha256(str(value).encode("utf-8")).hexdigest()
    is_tainted = (trust_tier in _UNTRUSTED_TIERS) if tainted is None else bool(tainted)
    return TaintedValue(
        value=value,
        origin=origin,
        trust_tier=trust_tier,
        tainted=is_tainted,
        value_sha256=digest,
    )


def enforce_capability(
    level: AutonomyLevel,
    params: dict[str, TaintedValue],
    sensitive_keys: frozenset[str] | None = None,
) -> CapabilityDecision:
    """Block L2/L3 actions if any control parameter (or sensitive key) is tainted.

    L1 read-only actions may inspect tainted values (e.g., query a log string),
    but L2/L3 defensive actions cannot take targets or parameters derived from
    untrusted/tainted inputs without independent operator-signed provenance.
    """
    if level == AutonomyLevel.L1:
        return CapabilityDecision(True, "l1_read_only_taint_permitted", [])

    blocked: list[str] = []
    for key, tv in params.items():
        if not isinstance(tv, TaintedValue):
            # Fail-closed: unwrapped raw parameters are treated as tainted for L2/L3
            blocked.append(key)
            continue
        check_key = (sensitive_keys is None) or (key in sensitive_keys)
        if check_key and (tv.tainted or tv.trust_tier in _UNTRUSTED_TIERS):
            blocked.append(key)

    if blocked:
        return CapabilityDecision(
            False,
            f"tainted_control_parameter_blocked:{','.join(sorted(blocked))}",
            sorted(blocked),
        )
    return CapabilityDecision(True, "all_control_parameters_trusted", [])
