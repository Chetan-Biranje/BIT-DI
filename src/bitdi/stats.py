"""Pure-Python statistical evaluation helpers for BIT-DI experiments (no third-party deps)."""

from __future__ import annotations

import math


def wilson_95_ci(successes: int, total: int) -> tuple[float, float]:
    """Return 95% Wilson score confidence interval (low, high) for a binomial proportion."""
    if total <= 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4))


def mcnemar_chi2_p(b: int, c: int) -> dict[str, float]:
    """Continuity-corrected McNemar test on discordant pairs (b, c).

    b = baseline wrong & system right; c = baseline right & system wrong.
    Uses 1-df chi-squared survival function via erfc(sqrt(chi2 / 2)).
    """
    n_disc = b + c
    if n_disc == 0:
        return {"b": float(b), "c": float(c), "chi2": 0.0, "p_value": 1.0}
    chi2 = ((abs(b - c) - 1.0) ** 2) / n_disc if abs(b - c) >= 1 else 0.0
    p_value = math.erfc(math.sqrt(chi2 / 2.0))
    return {"b": float(b), "c": float(c), "chi2": round(chi2, 4), "p_value": round(p_value, 6)}


def brier_score(probs: list[float], labels: list[int]) -> float:
    """Compute Brier score (mean squared probability error; lower is better)."""
    if len(probs) != len(labels) or not probs:
        raise ValueError("probs and labels must be non-empty and equal length")
    return round(sum((p - y) ** 2 for p, y in zip(probs, labels)) / len(probs), 6)


def expected_calibration_error(probs: list[float], labels: list[int], bins: int = 5) -> float:
    """Compute Expected Calibration Error (ECE) over equal-width probability bins."""
    if len(probs) != len(labels) or not probs or bins <= 0:
        raise ValueError("Invalid inputs for ECE")
    n = len(probs)
    ece = 0.0
    for i in range(bins):
        lo = i / bins
        hi = (i + 1) / bins
        idxs = [j for j, p in enumerate(probs) if (lo <= p < hi) or (i == bins - 1 and p == hi)]
        if not idxs:
            continue
        avg_conf = sum(probs[j] for j in idxs) / len(idxs)
        avg_acc = sum(labels[j] for j in idxs) / len(idxs)
        ece += (len(idxs) / n) * abs(avg_conf - avg_acc)
    return round(ece, 6)
