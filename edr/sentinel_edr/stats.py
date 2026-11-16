"""Pure statistical primitives for the sensor's anomaly detectors (T23, E78).

What: provides stateless functions for median, median absolute deviation (MAD),
clipped robust z-score, and one-sided CUSUM step.

Why it is built this way:
- **Standard library only (E8).** No numpy or scipy dependency in ``sentinel_edr/``.
- **Pure functions.** Keeping statistics stateless makes every step easy to test
  in isolation and easy to explain: baseline ``median`` and ``mad`` are fitted
  offline on non-agent trees (E25, E42) and never updated on the tree being scored.
- **Scale floor for counts (E78).** Non-agent trees usually start 0 processes per
  window, giving MAD = 0; ``sigma_min`` prevents division by zero without adding
  an arbitrary smoothing magic number (``sigma_min = 1`` process for counts).
"""

from __future__ import annotations

from collections.abc import Sequence

# Standard normal consistency factor 1 / Phi^-1(3/4) ~= 1.4826 so 1.4826 * MAD
# estimates sigma on Gaussian data (Rousseeuw & Croux; docs/RATIONALE.md).
MAD_TO_SIGMA = 1.4826


def median(xs: Sequence[float]) -> float:
    """Return the sample median of a non-empty sequence."""
    if not xs:
        raise ValueError("median requires at least one value")
    ordered = sorted(xs)
    n = len(ordered)
    mid = n // 2
    if n % 2 == 1:
        return float(ordered[mid])
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def mad(xs: Sequence[float]) -> float:
    """Return the unscaled median absolute deviation ``median(|x - median(xs)|)``."""
    center = median(xs)
    return median([abs(x - center) for x in xs])


def robust_z(
    x: float,
    median: float,
    mad: float,
    *,
    sigma_min: float,
    c: float,
) -> float:
    """Return clipped robust z-score ``clip((x - median) / max(1.4826 * mad, sigma_min), -c, c)``."""
    if sigma_min <= 0.0:
        raise ValueError(f"sigma_min must be > 0, got {sigma_min}")
    if c < 0.0:
        raise ValueError(f"c must be >= 0, got {c}")
    scale = max(MAD_TO_SIGMA * mad, sigma_min)
    raw = (x - median) / scale
    if raw > c:
        return float(c)
    if raw < -c:
        return float(-c)
    return float(raw)


def cusum_step(s: float, z: float, k: float) -> float:
    """Advance one-sided upper CUSUM statistic ``max(0, s + z - k)``."""
    return max(0.0, s + z - k)
