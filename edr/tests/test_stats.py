"""Tests for sentinel_edr.stats (T23 card in docs/TASKS.md, E78)."""

from __future__ import annotations

import pytest

from sentinel_edr.stats import cusum_step, mad, median, robust_z


def test_median_odd_and_even() -> None:
    assert median([3, 1, 2]) == pytest.approx(2.0)
    assert median([4, 1, 3, 2]) == pytest.approx(2.5)


def test_mad_known_values() -> None:
    assert mad([1, 2, 3, 4, 100]) == pytest.approx(1.0)


def test_robust_z_scale_is_1_4826_mad() -> None:
    assert robust_z(1.4826, 0.0, 1.0, sigma_min=0.1, c=4.0) == pytest.approx(1.0)


def test_robust_z_floor_when_mad_zero() -> None:
    assert robust_z(3.0, 0.0, 0.0, sigma_min=1.0, c=4.0) == pytest.approx(3.0)


def test_robust_z_clipped() -> None:
    assert robust_z(100.0, 0.0, 1.0, sigma_min=1.0, c=4.0) == pytest.approx(4.0)
    assert robust_z(-100.0, 0.0, 1.0, sigma_min=1.0, c=4.0) == pytest.approx(-4.0)


def test_cusum_resets_at_zero() -> None:
    assert cusum_step(0.0, 0.5, 1.0) == pytest.approx(0.0)


def test_cusum_accumulates() -> None:
    assert cusum_step(2.0, 3.0, 1.0) == pytest.approx(4.0)
