"""Lookup order of sentinel_edr.config.config_path (P1)."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel_edr import config

EDR_ROOT = Path(__file__).resolve().parents[1]


def test_source_tree_config_preferred(monkeypatch):
    monkeypatch.delenv(config.ENV_VAR, raising=False)
    assert config.config_path("fusion.toml").resolve() == (EDR_ROOT / "config" / "fusion.toml").resolve()


def test_env_var_is_the_only_place_when_set(monkeypatch, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv(config.ENV_VAR, str(empty))
    with pytest.raises(FileNotFoundError) as excinfo:
        config.config_path("fusion.toml")
    assert str(empty) in str(excinfo.value)

