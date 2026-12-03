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


def test_packaged_config_used_outside_source_tree(monkeypatch, tmp_path):
    monkeypatch.delenv(config.ENV_VAR, raising=False)
    # Assumed name: config.DEFAULT_DIR is the source-tree location (edr/config/).
    monkeypatch.setattr(config, "DEFAULT_DIR", tmp_path / "does-not-exist")
    path = config.config_path("fusion.toml")
    assert path.is_file()
    assert path.read_bytes() == (EDR_ROOT / "config" / "fusion.toml").read_bytes()
