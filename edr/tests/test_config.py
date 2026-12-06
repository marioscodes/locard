"""Lookup order of locard.config.config_path (P1)."""

from __future__ import annotations

from pathlib import Path

import pytest

from locard import config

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


def test_config_dir_overrides_env_and_default(monkeypatch, tmp_path):
    env_dir = tmp_path / "env"
    env_dir.mkdir()
    (env_dir / "response.toml").write_text("", encoding="utf-8")
    explicit_dir = tmp_path / "explicit"
    explicit_dir.mkdir()
    target = explicit_dir / "response.toml"
    target.write_text("", encoding="utf-8")
    monkeypatch.setenv(config.ENV_VAR, str(env_dir))
    assert config.config_path("response.toml", explicit_dir) == target


def test_config_dir_missing_file_raises(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(FileNotFoundError) as excinfo:
        config.config_path("response.toml", empty)
    assert str(empty) in str(excinfo.value)


def test_read_sourced_table_validates_source_and_value(tmp_path):
    cfg = tmp_path / "x.toml"
    assert config.read_sourced_table({"a": {"source": "E1", "value": True}}, cfg, "a") == {
        "source": "E1",
        "value": True,
    }
    with pytest.raises(ValueError, match="missing \\[a\\] table"):
        config.read_sourced_table({}, cfg, "a")
    with pytest.raises(ValueError, match="missing a non-empty 'source'"):
        config.read_sourced_table({"a": {"source": "  ", "value": 1}}, cfg, "a")
    with pytest.raises(ValueError, match="missing 'value'"):
        config.read_sourced_table({"a": {"source": "E1"}}, cfg, "a")


def test_read_sourced_number_preserves_int_and_rejects_bool_and_non_finite(tmp_path):
    cfg = tmp_path / "x.toml"
    int_val = config.read_sourced_number({"n": {"source": "E1", "value": 3}}, cfg, "n")
    assert int_val == 3 and type(int_val) is int
    float_val = config.read_sourced_number({"n": {"source": "E1", "value": 1.5}}, cfg, "n")
    assert float_val == 1.5 and type(float_val) is float
    with pytest.raises(ValueError, match="must be a number"):
        config.read_sourced_number({"n": {"source": "E1", "value": True}}, cfg, "n")
    with pytest.raises(ValueError, match="must be finite"):
        config.read_sourced_number({"n": {"source": "E1", "value": float("nan")}}, cfg, "n")


