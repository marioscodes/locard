"""Tests for sentinel_edr.settings (T22 card in docs/TASKS.md)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest


def _load_settings(*args: Any, **kwargs: Any) -> Any:
    from sentinel_edr.settings import load_settings

    return load_settings(*args, **kwargs)


def test_settings_defaults() -> None:
    settings = _load_settings([], {}, None)

    assert settings.server_url == "http://server:8080"
    assert settings.reorder_ms == 100
    assert settings.http_timeout_s == 2.0
    assert settings.tick_s == 1.0
    assert settings.heartbeat_s == 30
    assert settings.prune_grace_s == 60
    assert settings.dry_run is False
    assert settings.config_dir is None
    assert settings.input_path is None
    assert isinstance(settings.state_dir, Path)
    assert settings.source in ("tracee", "replay")


def test_settings_precedence(tmp_path: Path) -> None:
    cfg = tmp_path / "sensor.toml"
    cfg.write_text('server_url = "http://from-file:8080"\n', encoding="utf-8")
    env = {"SENTINEL_EDR_SERVER_URL": "http://from-env:8080"}
    argv = ["--server-url", "http://from-cli:8080"]

    assert _load_settings(argv, env, cfg).server_url == "http://from-cli:8080"
    assert _load_settings([], env, cfg).server_url == "http://from-env:8080"
    assert _load_settings([], {}, cfg).server_url == "http://from-file:8080"


def test_settings_rejects_unknown_source(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        _load_settings(["--source", "magic"], {}, None)

    assert exc_info.value.code != 0
    err = capsys.readouterr().err
    assert "tracee" in err
    assert "replay" in err


def test_canary_manifest_defaults_to_state_dir(tmp_path: Path) -> None:
    """T44 / E125: with no override the manifest sits in the state dir (VM behaviour unchanged)."""
    state_dir = tmp_path / "state"
    settings = _load_settings(["--state-dir", str(state_dir)], {}, None)

    assert settings.canary_manifest == state_dir / "canaries.json"
