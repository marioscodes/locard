"""Tests for locard.settings (T22 card in docs/TASKS.md)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest


def _load_settings(*args: Any, **kwargs: Any) -> Any:
    from locard.settings import load_settings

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
    env = {"LOCARD_SERVER_URL": "http://from-env:8080"}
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


# --- L2: the live TUI socket option (planning/L2-tui-socket.md, test 1) ---


def test_tui_socket_defaults_to_none() -> None:
    assert _load_settings([], {}, None).tui_socket is None


def test_tui_socket_cli_flag_is_a_path() -> None:
    settings = _load_settings(["--tui-socket", "/run/user/1000/locard.sock"], {}, None)

    assert settings.tui_socket == Path("/run/user/1000/locard.sock")


def test_tui_socket_from_environment() -> None:
    settings = _load_settings([], {"LOCARD_TUI_SOCKET": "/tmp/from-env.sock"}, None)

    assert settings.tui_socket == Path("/tmp/from-env.sock")


def test_tui_socket_from_config_file(tmp_path: Path) -> None:
    cfg = tmp_path / "sensor.toml"
    cfg.write_text('tui_socket = "/tmp/from-file.sock"\n', encoding="utf-8")

    assert _load_settings([], {}, cfg).tui_socket == Path("/tmp/from-file.sock")


def test_tui_socket_precedence_cli_then_env_then_file(tmp_path: Path) -> None:
    cfg = tmp_path / "sensor.toml"
    cfg.write_text('tui_socket = "/tmp/from-file.sock"\n', encoding="utf-8")
    env = {"LOCARD_TUI_SOCKET": "/tmp/from-env.sock"}
    argv = ["--tui-socket", "/tmp/from-cli.sock"]

    assert _load_settings(argv, env, cfg).tui_socket == Path("/tmp/from-cli.sock")
    assert _load_settings([], env, cfg).tui_socket == Path("/tmp/from-env.sock")
    assert _load_settings([], {}, cfg).tui_socket == Path("/tmp/from-file.sock")
