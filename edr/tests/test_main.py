"""P15 / A7-8 / D9: a set-but-wrong config dir is an error (exit 2), not a silent fall back to defaults.

Strict only for ``--config-dir`` and ``LOCARD_CONFIG_DIR``; ``LOCARD_CONFIG`` (the rules directory)
keeps "no sensor.toml = defaults". The loop is stubbed (``runner.run``), so nothing real starts.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

import locard.__main__ as main_mod

BUNDLED_CONFIG = Path(__file__).resolve().parent.parent / "config"


def _config_copy(dest: Path, sensor_toml: str | None) -> Path:
    """Copy the bundled rule files to ``dest`` (so loading rules works); sensor.toml is ``sensor_toml`` or absent."""
    shutil.copytree(BUNDLED_CONFIG, dest)
    (dest / "sensor.toml").unlink()
    if sensor_toml is not None:
        (dest / "sensor.toml").write_text(sensor_toml, encoding="utf-8")
    return dest


@pytest.fixture
def started(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Clean env, a stubbed loop, and the list of ``Settings`` the loop was started with."""
    for var in ("LOCARD_CONFIG_DIR", "LOCARD_CONFIG"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("LOCARD_STATE_DIR", str(tmp_path / "state"))
    runs: list[Any] = []

    def fake_run(settings: Any, *args: Any, **kwargs: Any) -> int:
        runs.append(settings)
        return 0

    monkeypatch.setattr(main_mod.runner, "run", fake_run)
    return runs


def _run(tmp_path: Path, *extra: str) -> int:
    replay = tmp_path / "empty.ndjson"
    replay.write_text("", encoding="utf-8")
    return main_mod.main(["run", "--source", "replay", "--replay", str(replay), "--dry-run", *extra])


def test_missing_config_dir_flag_is_error(
    tmp_path: Path, started: list[Any], capsys: pytest.CaptureFixture[str]
) -> None:
    """P15 item 1: --config-dir to a missing path exits 2, names it, starts nothing."""
    nope = tmp_path / "nope"
    with pytest.raises(SystemExit) as exc:
        _run(tmp_path, "--config-dir", str(nope))
    assert exc.value.code == 2
    assert str(nope) in capsys.readouterr().err
    assert started == []


def test_missing_config_dir_env_is_error(
    tmp_path: Path,
    started: list[Any],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """P15 item 1: LOCARD_CONFIG_DIR to a missing path exits 2, names it, starts nothing."""
    nope = tmp_path / "nope"
    monkeypatch.setenv("LOCARD_CONFIG_DIR", str(nope))
    with pytest.raises(SystemExit) as exc:
        _run(tmp_path)
    assert exc.value.code == 2
    assert str(nope) in capsys.readouterr().err
    assert started == []


def test_locard_config_without_sensor_toml_starts_on_defaults(
    tmp_path: Path, started: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """P15 item 2 (regression guard): LOCARD_CONFIG with rule files but no sensor.toml still runs."""
    rules = _config_copy(tmp_path / "rules", None)
    monkeypatch.setenv("LOCARD_CONFIG", str(rules))
    assert _run(tmp_path) == 0
    assert len(started) == 1
    assert started[0].server_url == "http://server:8080"


@pytest.mark.parametrize("via", ["flag", "env"])
def test_config_dir_without_sensor_toml_is_error(
    tmp_path: Path,
    started: list[Any],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    via: str,
) -> None:
    """P15 item 3: an existing dir with no sensor.toml exits 2 and says sensor.toml not found."""
    empty = tmp_path / "empty"
    empty.mkdir()
    extra: list[str] = []
    if via == "flag":
        extra = ["--config-dir", str(empty)]
    else:
        monkeypatch.setenv("LOCARD_CONFIG_DIR", str(empty))
    with pytest.raises(SystemExit) as exc:
        _run(tmp_path, *extra)
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "sensor.toml" in err and "not found" in err
    assert started == []


def test_config_dir_with_empty_sensor_toml_starts(tmp_path: Path, started: list[Any]) -> None:
    """P15 item 4 (regression guard): a dir with an empty sensor.toml is accepted."""
    cfg = _config_copy(tmp_path / "cfg", "")
    assert _run(tmp_path, "--config-dir", str(cfg)) == 0
    assert len(started) == 1
    assert started[0].config_dir == cfg


def test_config_dir_flag_naming_a_file_is_error(tmp_path: Path, started: list[Any]) -> None:
    """P15 item 5: --config-dir pointing at a regular file exits 2."""
    afile = tmp_path / "afile"
    afile.write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        _run(tmp_path, "--config-dir", str(afile))
    assert exc.value.code == 2
    assert started == []


def test_flag_wins_over_bad_env_dir(
    tmp_path: Path, started: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """P15 item 6: a good --config-dir runs even if LOCARD_CONFIG_DIR is bad (env not consulted)."""
    cfg = _config_copy(tmp_path / "cfg", "")
    monkeypatch.setenv("LOCARD_CONFIG_DIR", str(tmp_path / "nope"))
    assert _run(tmp_path, "--config-dir", str(cfg)) == 0
    assert len(started) == 1
    assert started[0].config_dir == cfg


def test_sensor_toml_config_dir_key_missing_is_error(
    tmp_path: Path,
    started: list[Any],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """P15 item 7: a config_dir key inside sensor.toml naming a missing dir exits 2.

    sensor.toml is found through LOCARD_CONFIG and no flag or LOCARD_CONFIG_DIR is set, so the
    key is the config_dir in force (a flag or env value would override it, E85)."""
    nope = tmp_path / "nope"
    cfg = _config_copy(tmp_path / "cfg", f'config_dir = "{nope}"\n')
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg))
    with pytest.raises(SystemExit) as exc:
        _run(tmp_path)
    assert exc.value.code == 2
    assert str(nope) in capsys.readouterr().err
    assert started == []


@pytest.fixture
def thaw_calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[Path | None]:
    """Replace ``thaw`` so no signal can be sent; records the config dir it was given."""
    calls: list[Path | None] = []

    def fake_thaw(state_dir: Path, *args: Any, config_dir: Path | None = None, **kw: Any) -> list:
        calls.append(config_dir)
        return []

    monkeypatch.setattr(main_mod, "thaw", fake_thaw)
    monkeypatch.delenv("LOCARD_CONFIG_DIR", raising=False)
    return calls


def test_thaw_missing_config_dir_is_error(
    tmp_path: Path, thaw_calls: list[Path | None], capsys: pytest.CaptureFixture[str]
) -> None:
    """P15 item 8: thaw --config-dir to a missing path exits 2 and sends no signal."""
    nope = tmp_path / "nope"
    args = ["thaw", "--state-dir", str(tmp_path), "--config-dir", str(nope)]
    try:
        rc = main_mod.main(args)
    except SystemExit as exc:
        rc = exc.code
    assert rc == 2
    assert str(nope) in capsys.readouterr().err
    assert thaw_calls == []


def test_thaw_config_dir_without_sensor_toml_still_works(
    tmp_path: Path, thaw_calls: list[Path | None]
) -> None:
    """P15 item 8: thaw needs no sensor.toml; an existing dir without one is fine."""
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    assert main_mod.main(["thaw", "--state-dir", str(tmp_path), "--config-dir", str(cfg)]) == 0
    assert thaw_calls == [cfg]


def test_no_variable_uses_bundled_config(tmp_path: Path, started: list[Any]) -> None:
    """P15 item 9: with no config dir set, the bundled sensor.toml and defaults are used."""
    assert _run(tmp_path) == 0
    assert len(started) == 1
    assert started[0].config_dir is None
