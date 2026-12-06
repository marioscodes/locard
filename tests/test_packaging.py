"""Packaging tests for P1: pyproject.toml content, and the built and installed wheel."""

from __future__ import annotations

import importlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

from tests._support import EDR_ROOT, REPO_ROOT, SAMPLE, wheel_path  # noqa: F401


def _pyproject() -> dict:
    return tomllib.loads((EDR_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_console_script_declared():
    scripts = _pyproject()["project"].get("scripts", {})
    assert scripts.get("locard") == "locard.__main__:main"
    module = importlib.import_module("locard.__main__")
    assert callable(module.main)


def test_test_extra_declares_referencing():
    test_extra = _pyproject()["project"]["optional-dependencies"]["test"]
    names = [
        req.split(">")[0].split("=")[0].split("<")[0].split("[")[0].strip().lower()
        for req in test_extra
    ]
    assert "referencing" in names


def test_no_unused_extras():
    extras = _pyproject()["project"].get("optional-dependencies", {})
    for extra, reqs in extras.items():
        assert not any("matplotlib" in req.lower() for req in reqs), extra


def test_wheel_contains_default_config(wheel_path):
    with zipfile.ZipFile(wheel_path) as zf:
        members = zf.namelist()
    config_files = [p.relative_to(EDR_ROOT / "config").as_posix()
                    for p in (EDR_ROOT / "config").rglob("*") if p.is_file()]
    assert config_files
    missing = [f for f in config_files if not any(m.endswith("/" + f) for m in members)]
    assert missing == [], f"not in the wheel: {missing}"


def test_installed_wheel_replays_sample(wheel_path, tmp_path):
    for module in ("setuptools", "wheel"):
        if importlib.util.find_spec(module) is None:
            pytest.skip(f"{module} is not importable")
    venv = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    python = venv / "bin" / "python"
    install = subprocess.run(
        [str(python), "-m", "pip", "install", "--no-deps", "--no-index", str(wheel_path)],
        capture_output=True, text=True, cwd=tmp_path,
    )
    assert install.returncode == 0, install.stdout + install.stderr

    env = {k: v for k, v in os.environ.items()
           if k not in ("LOCARD_CONFIG", "PYTHONPATH")}
    result = subprocess.run(
        [str(venv / "bin" / "locard"), "replay", str(SAMPLE)],
        capture_output=True, text=True, cwd=tmp_path, env=env,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "sensitive_files=1" in result.stdout + result.stderr
