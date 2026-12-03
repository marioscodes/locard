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

EDR_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = EDR_ROOT.parent
SAMPLE = REPO_ROOT / "eval" / "edr" / "samples" / "claude-taint-sample.ndjson"


def _pyproject() -> dict:
    return tomllib.loads((EDR_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_console_script_declared():
    scripts = _pyproject()["project"].get("scripts", {})
    assert scripts.get("sentinel-edr") == "sentinel_edr.__main__:main"
    module = importlib.import_module("sentinel_edr.__main__")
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


@pytest.fixture(scope="module")
def wheel_path(tmp_path_factory) -> Path:
    for module in ("setuptools", "wheel"):
        if importlib.util.find_spec(module) is None:
            pytest.skip(f"{module} is not importable: cannot build a wheel without network")
    work = tmp_path_factory.mktemp("wheelbuild")
    # Build from a copy so the build does not leave build/ or *.egg-info in the repo.
    src = work / "edr"
    shutil.copytree(
        EDR_ROOT,
        src,
        ignore=shutil.ignore_patterns(
            "recordings", "__pycache__", "build", "dist", "*.egg-info", ".pytest_cache"
        ),
    )
    out = work / "wheels"
    out.mkdir()
    result = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation",
         "--no-index", "-w", str(out), str(src)],
        capture_output=True, text=True, cwd=work,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    wheels = list(out.glob("*.whl"))
    assert len(wheels) == 1, wheels
    return wheels[0]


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
           if k not in ("SENTINEL_EDR_CONFIG", "PYTHONPATH")}
    result = subprocess.run(
        [str(venv / "bin" / "sentinel-edr"), "replay", str(SAMPLE)],
        capture_output=True, text=True, cwd=tmp_path, env=env,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "taint=1" in result.stdout + result.stderr
