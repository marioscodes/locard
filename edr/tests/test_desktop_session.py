"""T53: tests for the desktop recording kit (dev/record/desktop-session.sh).

The script wraps dev/vm/tracee.sh. Every test uses --dry-run and a temporary REC_DIR, so
nothing here starts Docker or Tracee. Why subprocess: the kit is a shell script, and the
only public interface a teammate sees is its command line and its output.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "dev" / "record" / "desktop-session.sh"


def run(args: list[str], rec_dir: Path, stdin: str = "") -> subprocess.CompletedProcess[str]:
    assert SCRIPT.is_file(), f"{SCRIPT} does not exist yet"  # else refusals pass by exit code 127
    env = {**os.environ, "REC_DIR": str(rec_dir)}
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        input=stdin, capture_output=True, text=True, env=env, timeout=30,
    )


def extract_json_object(text: str) -> dict:
    """The dry run prints META_EXTRA=... somewhere; take the first '{' to the last '}' of that line."""
    for line in text.splitlines():
        if "META_EXTRA" in line and "{" in line:
            return json.loads(line[line.index("{"): line.rindex("}") + 1])
    pytest.fail(f"no META_EXTRA JSON in output:\n{text}")


def test_meta_extra_is_valid_json(tmp_path: Path) -> None:
    r = run(["start", "--dry-run", "--yes", "--who", "ana", "--apps", "vscode,firefox"], tmp_path)
    assert r.returncode == 0, r.stderr
    assert "tracee.sh" in r.stdout and "record" in r.stdout
    meta = extract_json_object(r.stdout)
    assert meta["class"] == "benign"
    assert meta["family"] == "desktop"
    assert meta["driver"] == "human"
    assert meta["apps"] == ["vscode", "firefox"]
    assert meta["recorded_by"] == "ana"


def test_name_is_safe(tmp_path: Path) -> None:
    r = run(["start", "--dry-run", "--yes", "--who", "Ana Maria/../x", "--apps", "vscode"], tmp_path)
    assert r.returncode != 0
    assert "META_EXTRA" not in r.stdout
    assert list(tmp_path.iterdir()) == []


def test_start_requires_consent(tmp_path: Path) -> None:
    r = run(["start", "--dry-run", "--who", "ana", "--apps", "vscode"], tmp_path, stdin="n\n")
    assert r.returncode != 0
    assert "tracee.sh record" not in r.stdout
    assert list(tmp_path.iterdir()) == []


def test_pack_dry_run(tmp_path: Path) -> None:
    name = "desktop-ana-2026-11-17"
    (tmp_path / f"{name}.ndjson").write_text('{"eventName": "execve"}\n')
    (tmp_path / f"{name}.meta.json").write_text('{"name": "%s"}\n' % name)
    r = run(["pack", "--dry-run"], tmp_path)
    assert r.returncode == 0, r.stderr
    assert f"{name}.tar." in r.stdout
    assert f"{name}.ndjson" in r.stdout
    assert f"{name}.meta.json" in r.stdout
    assert "send this file to Marios directly (not git, not a shared drive)" in r.stdout


# --- T53 extension: agent session (E142) ---

START = ["start", "--dry-run", "--yes", "--who", "ana", "--apps", "vscode"]


def test_agent_flag_sets_agent_class(tmp_path: Path) -> None:
    r = run([*START, "--agent", "cursor"], tmp_path)
    assert r.returncode == 0, r.stderr
    meta = extract_json_object(r.stdout)
    assert meta["class"] == "agent"
    assert meta["ai_agent"] == "cursor"
    assert meta["driver"] == "human"
    assert "-agent-" in r.stdout.split("tracee.sh record", 1)[1]


def test_no_agent_flag_stays_benign(tmp_path: Path) -> None:
    r = run(START, tmp_path)
    assert r.returncode == 0, r.stderr
    meta = extract_json_object(r.stdout)
    assert meta["class"] == "benign"
    assert meta["ai_agent"] == "none"
    assert "-agent-" not in r.stdout.split("tracee.sh record", 1)[1]


def test_agent_name_is_safe(tmp_path: Path) -> None:
    r = run([*START, "--agent", "Cursor IDE/.."], tmp_path)
    assert r.returncode != 0
    assert "META_EXTRA" not in r.stdout
    assert list(tmp_path.iterdir()) == []


def test_notes_are_json_safe(tmp_path: Path) -> None:
    notes = 'fixed "auth" bug, 2 files'
    r = run([*START, "--notes", notes], tmp_path)
    assert r.returncode == 0, r.stderr
    assert extract_json_object(r.stdout)["notes"] == notes


def test_pack_dry_run_agent_name(tmp_path: Path) -> None:
    name = "desktop-ana-agent-2026-11-17-1830"
    (tmp_path / f"{name}.ndjson").write_text('{"eventName": "execve"}\n')
    (tmp_path / f"{name}.meta.json").write_text('{"name": "%s"}\n' % name)
    r = run(["pack", "--dry-run"], tmp_path)
    assert r.returncode == 0, r.stderr
    assert f"{name}.tar." in r.stdout
    assert f"{name}.ndjson" in r.stdout
    assert f"{name}.meta.json" in r.stdout
