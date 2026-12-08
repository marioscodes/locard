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

SCRIPT = Path(__file__).resolve().parents[1] / "dev" / "record" / "desktop-session.sh"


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
    assert "share this file directly with the maintainer (not git, not a shared drive)" in r.stdout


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


# --- T53b: kit fixes from the first field report ---
# Test seam: a fake `docker` first on PATH and a fake tracee.sh (TRACEE_SH) that logs its arguments.
# Nothing here reaches the real docker or tracee.sh.

SIX_TYPES = [
    "sched_process_fork", "sched_process_exec", "sched_process_exit",
    "security_file_open", "security_socket_connect", "net_packet_dns",
]
REC_NAME = "desktop-ana-2026-11-17-1830"


def make_kit(tmp_path: Path, *, docker_info_ok: bool = True, context: str = "default") -> dict[str, str]:
    """Fake docker + fake tracee.sh. Returns the extra environment; tracee calls go to tracee.log."""
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    docker = bindir / "docker"
    docker.write_text(
        "#!/usr/bin/env bash\n"
        'case "$1" in\n'
        f'  info) exit {0 if docker_info_ok else 1} ;;\n'
        f'  context) echo "{context}"; exit 0 ;;\n'
        '  --version) echo "Docker version 0.0 (fake)"; exit 0 ;;\n'
        "esac\nexit 0\n"
    )
    docker.chmod(0o755)
    log = tmp_path / "tracee.log"
    tracee = tmp_path / "fake-tracee.sh"
    tracee.write_text(f'#!/usr/bin/env bash\necho "$@" >> "{log}"\nexit 0\n')
    tracee.chmod(0o755)
    return {"PATH": f"{bindir}:{os.environ['PATH']}", "TRACEE_SH": str(tracee)}


def tracee_calls(tmp_path: Path) -> str:
    log = tmp_path / "tracee.log"
    return log.read_text() if log.exists() else ""


def run_kit(args: list[str], rec_dir: Path, extra_env: dict[str, str], stdin: str = "") -> subprocess.CompletedProcess[str]:
    assert SCRIPT.is_file(), f"{SCRIPT} does not exist yet"
    env = {**os.environ, "REC_DIR": str(rec_dir), **extra_env}
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        input=stdin, capture_output=True, text=True, env=env, timeout=30,
    )


def write_recording(rec_dir: Path, types: list[str], name: str = REC_NAME) -> None:
    lines = "".join(json.dumps({"eventName": t}) + "\n" for t in types for _ in range(2))
    (rec_dir / f"{name}.ndjson").write_text(lines)
    (rec_dir / f"{name}.meta.json").write_text(json.dumps({"name": name}) + "\n")


def test_start_refuses_without_docker_daemon(tmp_path: Path) -> None:
    rec = tmp_path / "rec"
    rec.mkdir()
    env = make_kit(tmp_path, docker_info_ok=False)
    r = run_kit(["start", "--who", "ana", "--apps", "vscode"], rec, env, stdin="yes\n")
    assert r.returncode != 0
    assert "Docker daemon" in r.stderr and "systemctl start docker" in r.stderr
    assert "Type yes to start recording" not in r.stdout + r.stderr  # refused before the consent text
    assert "This records" not in r.stdout
    assert tracee_calls(tmp_path) == ""


def test_check_warns_docker_desktop_context(tmp_path: Path) -> None:
    env = make_kit(tmp_path, context="desktop-linux")
    r = run_kit(["check"], tmp_path, env)
    out = r.stdout + r.stderr
    assert "desktop-linux" in out
    assert "Docker Desktop" in out and "own VM" in out


def test_verify_reports_missing_event_type(tmp_path: Path) -> None:
    rec = tmp_path / "rec"
    rec.mkdir()
    write_recording(rec, [t for t in SIX_TYPES if t != "security_file_open"])
    r = run_kit(["verify"], rec, make_kit(tmp_path))
    assert r.returncode == 3, r.stdout + r.stderr
    for t in SIX_TYPES:
        assert t in r.stdout
    assert "missing: security_file_open" in r.stdout


def test_verify_all_types_present(tmp_path: Path) -> None:
    rec = tmp_path / "rec"
    rec.mkdir()
    write_recording(rec, SIX_TYPES)
    r = run_kit(["verify"], rec, make_kit(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "all six event types present" in r.stdout
    assert "missing:" not in r.stdout


def test_pack_dry_run_shows_verify_result(tmp_path: Path) -> None:
    rec = tmp_path / "rec"
    rec.mkdir()
    write_recording(rec, [t for t in SIX_TYPES if t != "security_file_open"])
    r = run_kit(["pack", "--dry-run"], rec, make_kit(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "missing: security_file_open" in r.stdout
    assert f"{REC_NAME}.tar." in r.stdout
    assert "share this file directly with the maintainer" in r.stdout


def test_stop_dry_run_with_name_does_not_stop(tmp_path: Path) -> None:
    rec = tmp_path / "rec"
    rec.mkdir()
    write_recording(rec, SIX_TYPES)
    env = make_kit(tmp_path)
    r = run_kit(["stop", REC_NAME, "--dry-run"], rec, env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert tracee_calls(tmp_path) == ""
    # the dry-run line names the (fake) tracee.sh, so this also needs the TRACEE_SH override
    assert f"dry run: {env['TRACEE_SH']} stop" in r.stdout
