"""Tests for the `python -m sentinel_edr replay` CLI command (T20)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

EDR_ROOT = Path(__file__).resolve().parents[1]
SAMPLE = EDR_ROOT.parent / "eval" / "edr" / "samples" / "claude-taint-sample.ndjson"


def _run_replay(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "sentinel_edr", "replay", *args],
        cwd=EDR_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _decode_json_stream(text: str) -> list[dict]:
    decoder = json.JSONDecoder()
    objs: list[dict] = []
    idx = 0
    length = len(text)
    while idx < length:
        while idx < length and text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        obj, end = decoder.raw_decode(text, idx)
        assert isinstance(obj, dict)
        objs.append(obj)
        idx = end
    return objs


def test_replay_cli_prints_summary() -> None:
    assert SAMPLE.exists(), f"missing sample recording {SAMPLE}"
    proc = _run_replay(str(SAMPLE))
    assert proc.returncode == 0, proc.stderr
    lower = proc.stdout.lower()
    assert "event" in lower
    assert "root" in lower
    assert "payload" in lower
    assert "97" in proc.stdout


def test_replay_cli_json() -> None:
    assert SAMPLE.exists(), f"missing sample recording {SAMPLE}"
    proc = _run_replay(str(SAMPLE), "--json")
    assert proc.returncode == 0, proc.stderr
    objs = _decode_json_stream(proc.stdout)
    assert len(objs) == 1
    assert "event" in json.dumps(objs[0]).lower()

    proc_two = _run_replay(str(SAMPLE), str(SAMPLE), "--json")
    assert proc_two.returncode == 0, proc_two.stderr
    assert len(_decode_json_stream(proc_two.stdout)) == 2


def test_replay_cli_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "missing-recording.ndjson"
    proc = _run_replay(str(missing))
    assert proc.returncode == 2
    combined = proc.stderr + proc.stdout
    assert missing.name in combined


# --- T39b: the thaw command (E106, E131) -------------------------------------------------------


def test_thaw_command_reads_state_file(tmp_path: Path) -> None:
    import os
    import signal

    from sentinel_edr.__main__ import thaw
    from sentinel_edr.response import read_stat

    # Two real, live processes (this one and its parent) so the start-time check passes.
    pids = [os.getpid(), os.getppid()]
    entries = []
    for pid in pids:
        stat = read_stat(pid)
        assert stat is not None
        entries.append([pid, stat[1]])
    (tmp_path / "frozen.json").write_text(json.dumps(entries), encoding="utf-8")

    sent: list[tuple[int, int]] = []
    thaw(tmp_path, send_signal=lambda pid, sig: sent.append((pid, sig)))

    assert sorted(sent) == sorted((pid, signal.SIGCONT) for pid in pids)
