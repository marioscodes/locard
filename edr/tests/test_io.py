"""Tests for atomic file writing helper (locard._io)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from locard._io import write_atomic


def test_write_atomic_creates_parents_sets_mode_and_replaces(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "state.json"
    write_atomic(target, b'{"v": 1}\n', mode=0o600)
    assert target.read_bytes() == b'{"v": 1}\n'
    assert stat.S_IMODE(target.stat().st_mode) == 0o600

    write_atomic(target, b'{"v": 2}\n', mode=0o644)
    assert target.read_bytes() == b'{"v": 2}\n'
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    # No leftover sibling temp files.
    assert [p.name for p in target.parent.iterdir()] == ["state.json"]


def test_write_atomic_cleans_up_temp_file_on_replace_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "state.json"
    target.write_bytes(b"original")

    def boom(_src, _dst):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError, match="disk full"):
        write_atomic(target, b"replacement", mode=0o600)

    assert target.read_bytes() == b"original"
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]
