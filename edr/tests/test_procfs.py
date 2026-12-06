"""Unit tests for shared /proc parsing helpers (locard._procfs) and parse_manifest."""

from __future__ import annotations

from pathlib import Path

import pytest

from locard import _procfs
from locard.canary import parse_manifest


def test_parse_stat_handles_spaces_and_parens_in_comm() -> None:
    fields = ["S", "42"] + ["0"] * 17 + ["12345"]
    raw = f"100 (my (weird) proc) {' '.join(fields)}\n"
    assert _procfs.parse_stat_comm(raw) == "my (weird) proc"
    assert _procfs.parse_stat_text(raw) == ("my (weird) proc", "S", 42, 12345)
    assert _procfs.parse_stat_text(raw, comm_max_chars=5) == ("my (w", "S", 42, 12345)


def test_parse_stat_rejects_malformed_lines() -> None:
    assert _procfs.parse_stat_text("no parens here") is None
    assert _procfs.parse_stat_text("1 (a) S 1 2 3") is None
    fields = ["S", "notanint"] + ["0"] * 18
    assert _procfs.parse_stat_text(f"1 (a) {' '.join(fields)}") is None


def test_read_btime_and_tick_conversions(tmp_path: Path) -> None:
    (tmp_path / "stat").write_text("cpu 0 0 0\nbtime 1700000000\n", encoding="utf-8")
    btime = _procfs.read_btime_s(tmp_path)
    assert btime == 1_700_000_000
    assert _procfs.ticks_to_boot_ns(250, clk_tck=100) == 2_500_000_000
    assert _procfs.ticks_to_epoch_ns(btime, 250, clk_tck=100) == 1_700_000_002_500_000_000


def test_list_pids_filters_non_numeric(tmp_path: Path) -> None:
    for name in ("1", "42", "self", "cpuinfo", "²"):
        (tmp_path / name).mkdir()
    assert sorted(_procfs.list_pids(tmp_path)) == [1, 42]


def test_parse_manifest_validates_shape_and_optional_sha256() -> None:
    entry = {"label": "aws", "path": "/home/dev/.aws/credentials", "dev": 1, "inode": 2}
    assert parse_manifest({"canaries": [entry]}, require_sha256=False) == [entry]
    with pytest.raises(ValueError, match="invalid entry"):
        parse_manifest({"canaries": [entry]}, require_sha256=True)

    entry_sha = {**entry, "sha256": "abc"}
    assert parse_manifest({"canaries": [entry_sha]}, require_sha256=True) == [entry_sha]

    with pytest.raises(ValueError, match="canaries"):
        parse_manifest([], require_sha256=False)
    with pytest.raises(ValueError, match="invalid entry"):
        parse_manifest({"canaries": [{**entry, "dev": True}]}, require_sha256=False)
