"""T67 / E159: tests must never read held-out (`split: prospective`) runs.

Assumed interface of the helper `tests/recordings.py` (written later by the implementer):

    recording_paths(directory: Path, pattern: str = "*.ndjson") -> list[Path]

It returns the sorted paths in `directory` matching `pattern`, minus every run whose sidecar
`<stem>.meta.json` says `"split": "prospective"`. A run with a missing sidecar is kept.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from tests.recordings import recording_paths

TESTS_DIR = Path(__file__).resolve().parent

# A direct glob of the recordings directory: `RECORDINGS_DIR.glob(` / `.rglob(`, or
# `(... / "recordings").glob(`. Today's real usages all use the name RECORDINGS_DIR (E159 record).
# tmp_path / SCHEMAS / PLANS_DIR globs do not match.
_DIRECT_GLOB = re.compile(r"""RECORDINGS_DIR\s*\.\s*r?glob\(|["']recordings["']\s*\)\s*\.\s*r?glob\(""")


def _write_run(directory: Path, stem: str, meta: dict | None) -> Path:
    path = directory / f"{stem}.ndjson"
    path.write_text("{}\n", encoding="utf-8")
    if meta is not None:
        (directory / f"{stem}.meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return path


def test_helper_skips_prospective(tmp_path: Path) -> None:
    normal = _write_run(tmp_path, "benign-1", {"name": "benign-1", "class": "benign"})
    _write_run(tmp_path, "heldout-1", {"name": "heldout-1", "class": "agent", "split": "prospective"})
    assert recording_paths(tmp_path) == [normal]


def test_helper_skips_unreadable_meta(tmp_path: Path) -> None:
    no_meta = _write_run(tmp_path, "old-run", None)
    with_meta = _write_run(tmp_path, "new-run", {"name": "new-run"})
    assert recording_paths(tmp_path) == sorted([no_meta, with_meta])


def test_no_test_globs_recordings_directly() -> None:
    offenders: list[str] = []
    for path in sorted(TESTS_DIR.glob("test_*.py")):
        if path.name == Path(__file__).name:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if _DIRECT_GLOB.search(line):
                offenders.append(f"{path.name}:{number}")
    assert not offenders, f"use tests.recordings.recording_paths instead of globbing: {offenders}"
