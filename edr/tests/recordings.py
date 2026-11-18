"""List recording and metadata paths for replay tests.

E159 excludes prospective runs so misplaced held-out recordings stay out of replay tests.
"""

import json
from pathlib import Path


def _is_prospective(meta_path: Path) -> bool:
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(meta, dict) and meta.get("split") == "prospective"


def recording_paths(directory: Path, pattern: str = "*.ndjson") -> list[Path]:
    return sorted(
        path for path in directory.glob(pattern)
        if not _is_prospective(path.with_suffix(".meta.json"))
    )


def meta_paths(directory: Path, pattern: str = "*.meta.json") -> list[Path]:
    return sorted(path for path in directory.glob(pattern) if not _is_prospective(path))
