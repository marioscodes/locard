"""Locate the sensor's config files in a checkout or installed wheel.

The rules live in data files (E23 R4) so a checkout can edit them in place and
an installed wheel can ship its own copy. Choose the directory before looking
for a file, so an incomplete override or checkout fails at the missing file.

* ``LOCARD_CONFIG``, a directory, if it is nonempty;
* otherwise ``edr/config/`` if it exists;
* otherwise the package resources.
"""

from __future__ import annotations

import math
import os
from collections.abc import Mapping
from importlib.resources import files
from pathlib import Path
from typing import Any

# The environment variable that overrides the config directory.
ENV_VAR = "LOCARD_CONFIG"

# edr/config/, next to the locard/ package in the source tree.
DEFAULT_DIR = Path(__file__).resolve().parent.parent / "config"


def config_path(name: str, config_dir: Path | None = None) -> Path:
    """Return the path of config file ``name``; raise FileNotFoundError if it is missing."""
    if config_dir is not None:
        directory = Path(config_dir)
        source = f"config_dir {directory}"
    else:
        override = os.environ.get(ENV_VAR)
        if override:
            directory = Path(override)
            source = f"environment variable {ENV_VAR}"
        elif DEFAULT_DIR.is_dir():
            directory = DEFAULT_DIR
            source = "source tree"
        else:
            # pyproject.toml maps edr/config/ to locard/_config in the wheel.
            directory = Path(str(files("locard").joinpath("_config")))
            source = "package"

    path = directory / name
    if not path.is_file():
        raise FileNotFoundError(
            f"config file {name!r} not found at {path} (from {source}). "
            f"Set {ENV_VAR} to a directory that contains it."
        )
    return path


def read_sourced_table(data: Mapping[str, Any], cfg_path: Path, name: str) -> dict[str, Any]:
    """Return the ``[name]`` TOML table after checking its E23 R4 ``source`` and ``value``."""
    entry = data.get(name)
    if not isinstance(entry, dict):
        raise ValueError(f"{cfg_path}: missing [{name}] table")
    source = entry.get("source")
    if not isinstance(source, str) or not source.strip():
        raise ValueError(f"{cfg_path}: [{name}] is missing a non-empty 'source' (E23 R4)")
    if "value" not in entry:
        raise ValueError(f"{cfg_path}: [{name}] is missing 'value'")
    return entry


def read_sourced_number(data: Mapping[str, Any], cfg_path: Path, name: str) -> int | float:
    """Read a finite numeric ``[name].value`` from a sourced TOML table (preserves ``int``)."""
    value = read_sourced_table(data, cfg_path, name)["value"]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{cfg_path}: [{name}].value must be a number, got {value!r}")
    if not math.isfinite(float(value)):
        raise ValueError(f"{cfg_path}: [{name}].value must be finite, got {value!r}")
    return value
