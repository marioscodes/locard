"""Locate the sensor's config files in a checkout or installed wheel.

The rules live in data files (E23 R4) so a checkout can edit them in place and
an installed wheel can ship its own copy. Choose the directory before looking
for a file, so an incomplete override or checkout fails at the missing file.

* ``SENTINEL_EDR_CONFIG``, a directory, if it is nonempty;
* otherwise ``edr/config/`` if it exists;
* otherwise the package resources.
"""

from __future__ import annotations

import os
from importlib.resources import files
from pathlib import Path

# The environment variable that overrides the config directory.
ENV_VAR = "SENTINEL_EDR_CONFIG"

# edr/config/, next to the sentinel_edr/ package in the source tree.
DEFAULT_DIR = Path(__file__).resolve().parent.parent / "config"


def config_path(name: str) -> Path:
    """Return the path of config file ``name``; raise FileNotFoundError if it is missing."""
    override = os.environ.get(ENV_VAR)
    if override:
        directory = Path(override)
        source = f"environment variable {ENV_VAR}"
    elif DEFAULT_DIR.is_dir():
        directory = DEFAULT_DIR
        source = "source tree"
    else:
        # pyproject.toml maps edr/config/ to sentinel_edr/_config in the wheel.
        directory = Path(str(files("sentinel_edr").joinpath("_config")))
        source = "package"

    path = directory / name
    if not path.is_file():
        raise FileNotFoundError(
            f"config file {name!r} not found at {path} (from {source}). "
            f"Set {ENV_VAR} to a directory that contains it."
        )
    return path
