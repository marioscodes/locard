"""Where the sensor's data files (edr/config/*.toml) are found.

Why this module exists: the rules live in data files (E23 R4), and a path
computed from ``__file__`` only works when the package runs from the source
tree (an editable install). An installed package has no ``../config`` next to
it, so the location can be set with one environment variable instead:

* ``SENTINEL_EDR_CONFIG``, a directory, if it is set;
* otherwise ``<package>/../config``, which is ``edr/config/`` in the repo.

There is no silent fallback from one to the other: if the variable is set, it
is the only place we look, so a wrong setting fails loudly instead of quietly
loading the repo's copy.
"""

from __future__ import annotations

import os
from pathlib import Path

# The environment variable that overrides the config directory.
ENV_VAR = "SENTINEL_EDR_CONFIG"

# edr/config/, next to the sentinel_edr/ package in the source tree.
DEFAULT_DIR = Path(__file__).resolve().parent.parent / "config"


def config_path(name: str) -> Path:
    """Return the path of config file ``name``; raise FileNotFoundError if it is missing."""
    override = os.environ.get(ENV_VAR)
    directory = Path(override) if override else DEFAULT_DIR
    path = directory / name
    if not path.is_file():
        raise FileNotFoundError(
            f"config file {name!r} not found at {path}. "
            f"Set {ENV_VAR} to a directory that contains it "
            f"(currently {'set to ' + repr(override) if override else 'unset'}; "
            f"default directory: {DEFAULT_DIR})"
        )
    return path
