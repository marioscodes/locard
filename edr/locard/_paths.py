"""Shared path-normalisation, home-relative and label validation helpers (D2)."""

from __future__ import annotations

import posixpath

# Where Linux keeps users' home directories: /home/<user> for normal users, /root for root (E58).
_HOME_PARENT = "/home/"
_ROOT_HOME = "/root/"


def normalize_path(path: str) -> str:
    """Clean a POSIX path without touching disk: fold ``.``, ``..`` and leading/doubled slashes."""
    clean = posixpath.normpath(path)
    # POSIX lets normpath preserve a leading "//"; on Linux it is equivalent to "/", so fold it.
    if clean.startswith("//"):
        clean = "/" + clean.lstrip("/")
    return clean


def as_home_path(path: str) -> str | None:
    """Turn ``/home/<user>/rest`` or ``/root/rest`` into ``~/rest``, else None (E58)."""
    if path.startswith(_HOME_PARENT):
        parts = path[len(_HOME_PARENT):].split("/", 1)
        if len(parts) == 2 and parts[0] and parts[1]:
            return "~/" + parts[1]
    elif path.startswith(_ROOT_HOME):
        rest = path[len(_ROOT_HOME):]
        if rest:
            return "~/" + rest
    return None


def validate_home_relative(raw: str, *, context: str = "path") -> str:
    """Normalize and validate a ``~/...`` rule path, rejecting escapes outside the home directory."""
    if not raw.startswith("~/"):
        raise ValueError(f"{context} {raw!r} must start with '~/'")
    rest = normalize_path(raw[2:])
    if rest in ("", ".", "..") or rest.startswith(("../", "/")):
        raise ValueError(f"{context} {raw!r} must stay inside the home directory")
    return "~/" + rest


def validate_label(label: object, *, max_len: int | None = None, context: str = "label") -> str:
    """Validate that ``label`` is a non-empty string with no ``/`` (E34) and optional max length."""
    if not isinstance(label, str) or not label or "/" in label:
        raise ValueError(f"{context} {label!r} must be non-empty and contain no '/'")
    if max_len is not None and len(label) > max_len:
        raise ValueError(f"{context} {label!r} exceeds {max_len} characters")
    return label
