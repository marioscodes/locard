"""Prepare process identities for reporting while the detectors use plain names.

A deployment key makes unknown names comparable across sensors without storing
the names in events. The allowlist keeps familiar tools readable and comes
from explicit configuration so a fitted model cannot make private names public.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import stat
import tomllib
from collections.abc import Mapping
from pathlib import Path

from sentinel_edr.config import config_path
from sentinel_edr.report import MAX_CHAIN_ENTRY_CHARS

log = logging.getLogger(__name__)

KEY_ENV = "SENTINEL_EDR_ID_KEY"
TOKEN_HEX_DIGITS = 16  # P5 Q4: 64 bits for fleet-wide correlation.
_MIN_KEY_BYTES = 32  # P5 Q2: minimum for a provisioned deployment key.
_CONFIG_FILE = "wire_identities.toml"


def pseudonymise(identity: str, key: bytes | None, known: frozenset[str]) -> str:
    """Hide unlisted names, keeping a known prefix when the result fits."""
    if identity in known or identity == "unknown":  # tree.py's unsafe-name placeholder
        return identity

    token = "?"
    if key is not None:
        # Hash the full identity to distinguish the same target under different prefixes.
        digest = hmac.new(key, identity.encode("utf-8"), hashlib.sha256).hexdigest()
        token = f"h_{digest[:TOKEN_HEX_DIGITS]}"

    prefix, separator, _target = identity.partition(":")
    if separator and prefix in known and len(prefix) + 1 + len(token) <= MAX_CHAIN_ENTRY_CHARS:
        return f"{prefix}:{token}"
    return token


def load_known(config_dir: Path | None = None) -> frozenset[str]:
    """Load exact identities so deployments explicitly control which names are readable."""
    path = config_dir / _CONFIG_FILE if config_dir is not None else config_path(_CONFIG_FILE)
    with path.open("rb") as file:
        data = tomllib.load(file)

    known: set[str] = set()
    malformed = False
    for group in ("ai_tools", "tools"):
        entries = data.get(group, [])
        if not isinstance(entries, list):
            malformed = True
            continue
        for entry in entries:
            if isinstance(entry, str) and entry:
                known.add(entry)
            else:
                malformed = True
    if malformed:
        log.warning("%s: skipping malformed wire identity entries", path)
    return frozenset(known)


def load_key(env: Mapping[str, str], key_file: Path | None) -> bytes | None:
    """Read the deployment secret separately so settings and errors can omit it."""
    if KEY_ENV in env:
        try:
            key = env[KEY_ENV].encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError(f"{KEY_ENV} must be valid UTF-8") from None
    elif key_file is not None:
        try:
            with key_file.open("rb") as file:
                # Check the opened file so we read the same file whose mode we checked.
                if os.fstat(file.fileno()).st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                    raise ValueError(f"{KEY_ENV} key file must have no group or other permissions")
                key = file.read().removesuffix(b"\n")
        except OSError:
            raise ValueError(f"cannot read {KEY_ENV} key file") from None
    else:
        return None

    if len(key) < _MIN_KEY_BYTES:
        raise ValueError(f"{KEY_ENV} key must be at least {_MIN_KEY_BYTES} bytes")
    return key
