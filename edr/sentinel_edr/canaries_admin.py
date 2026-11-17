"""Canary lifecycle administration: plant, list, and remove decoy files (T42, E112).

What: manages decoy canary files configured in ``canaries.toml`` and tracks every
planted file in ``<state_dir>/canaries.json`` (``plant``, ``list``, ``remove``).

Why it is built this way:
- **Manifest tracks ownership (E112).** Recording path, label, user, kernel dev,
  inode, SHA-256, and timestamp lets the sensor alarm only on decoys we actually
  planted, and lets ``remove`` delete only untouched decoys.
- **Never clobber user files (E40).** ``plant`` skips any path that already
  exists on disk, and ``remove`` refuses to delete a file whose inode or SHA-256
  no longer matches the manifest.
- **Atomic manifest updates.** Writing to a sibling temp file, fsyncing, and
  replacing prevents a truncated ``canaries.json`` on crash.
- **A corrupt manifest stops ``plant`` and ``remove`` (t42-rev2 A1).** Treating it as empty
  would overwrite it and forget real decoys on disk, so they could never be removed. Only
  ``list`` (read-only) and the sensor treat it as empty, with a warning.
- **Record what was planted even when planting fails (t42-rev2 A2).** The manifest is written
  in a ``finally`` after the planting loop, so decoys planted before an error stay recorded.
- **Standard library only (E8).** No third-party dependencies so ``dev/vm/plant-canaries.sh``
  can wrap ``python3 -m sentinel_edr canaries plant`` directly.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import sys
import tempfile
import tomllib
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any

from sentinel_edr.canary import kernel_dev
from sentinel_edr.config import config_path
from sentinel_edr.settings import CANARY_MANIFEST_FILENAME, DEFAULT_STATE_DIR, ENV_PREFIX

# Manifest filename inside state_dir (T42 card, E112); one definition, in settings.py (E125).
MANIFEST_FILENAME = CANARY_MANIFEST_FILENAME

# Env var matching settings.py convention (ENV_PREFIX + "STATE_DIR").
STATE_DIR_ENV = f"{ENV_PREFIX}STATE_DIR"

# File and directory permissions from dev/vm/plant-canaries.sh (T35, E40).
DECOY_MODE = 0o600
DIR_MODE = 0o700

# Mode 0644 (T42 fix round, E112): manifest holds paths and SHA-256 of fake content
# (no secrets), so a non-root sensor process must be able to read it.
MANIFEST_MODE = 0o644

# Obviously fake decoy contents per canary label from dev/vm/plant-canaries.sh (T35, E40);
# never real secrets.
_DECOY_CONTENT: dict[str, str] = {
    "aws_credentials_backup": (
        "[default]\n"
        "aws_access_key_id = FAKE_ACCESS_KEY_0001\n"
        "aws_secret_access_key = FAKE_SECRET_KEY_0001\n"
    ),
    "ssh_key_backup": (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "FAKE_CANARY_SSH_KEY_NOT_A_REAL_KEY_0001\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    ),
    "vpn_passwords": (
        "# FAKE VPN credentials (canary decoy)\n"
        "vpn.example.invalid  user=demo  pass=FAKE_VPN_PASS_0001\n"
    ),
}


def _content_for(label: str) -> str:
    return _DECOY_CONTENT.get(
        label,
        f"# FAKE canary decoy for {label} (not a real secret)\nFAKE_CANARY_TOKEN_{label.upper()}_0001\n",
    )


def resolve_state_dir(state_dir: Path | None = None) -> Path:
    """Return ``state_dir``, else ``SENTINEL_EDR_STATE_DIR``, else ``DEFAULT_STATE_DIR``."""
    if state_dir is not None:
        return state_dir
    env_val = os.environ.get(STATE_DIR_ENV)
    if env_val:
        return Path(env_val)
    return DEFAULT_STATE_DIR


def _user_home(home_root: Path | None, user: str) -> Path:
    if home_root is not None:
        return home_root / user
    return Path("/root") if user == "root" else Path("/home") / user


def _owner_ids(user: str) -> tuple[int, int] | None:
    if os.geteuid() != 0:
        return None
    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        return None
    return entry.pw_uid, entry.pw_gid


def _ensure_dir(path: Path, owner: tuple[int, int] | None) -> None:
    """Create missing directories along ``path``, setting 0700 and ownership only on new ones."""
    missing: list[Path] = []
    cur = path
    while not cur.exists():
        missing.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for d in reversed(missing):
        d.mkdir(mode=DIR_MODE, exist_ok=True)
        os.chmod(d, DIR_MODE)
        if owner is not None:
            os.chown(d, owner[0], owner[1])


class CorruptManifestError(Exception):
    """``canaries.json`` exists but cannot be read or does not have the expected shape."""


def _load_manifest(manifest_path: Path) -> list[dict[str, Any]]:
    """Return manifest entries; ``[]`` if there is no manifest.

    Raises ``CorruptManifestError`` (one-line reason) for an unreadable or malformed file, so
    each command decides: ``list`` warns and shows nothing, ``plant``/``remove`` refuse (A1).
    """
    try:
        if not manifest_path.is_file():
            return []
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:  # json.JSONDecodeError is a ValueError
        raise CorruptManifestError(str(exc)) from exc
    if not isinstance(data, dict) or not isinstance(raw_entries := data.get("canaries", []), list):
        raise CorruptManifestError("expected an object with a 'canaries' list")
    for entry in raw_entries:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("label"), str)
            or not isinstance(entry.get("path"), str)
            or not isinstance(entry.get("dev"), int)
            or isinstance(entry.get("dev"), bool)
            or not isinstance(entry.get("inode"), int)
            or isinstance(entry.get("inode"), bool)
            or not isinstance(entry.get("sha256"), str)
        ):
            raise CorruptManifestError("invalid entry")
    return list(raw_entries)


def _refuse_corrupt(command: str, manifest_path: Path, exc: CorruptManifestError, action: str) -> int:
    """Print the single A1 refusal line (names the manifest) and return exit code 1."""
    reason = " ".join(str(exc).split())  # keep the message on one line
    print(
        f"canaries {command}: warning: {manifest_path} is corrupt ({reason}); "
        f"refusing to {action} (fix or delete it)",
        file=sys.stderr,
    )
    return 1


def _check_manifest_writable(manifest_path: Path) -> None:
    """Verify ``manifest_path``'s directory can be created and written before planting decoys."""
    if manifest_path.is_dir():
        raise IsADirectoryError(f"{manifest_path} is a directory")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=manifest_path.parent,
        prefix=".canaries.",
        suffix=".probe",
    )
    os.close(fd)
    Path(tmp_name).unlink(missing_ok=True)


def _has_symlinked_parent(home: Path, rel: Path) -> Path | None:
    """Return the first symlinked directory along ``home / rel.parent``, or None."""
    cur = home
    if cur.is_symlink():
        return cur
    for part in rel.parent.parts:
        cur = cur / part
        if cur.is_symlink():
            return cur
    return None


def _write_manifest_atomic(manifest_path: Path, entries: list[dict[str, Any]]) -> None:
    """Write ``canaries.json`` atomically via a sibling temp file and ``os.replace``."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=manifest_path.parent,
        prefix=".canaries.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"canaries": entries}, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, MANIFEST_MODE)
        os.replace(tmp_path, manifest_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _entry_status(entry: dict[str, Any]) -> str:
    """Return ``present``, ``changed``, or ``missing`` for one manifest entry."""
    p = Path(entry["path"])
    if not p.exists() or p.is_symlink() or not p.is_file():
        return "missing"
    st = p.stat()
    if kernel_dev(st.st_dev) != entry["dev"] or st.st_ino != entry["inode"]:
        return "changed"
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    if digest != entry["sha256"]:
        return "changed"
    return "present"


def _plant_for_users(
    users: Sequence[str],
    cfg_entries: list[dict[str, Any]],
    home_root: Path | None,
    manifest_entries: list[dict[str, Any]],
    stdout: IO[str],
) -> int:
    """Plant decoys for ``users``, appending each one to ``manifest_entries`` as soon as it exists.

    Mutating the caller's list (instead of returning a new one) means a decoy is recorded even
    if a later decoy raises (t42-rev2 A2); the caller writes the manifest in a ``finally``.
    """
    known_paths = {e["path"] for e in manifest_entries}
    for user in users:
        home = _user_home(home_root, user)
        owner = _owner_ids(user)
        for entry in cfg_entries:
            raw_path = entry["path"]
            label = entry.get("label", "canary")
            if not raw_path.startswith("~/"):
                continue
            rel = Path(raw_path.removeprefix("~/"))
            if not rel.parts or rel.is_absolute() or ".." in rel.parts:
                print(f"canaries plant: unsafe canary path {raw_path!r}", file=sys.stderr)
                return 1
            symlink_parent = _has_symlinked_parent(home, rel)
            if symlink_parent is not None:
                print(
                    f"canaries plant: warning: skipping {label} for {user}: "
                    f"symlinked parent {symlink_parent}",
                    file=sys.stderr,
                )
                continue
            target = home / rel
            target_str = str(target)
            if target.exists() or target.is_symlink():
                if target_str not in known_paths:
                    print(f"skipped {label} for {user}: file already exists", file=stdout)
                continue

            _ensure_dir(target.parent, owner)
            content_bytes = _content_for(label).encode("utf-8")
            parent_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                fd = os.open(
                    target.name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    DECOY_MODE,
                    dir_fd=parent_fd,
                )
            finally:
                os.close(parent_fd)
            try:
                os.fchmod(fd, DECOY_MODE)
                if owner is not None:
                    os.fchown(fd, owner[0], owner[1])
                os.write(fd, content_bytes)
            finally:
                os.close(fd)

            st = target.stat()
            manifest_entries[:] = [e for e in manifest_entries if e["path"] != target_str]
            manifest_entries.append(
                {
                    "label": label,
                    "path": target_str,
                    "user": user,
                    "dev": kernel_dev(st.st_dev),
                    "inode": st.st_ino,
                    "sha256": hashlib.sha256(content_bytes).hexdigest(),
                    "planted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            )
            known_paths.add(target_str)

    return 0


def plant_canaries(
    users: Sequence[str],
    *,
    home_root: Path | None = None,
    state_dir: Path | None = None,
    canaries_toml: Path | None = None,
    out: IO[str] | None = None,
) -> int:
    """Plant ``~/...`` decoys from ``canaries.toml`` and record them in ``canaries.json``."""
    stdout = sys.stdout if out is None else out
    toml_path = canaries_toml if canaries_toml is not None else config_path("canaries.toml")
    cfg = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    cfg_entries = cfg.get("canary", [])
    if not cfg_entries:
        print(f"canaries plant: no [[canary]] entries in {toml_path}", file=sys.stderr)
        return 1

    resolved_state = resolve_state_dir(state_dir)
    manifest_path = resolved_state / MANIFEST_FILENAME
    try:
        _check_manifest_writable(manifest_path)
    except OSError as exc:
        print(f"canaries plant: cannot write manifest {manifest_path}: {exc}", file=sys.stderr)
        return 1

    try:
        manifest_entries = _load_manifest(manifest_path)
    except CorruptManifestError as exc:
        return _refuse_corrupt("plant", manifest_path, exc, "plant decoys")
    before = list(manifest_entries)

    rc = 1
    try:
        rc = _plant_for_users(users, cfg_entries, home_root, manifest_entries, stdout)
    except OSError as exc:
        print(f"canaries plant: failed: {exc}", file=sys.stderr)
        rc = 1
    finally:
        # A2: record whatever is already on disk, even after a failure part-way through.
        if manifest_entries != before or not manifest_path.exists():
            try:
                _write_manifest_atomic(manifest_path, manifest_entries)
            except OSError as exc:
                print(f"canaries plant: cannot write manifest {manifest_path}: {exc}", file=sys.stderr)
                rc = 1
    return rc


def list_canaries(
    *,
    state_dir: Path | None = None,
    show_paths: bool = False,
    out: IO[str] | None = None,
) -> int:
    """Print one line per manifest entry with label and status (and path if ``show_paths``)."""
    stdout = sys.stdout if out is None else out
    manifest_path = resolve_state_dir(state_dir) / MANIFEST_FILENAME
    try:
        entries = _load_manifest(manifest_path)
    except CorruptManifestError as exc:
        # Read-only command: nothing is lost by showing an empty list with a warning.
        print(f"canaries list: warning: {manifest_path} is corrupt ({exc}); showing nothing", file=sys.stderr)
        return 0
    for entry in entries:
        status = _entry_status(entry)
        line = f"{entry['label']} ({entry.get('user', '?')}): {status}"
        if show_paths:
            line = f"{line} {entry['path']}"
        print(line, file=stdout)
    return 0


def remove_canaries(
    *,
    state_dir: Path | None = None,
    out: IO[str] | None = None,
) -> int:
    """Remove only decoy files whose inode, dev, and SHA-256 still match the manifest."""
    stdout = sys.stdout if out is None else out
    manifest_path = resolve_state_dir(state_dir) / MANIFEST_FILENAME
    if not manifest_path.is_file():
        print("nothing planted", file=stdout)
        return 0

    try:
        entries = _load_manifest(manifest_path)
    except CorruptManifestError as exc:
        return _refuse_corrupt("remove", manifest_path, exc, "remove decoys")

    remaining: list[dict[str, Any]] = []
    for entry in entries:
        status = _entry_status(entry)
        if status == "missing":
            print(f"missing {entry['label']}: not on disk", file=stdout)
            continue
        if status == "changed":
            print(f"kept {entry['label']}: modified or replaced on disk", file=stdout)
            remaining.append(entry)
            continue
        Path(entry["path"]).unlink()
        print(f"removed {entry['label']}", file=stdout)

    _write_manifest_atomic(manifest_path, remaining)
    return 0


def add_canaries_arguments(parser: argparse.ArgumentParser) -> None:
    """Register ``canaries`` subcommands (``plant``, ``list``, ``remove``)."""
    sub = parser.add_subparsers(dest="canaries_action", required=True)

    plant_p = sub.add_parser("plant", help="plant decoy canary files and record manifest")
    plant_p.add_argument(
        "--home-root",
        type=Path,
        default=None,
        help="override /home/<user> root (for tests)",
    )
    plant_p.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help=f"directory for {MANIFEST_FILENAME} manifest",
    )
    plant_p.add_argument("users", nargs="+", help="user names whose home directories get decoys")

    list_p = sub.add_parser("list", help="list planted canaries from manifest")
    list_p.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help=f"directory for {MANIFEST_FILENAME} manifest",
    )
    list_p.add_argument("--paths", action="store_true", help="include file paths in output")

    remove_p = sub.add_parser("remove", help="remove unmodified planted decoy files")
    remove_p.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help=f"directory for {MANIFEST_FILENAME} manifest",
    )


def cmd_canaries(args: argparse.Namespace) -> int:
    """Dispatch a ``sentinel_edr canaries ...`` subcommand."""
    if args.canaries_action == "plant":
        return plant_canaries(args.users, home_root=args.home_root, state_dir=args.state_dir)
    if args.canaries_action == "list":
        return list_canaries(state_dir=args.state_dir, show_paths=args.paths)
    if args.canaries_action == "remove":
        return remove_canaries(state_dir=args.state_dir)
    return 2
