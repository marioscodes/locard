#!/usr/bin/env bash
# plant-canaries.sh: plant decoy canary files from edr/config/canaries.toml once, outside recordings (T35, E40).
# Usage:
#   sudo ./dev/vm/plant-canaries.sh dev agent        # inside the VM, once before canary recordings
#   ./dev/vm/plant-canaries.sh --home-root DIR USER...  # test / custom home root
set -euo pipefail

HOME_ROOT=""
USERS=()

usage() {
  cat >&2 <<'EOF'
Usage: plant-canaries.sh [--home-root DIR] USER...
Plants every ~/... canary from edr/config/canaries.toml under each user's home
with obviously fake content (mode 0600), skipping files that already exist.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --home-root)
      [[ $# -ge 2 ]] || { echo "plant-canaries.sh: --home-root needs a directory" >&2; exit 2; }
      HOME_ROOT="$2"
      shift 2
      ;;
    --home-root=*)
      HOME_ROOT="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      USERS+=("$@")
      break
      ;;
    -*)
      echo "plant-canaries.sh: unknown option: $1" >&2
      usage
      exit 2
      ;;
    *)
      USERS+=("$1")
      shift
      ;;
  esac
done

[[ ${#USERS[@]} -gt 0 ]] || { usage; exit 2; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CANARIES_TOML="$REPO/edr/config/canaries.toml"

exec python3 -I - "$CANARIES_TOML" "$HOME_ROOT" "${USERS[@]}" <<'PY'
"""Plant ~/... canary files from edr/config/canaries.toml idempotently (T35, E40)."""

from __future__ import annotations

import os
import pwd
import sys
import tomllib
from pathlib import Path

# Obviously fake decoy contents per canary label (no real-looking secrets; every one contains "FAKE").
_DECOY_CONTENT = {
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


def _user_home(home_root: str, user: str) -> Path:
    if home_root:
        return Path(home_root) / user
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
    """Create missing directories along `path`, setting 0700 and ownership only on new ones."""
    missing: list[Path] = []
    cur = path
    while not cur.exists():
        missing.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for d in reversed(missing):
        d.mkdir(mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
        if owner is not None:
            os.chown(d, owner[0], owner[1])


def main(argv: list[str]) -> int:
    canaries_path = Path(argv[1])
    home_root = argv[2]
    users = argv[3:]

    cfg = tomllib.loads(canaries_path.read_text(encoding="utf-8"))
    entries = cfg.get("canary", [])
    if not entries:
        print(f"plant-canaries: no [[canary]] entries in {canaries_path}", file=sys.stderr)
        return 1

    for user in users:
        home = _user_home(home_root, user)
        owner = _owner_ids(user)
        for entry in entries:
            raw_path = entry["path"]
            label = entry.get("label", "canary")
            if not raw_path.startswith("~/"):
                continue
            rel = Path(raw_path.removeprefix("~/"))
            if not rel.parts or rel.is_absolute() or ".." in rel.parts:
                print(f"plant-canaries: unsafe canary path {raw_path!r}", file=sys.stderr)
                return 1
            target = home / rel
            # E40: never overwrite an existing file (also keeps runs idempotent).
            if target.exists() or target.is_symlink():
                continue
            _ensure_dir(target.parent, owner)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.fchmod(fd, 0o600)
                if owner is not None:
                    os.fchown(fd, owner[0], owner[1])
                os.write(fd, _content_for(label).encode("utf-8"))
            finally:
                os.close(fd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
PY
