"""P8: the project is renamed to Locard (package, console script, env prefix, names in text)."""

from __future__ import annotations

import importlib
import re
import subprocess
import tomllib
from pathlib import Path

import pytest

EDR_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = EDR_ROOT.parent
FROZEN_M0 = REPO_ROOT / "eval" / "edr" / "freeze-wed18" / "frozen" / "fallback" / "m0"

# Byte-identical by decision (hashed by manifests, or recorded evidence): never scanned.
NEVER_CHANGE_PREFIXES = ("eval/edr/freeze-wed18/", "eval/edr/samples/", "eval/edr/reports/")
NEVER_CHANGE_SUFFIXES = (".ndjson",)
# These two tests must spell the old names in order to forbid them.
EXEMPT_FILES = ("edr/tests/test_rename.py", "edr/tests/test_docs.py")
MAX_TEXT_BYTES = 2_000_000


def _pyproject() -> dict:
    return tomllib.loads((EDR_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _tracked_files() -> list[str]:
    try:
        out = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "-z"], capture_output=True, check=True
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        pytest.skip(f"git is unavailable or this is not a git checkout: {exc}")
    return [p for p in out.decode("utf-8").split("\0") if p]


def _text(rel: str) -> str | None:
    """Text of a tracked file, or None when it is missing, binary, huge or not UTF-8."""
    path = REPO_ROOT / rel
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_TEXT_BYTES:
            return None
        data = path.read_bytes()
        if b"\0" in data:
            return None
        return data.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def test_locard_package_imports_and_old_dir_is_gone() -> None:
    """P8 item 1: `import locard` and `locard.__main__` work; edr/sentinel_edr/ does not exist."""
    assert importlib.import_module("locard") is not None
    main_module = importlib.import_module("locard.__main__")
    assert callable(main_module.main)
    assert not (EDR_ROOT / "sentinel_edr").exists()
    assert (EDR_ROOT / "locard").is_dir()


def test_pyproject_uses_locard_names() -> None:
    """P8 item 2: pyproject name and console script are `locard`, packages and package data start with locard."""
    data = _pyproject()
    assert data["project"]["name"] == "locard"
    assert data["project"]["scripts"] == {"locard": "locard.__main__:main"}
    setuptools = data["tool"]["setuptools"]
    packages = setuptools["packages"]
    assert packages, "no packages listed"
    assert all(p == "locard" or p.startswith("locard.") for p in packages), packages
    assert "locard._config" in packages
    assert "locard._config" in setuptools["package-data"]
    assert all(k.startswith("locard") for k in setuptools["package-data"])
    assert all(k.startswith("locard") for k in setuptools.get("package-dir", {}))


def test_no_old_names_in_tracked_text() -> None:
    """P8 item 3: no tracked text file uses the old names; the word Sentinel stays in README.md and edr/docs/*.md."""
    old_names = re.compile(r"sentinel_edr|sentinel-edr", re.IGNORECASE)
    old_exact = re.compile(r"SENTINEL_|Sentinel EDR")
    word = re.compile(r"\bSentinel\b")
    offenders: list[str] = []
    for rel in _tracked_files():
        if rel.startswith(NEVER_CHANGE_PREFIXES) or rel.endswith(NEVER_CHANGE_SUFFIXES):
            continue
        if rel in EXEMPT_FILES:
            continue
        text = _text(rel)
        if text is None:
            continue
        word_allowed = rel == "README.md" or (rel.startswith("edr/docs/") and rel.endswith(".md"))
        for n, line in enumerate(text.splitlines(), 1):
            if old_names.search(line) or old_exact.search(line):
                offenders.append(f"{rel}:{n}: old name in: {line.strip()[:100]}")
            elif not word_allowed and word.search(line):
                offenders.append(f"{rel}:{n}: the word Sentinel outside README.md and edr/docs: {line.strip()[:100]}")
    assert not offenders, f"{len(offenders)} offender(s)\n  " + "\n  ".join(offenders[:60])


def test_readme_links_the_team_platform() -> None:
    """P8 item 3: README.md links https://github.com/Dit-Commit/panopticon."""
    readme = _text("README.md")
    assert readme is not None, "README.md is missing or unreadable"
    assert "https://github.com/Dit-Commit/panopticon" in readme


# Keys added to shipped configs after the evaluation freeze (option 1, Marios, 4 Dec 2026).
# Each entry: file -> dotted key paths, with the reason and the evidence that no scored
# recording is affected. Anything else that differs from the frozen copy still fails.
POST_FREEZE_KEYS: dict[str, tuple[str, ...]] = {
    # P12 / audit A3-1: long flags that take a value. None of the listed flags appears as an
    # argument in any Tracee recording (round 1 and 2 held-out, fit/tune archive): 0 hits.
    "identity.toml": (
        "interpreter.node.long_value_flags",
        "interpreter.bun.long_value_flags",
        "interpreter.deno.long_value_flags",
    ),
    # D6 / E184: per-rule tier (1/2/3) and freeze (bool) flags on sensitive.toml rules.
    # Affects only freeze eligibility (never evaluated in log-only scored recordings).
    "sensitive.toml": (
        "sensitive.customer export.tier",
        "sensitive.customer export.freeze",
        "sensitive.env file.tier",
        "sensitive.env file.freeze",
        "sensitive.ssh key.tier",
        "sensitive.ssh key.freeze",
        "sensitive.cloud credentials.tier",
        "sensitive.cloud credentials.freeze",
        "sensitive.kube config.tier",
        "sensitive.kube config.freeze",
        "sensitive.private key.tier",
        "sensitive.private key.freeze",
    ),
}

# Keys removed from shipped configs after the evaluation freeze (P13, audit A4-2, decision D4,
# Marios, 4 Dec 2026). Each must still be in the frozen copy and absent from the shipped file.
POST_FREEZE_REMOVED: dict[str, tuple[str, ...]] = {
    # Unverified LM Studio port 1234: any local client of any service there was enrolled.
    # Port 1234 appears in 0 lines of every recording archive (fit/tune, held-out 1 and 2, desktop).
    "ai_signals.toml": ("local_ai.lm-studio",),
}

# Keys modified in shipped configs after the evaluation freeze (D6 / E184, Marios, 6 Dec 2026).
# Each entry maps dotted key -> (frozen_value, shipped_value); both sides are checked exactly.
POST_FREEZE_MODIFIED: dict[str, dict[str, tuple[object, object]]] = {
    # D6 / audit A6-2: drop over-broad **/*export*.csv while keeping **/customers*.csv.
    "sensitive.toml": {
        "sensitive.customer export.paths": (
            ["**/customers*.csv", "**/*export*.csv"],
            ["**/customers*.csv"],
        ),
    },
    # D6 / E184: rename detector label "taint" -> "sensitive_files" in fusion counts.
    "fusion.toml": {
        "counts.value": (
            ["agent_loop", "taint", "canary"],
            ["agent_loop", "sensitive_files", "canary"],
        ),
    },
}


def _pop_key(data: dict, dotted: str) -> bool:
    """Remove ``a.b.c`` from nested ``data``; return whether it was there."""
    *parents, last = dotted.split(".")
    for part in parents:
        data = data.get(part)
        if not isinstance(data, dict):
            return False
    return data.pop(last, None) is not None


def _pop_value(data: dict, dotted: str) -> tuple[bool, object]:
    """Remove ``a.b.c`` from nested ``data``; return ``(found, value)``."""
    *parents, last = dotted.split(".")
    for part in parents:
        data = data.get(part)
        if not isinstance(data, dict):
            return False, None
    if last not in data:
        return False, None
    return True, data.pop(last)


def test_shipped_config_matches_frozen_copies() -> None:
    """P8 item 4: each edr/config/*.toml with a frozen m0 copy parses to the same data
    (sensor.toml excepted), apart from the declared POST_FREEZE_KEYS, POST_FREEZE_REMOVED,
    and POST_FREEZE_MODIFIED entries."""
    pairs = [
        (p, FROZEN_M0 / p.name)
        for p in sorted((EDR_ROOT / "config").glob("*.toml"))
        if p.name != "sensor.toml" and (FROZEN_M0 / p.name).is_file()
    ]
    assert pairs, "no shipped config file has a frozen copy; the path or the glob is wrong"
    mismatched = []
    for p, frozen in pairs:
        shipped_data = tomllib.loads(p.read_text(encoding="utf-8"))
        frozen_data = tomllib.loads(frozen.read_text(encoding="utf-8"))
        for key in POST_FREEZE_KEYS.get(p.name, ()):
            # A declared key must really be new: present in shipped, absent from frozen.
            assert _pop_key(shipped_data, key), f"{p.name}: declared key {key} is not in the shipped file"
            assert not _pop_key(frozen_data, key), f"{p.name}: declared key {key} was already frozen"
        for key in POST_FREEZE_REMOVED.get(p.name, ()):
            # A declared removal must really be gone: absent from shipped, present in frozen.
            assert not _pop_key(shipped_data, key), f"{p.name}: removed key {key} is still in the shipped file"
            assert _pop_key(frozen_data, key), f"{p.name}: removed key {key} is not in the frozen copy"
        for key, (expected_frozen, expected_shipped) in POST_FREEZE_MODIFIED.get(p.name, {}).items():
            found_f, val_f = _pop_value(frozen_data, key)
            found_s, val_s = _pop_value(shipped_data, key)
            assert found_f and val_f == expected_frozen, (
                f"{p.name}: frozen {key} was {val_f!r}, expected {expected_frozen!r}"
            )
            assert found_s and val_s == expected_shipped, (
                f"{p.name}: shipped {key} was {val_s!r}, expected {expected_shipped!r}"
            )
        if shipped_data != frozen_data:
            mismatched.append(p.name)
    assert not mismatched, f"config data differs from the frozen copy: {mismatched}"


def test_env_prefix_is_locard() -> None:
    """P8 item 5: ENV_PREFIX is LOCARD_; LOCARD_TICK_S is read by the settings loader, SENTINEL_EDR_TICK_S is ignored."""
    from locard import settings

    assert settings.ENV_PREFIX == "LOCARD_"
    default_tick = settings.load_settings([], {}, None).tick_s
    got = settings.load_settings([], {"LOCARD_TICK_S": "7.5"}, None)
    assert got.tick_s == 7.5
    assert 7.5 != default_tick
    ignored = settings.load_settings([], {"SENTINEL_EDR_TICK_S": "7.5"}, None)
    assert ignored.tick_s == default_tick
