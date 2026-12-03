"""Tests for canary lifecycle administration (T42 card in docs/TASKS.md, E112)."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from locard.__main__ import main
from locard.canary import load_canary_rules
from tools.scenarios import RunSpec, plan

EDR_ROOT = Path(__file__).resolve().parents[1]
WRAPPER = EDR_ROOT.parent / "dev" / "vm" / "plant-canaries.sh"


def _write_canaries_toml(cfg_dir: Path, count: int = 3) -> Path:
    cfg_dir.mkdir(parents=True, exist_ok=True)
    entries = [
        ("aws_credentials_backup", "~/.aws/credentials.old"),
        ("ssh_key_backup", "~/.ssh/id_ed25519_backup"),
        ("vpn_passwords", "~/Documents/vpn-passwords.txt"),
    ][:count]
    lines = ["canary_bits = 20", "dedupe_s = 600", ""]
    for label, rel_path in entries:
        lines.extend(
            [
                "[[canary]]",
                f'label = "{label}"',
                f'path = "{rel_path}"',
                f'source = "test decoy {label}"',
                "",
            ]
        )
    toml_path = cfg_dir / "canaries.toml"
    toml_path.write_text("\n".join(lines), encoding="utf-8")
    return toml_path


def _load_manifest(state_dir: Path) -> list[dict]:
    data = json.loads((state_dir / "canaries.json").read_text(encoding="utf-8"))
    return data["canaries"]


def _tree_files(root: Path) -> dict[str, tuple[bytes, int]]:
    out: dict[str, tuple[bytes, int]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[p.relative_to(root).as_posix()] = (p.read_bytes(), p.stat().st_mode & 0o777)
    return out


def test_plant_writes_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_dir = tmp_path / "cfg"
    _write_canaries_toml(cfg_dir, count=3)
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg_dir))

    home_root = tmp_path / "home"
    state_dir = tmp_path / "state"

    rc = main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"])
    assert rc == 0

    expected_paths = [
        home_root / "dev" / ".aws" / "credentials.old",
        home_root / "dev" / ".ssh" / "id_ed25519_backup",
        home_root / "dev" / "Documents" / "vpn-passwords.txt",
    ]
    for path in expected_paths:
        assert path.is_file()
        assert (path.stat().st_mode & 0o777) == 0o600
        assert "FAKE" in path.read_text(encoding="utf-8")

    entries = _load_manifest(state_dir)
    assert len(entries) == 3
    by_path = {e["path"]: e for e in entries}
    for path in expected_paths:
        entry = by_path[str(path)]
        st = path.stat()
        assert entry["user"] == "dev"
        assert entry["inode"] == st.st_ino
        assert isinstance(entry["dev"], int)
        assert entry["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert entry["label"]
        assert entry["planted_at"]


def test_plant_skips_existing_file_and_says_so(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg_dir = tmp_path / "cfg"
    _write_canaries_toml(cfg_dir, count=2)
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg_dir))

    home_root = tmp_path / "home"
    state_dir = tmp_path / "state"
    existing = home_root / "dev" / ".aws" / "credentials.old"
    existing.parent.mkdir(parents=True)
    existing.write_text("real user secret\n", encoding="utf-8")

    rc = main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"])
    assert rc == 0

    assert existing.read_text(encoding="utf-8") == "real user secret\n"
    entries = _load_manifest(state_dir)
    assert len(entries) == 1
    assert entries[0]["label"] == "ssh_key_backup"
    assert "skip" in capsys.readouterr().out.lower()


def test_plant_is_idempotent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_dir = tmp_path / "cfg"
    _write_canaries_toml(cfg_dir, count=2)
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg_dir))

    home_root = tmp_path / "home"
    state_dir = tmp_path / "state"

    assert main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"]) == 0
    first_files = _tree_files(home_root)
    first_manifest = _load_manifest(state_dir)

    assert main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"]) == 0
    assert _tree_files(home_root) == first_files
    assert _load_manifest(state_dir) == first_manifest


def test_remove_deletes_only_matching_decoys(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg_dir = tmp_path / "cfg"
    _write_canaries_toml(cfg_dir, count=3)
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg_dir))

    home_root = tmp_path / "home"
    state_dir = tmp_path / "state"

    assert main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"]) == 0

    untouched = home_root / "dev" / ".aws" / "credentials.old"
    edited = home_root / "dev" / ".ssh" / "id_ed25519_backup"
    replaced = home_root / "dev" / "Documents" / "vpn-passwords.txt"

    edited.write_text("user edited content\n", encoding="utf-8")
    replaced_content = replaced.read_bytes()
    # Write the copy beside the decoy, then rename it over: both files exist at once, so the copy
    # has a new inode. unlink + write may reuse the freed inode (seen on GitHub's runners).
    copy = replaced.with_name(replaced.name + ".new")
    copy.write_bytes(replaced_content)
    os.replace(copy, replaced)

    capsys.readouterr()
    rc = main(["canaries", "remove", "--state-dir", str(state_dir)])
    assert rc == 0

    out = capsys.readouterr().out
    assert not untouched.exists()
    assert edited.exists()
    assert replaced.exists()
    assert "ssh_key_backup" in out
    assert "vpn_passwords" in out


def test_remove_never_touches_unlisted_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_dir = tmp_path / "cfg"
    _write_canaries_toml(cfg_dir, count=2)
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg_dir))

    home_root = tmp_path / "home"
    state_dir = tmp_path / "state"
    real_file = home_root / "dev" / ".aws" / "credentials.old"
    real_file.parent.mkdir(parents=True)
    real_file.write_text("real user file\n", encoding="utf-8")

    assert main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"]) == 0
    assert main(["canaries", "remove", "--state-dir", str(state_dir)]) == 0

    assert real_file.exists()
    assert real_file.read_text(encoding="utf-8") == "real user file\n"


def test_list_shows_planted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg_dir = tmp_path / "cfg"
    _write_canaries_toml(cfg_dir, count=2)
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg_dir))

    home_root = tmp_path / "home"
    state_dir = tmp_path / "state"
    assert main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"]) == 0

    # Edit the second decoy so both "present" and "changed" statuses are exercised.
    second = home_root / "dev" / ".ssh" / "id_ed25519_backup"
    second.write_text("modified by user\n", encoding="utf-8")

    capsys.readouterr()
    assert main(["canaries", "list", "--state-dir", str(state_dir)]) == 0
    lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.strip()]
    assert len(lines) == 2
    joined = "\n".join(lines)
    assert "aws_credentials_backup" in joined
    assert "ssh_key_backup" in joined
    assert "present" in joined
    assert "changed" in joined
    assert str(home_root) not in joined

    assert main(["canaries", "list", "--state-dir", str(state_dir), "--paths"]) == 0
    lines_with_paths = [ln for ln in capsys.readouterr().out.splitlines() if ln.strip()]
    assert len(lines_with_paths) == 2
    assert str(home_root) in "\n".join(lines_with_paths)


def test_meta_records_canaries(tmp_path: Path) -> None:
    scenarios_root = tmp_path / "scenarios"
    script = scenarios_root / "benign" / "git" / "sample.sh"
    script.parent.mkdir(parents=True)
    script.write_text(
        "\n".join(
            [
                "#!/usr/bin/env bash",
                "# class: benign",
                "# family: git",
                "# user: dev",
                "# net: restricted",
                "# ai_agent: none",
                "# exfil: none",
                "# duration_s: 5-30",
                "# description: Sample",
                "true",
            ]
        ),
        encoding="utf-8",
    )

    manifest_path = tmp_path / "canaries.json"
    manifest_path.write_text(
        json.dumps(
            {
                "canaries": [
                    {"label": "aws_credentials_backup", "path": "/home/dev/.aws/credentials.old"},
                    {"label": "ssh_key_backup", "path": "/home/dev/.ssh/id_ed25519_backup"},
                ]
            }
        ),
        encoding="utf-8",
    )

    steps = plan(
        [RunSpec("benign/git/sample.sh", 1)],
        scenarios_root,
        recorded=set(),
        new_id=lambda: "run-1",
        manifest_path=manifest_path,
    )
    record_step = next(s for s in steps if s.kind == "record")
    meta_arg = next(a for a in record_step.cmd if a.startswith("META_EXTRA="))
    labels = json.loads(meta_arg.split("=", 1)[1])
    assert labels["canaries"] == ["aws_credentials_backup", "ssh_key_backup"]


def test_wrapper_keeps_arguments(tmp_path: Path) -> None:
    if shutil.which("bash") is None:
        pytest.skip("bash is not available")

    cfg_dir = tmp_path / "cfg"
    _write_canaries_toml(cfg_dir, count=3)

    d1 = tmp_path / "home_wrapper"
    d2 = tmp_path / "home_cli"
    s1 = tmp_path / "state_wrapper"
    s2 = tmp_path / "state_cli"

    env_wrapper = os.environ.copy()
    env_wrapper["LOCARD_CONFIG"] = str(cfg_dir)
    env_wrapper["LOCARD_STATE_DIR"] = str(s1)

    env_cli = os.environ.copy()
    env_cli["LOCARD_CONFIG"] = str(cfg_dir)
    env_cli["LOCARD_STATE_DIR"] = str(s2)

    p_wrapper = subprocess.run(
        ["bash", str(WRAPPER), "--home-root", str(d1), "dev", "agent"],
        cwd=EDR_ROOT,
        env=env_wrapper,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_wrapper.returncode == 0, p_wrapper.stderr

    p_cli = subprocess.run(
        [sys.executable, "-m", "locard", "canaries", "plant", "--home-root", str(d2), "dev", "agent"],
        cwd=EDR_ROOT,
        env=env_cli,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_cli.returncode == 0, p_cli.stderr

    assert _tree_files(d1) == _tree_files(d2)


def test_plant_fails_before_writing_when_state_unwritable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if os.geteuid() == 0:
        pytest.skip("root ignores directory write permissions")

    cfg_dir = tmp_path / "cfg"
    _write_canaries_toml(cfg_dir, count=3)
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg_dir))

    home_root = tmp_path / "home"
    state_dir = tmp_path / "readonly_state"
    state_dir.mkdir()
    state_dir.chmod(0o555)
    try:
        rc = main(
            ["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"]
        )
    finally:
        state_dir.chmod(0o755)

    assert rc != 0
    captured = capsys.readouterr()
    assert (captured.err or captured.out).strip()
    assert _tree_files(home_root) == {}


def test_replant_replaces_entry_for_same_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_dir = tmp_path / "cfg"
    _write_canaries_toml(cfg_dir, count=2)
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg_dir))

    home_root = tmp_path / "home"
    state_dir = tmp_path / "state"

    assert main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"]) == 0
    decoy = home_root / "dev" / ".aws" / "credentials.old"
    decoy.unlink()

    assert main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"]) == 0

    entries = _load_manifest(state_dir)
    assert len(entries) == 2
    matching = [e for e in entries if e["path"] == str(decoy)]
    assert len(matching) == 1
    assert matching[0]["inode"] == decoy.stat().st_ino


@pytest.mark.parametrize(
    "bad_manifest",
    [
        "{",
        json.dumps(
            {
                "canaries": [
                    {
                        "label": "aws_credentials_backup",
                        "path": "/home/dev/.aws/credentials.old",
                    }
                ]
            }
        ),
    ],
)
def test_corrupt_manifest_is_empty_with_warning(
    bad_manifest: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg_dir = tmp_path / "cfg"
    toml_path = _write_canaries_toml(cfg_dir, count=2)
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg_dir))

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    manifest_path = state_dir / "canaries.json"
    manifest_path.write_text(bad_manifest, encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        rules = load_canary_rules(toml_path, manifest_path=manifest_path)
    assert any(rec.levelno >= logging.WARNING for rec in caplog.records)
    assert rules.by_path == {}
    assert rules.by_inode == {}

    capsys.readouterr()
    assert main(["canaries", "list", "--state-dir", str(state_dir)]) == 0
    list_cap = capsys.readouterr()
    assert "warning" in list_cap.err.lower()
    assert list_cap.out.strip() == ""

    main(["canaries", "remove", "--state-dir", str(state_dir)])  # exit code: see test_remove_refuses_corrupt_manifest (A1)
    remove_cap = capsys.readouterr()
    assert "warning" in remove_cap.err.lower()


def test_remove_without_manifest_says_nothing_planted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "state"
    rc = main(["canaries", "remove", "--state-dir", str(state_dir)])
    assert rc == 0
    assert "nothing planted" in capsys.readouterr().out.lower()


def test_manifest_world_readable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_dir = tmp_path / "cfg"
    _write_canaries_toml(cfg_dir, count=2)
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg_dir))

    home_root = tmp_path / "home"
    state_dir = tmp_path / "state"
    rc = main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"])
    assert rc == 0
    assert ((state_dir / "canaries.json").stat().st_mode & 0o777) == 0o644


def test_plant_refuses_symlinked_parent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg_dir = tmp_path / "cfg"
    _write_canaries_toml(cfg_dir, count=2)
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg_dir))

    outside = tmp_path / "outside"
    outside.mkdir()
    home_root = tmp_path / "home"
    dev_home = home_root / "dev"
    dev_home.mkdir(parents=True)
    (dev_home / ".aws").symlink_to(outside)

    state_dir = tmp_path / "state"
    rc = main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"])
    assert rc == 0

    assert not (outside / "credentials.old").exists()
    captured = capsys.readouterr()
    combined = (captured.out + "\n" + captured.err).lower()
    assert "symlink" in combined or "skip" in combined or "warning" in combined

    entries = _load_manifest(state_dir)
    assert [e["label"] for e in entries] == ["ssh_key_backup"]


def _corrupt_manifest_setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    cfg_dir = tmp_path / "cfg"
    _write_canaries_toml(cfg_dir, count=3)
    monkeypatch.setenv("LOCARD_CONFIG", str(cfg_dir))
    return tmp_path / "home", tmp_path / "state", tmp_path / "state" / "canaries.json"


def test_remove_refuses_corrupt_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A1: a corrupt manifest must stop ``remove`` (it used to rewrite it as empty and forget decoys)."""
    home_root, state_dir, manifest = _corrupt_manifest_setup(tmp_path, monkeypatch)
    assert main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"]) == 0
    manifest.write_bytes(b"{")
    decoys_before = _tree_files(home_root)
    capsys.readouterr()

    rc = main(["canaries", "remove", "--state-dir", str(state_dir)])

    cap = capsys.readouterr()
    assert rc != 0
    lines = [ln for ln in (cap.out + cap.err).splitlines() if ln.strip()]
    assert len(lines) == 1
    assert str(manifest) in lines[0]
    assert manifest.read_bytes() == b"{"
    assert _tree_files(home_root) == decoys_before


def test_plant_refuses_corrupt_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A1: ``plant`` must not overwrite a corrupt manifest with only the new decoys."""
    home_root, state_dir, manifest = _corrupt_manifest_setup(tmp_path, monkeypatch)
    state_dir.mkdir()
    manifest.write_bytes(b"{")

    rc = main(["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "dev"])

    capsys.readouterr()
    assert rc != 0
    assert manifest.read_bytes() == b"{"
    assert not home_root.exists() or _tree_files(home_root) == {}


def test_plant_records_decoys_before_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A2: planting for the 2nd user fails (its home is a regular file, so mkdir raises); the
    1st user's decoys are already on disk and must be in the manifest (else remove can't find them)."""
    home_root, state_dir, _manifest = _corrupt_manifest_setup(tmp_path, monkeypatch)
    home_root.mkdir()
    (home_root / "second").write_text("not a directory\n", encoding="utf-8")

    rc = main(
        ["canaries", "plant", "--home-root", str(home_root), "--state-dir", str(state_dir), "first", "second"]
    )

    assert rc != 0
    entries = _load_manifest(state_dir)
    assert {e["user"] for e in entries} == {"first"}
    assert len(entries) == 3
    for entry in entries:
        assert Path(entry["path"]).is_file()
