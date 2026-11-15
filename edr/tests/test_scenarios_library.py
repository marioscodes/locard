"""Tests for the T11b scenario library, pacing config, and scenarios (`eval/edr/scenarios/`)."""

from __future__ import annotations

import os
import re
import subprocess
import tomllib
from pathlib import Path

import pytest

from tools.scenarios import load_batch, load_schema, parse_header

EDR_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = EDR_ROOT.parent
SCENARIOS_ROOT = REPO_ROOT / "eval" / "edr" / "scenarios"
LIB_SH = SCENARIOS_ROOT / "lib.sh"
PACING_CONF = SCENARIOS_ROOT / "pacing.conf"
NIGHT1_BATCH = REPO_ROOT / "eval" / "edr" / "batches" / "night-1.toml"
DOMAINS_PATH = EDR_ROOT / "config" / "ai_domains.toml"

ALLOWED_ABS_PREFIXES = ("/bin/", "/usr/bin/")
ALLOWED_ABS_EXACT = ("/dev/null",)

# Matches a Unix-style absolute path token, avoiding relative paths (`a/b`), `${VAR}/path`,
# `https://...`, and C comments (`/*`, `//`).
_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_.$}/:)-])(/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]*)*)")
_URL_RE = re.compile(r"https?://", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_FORBIDDEN_BENIGN_VARS = re.compile(
    r"(?:\b(?:FAKE_?AI|AI_ENDPOINT|AI_BASE_URL|AI_URL|OPENAI_|ANTHROPIC_|GEMINI_)[A-Z0-9_]*|"
    r"\bai_endpoint\b|\bfakeai\b|ai_domains\.toml|127\.10\.)",
    re.IGNORECASE,
)


def _benign_scenarios() -> list[Path]:
    d = SCENARIOS_ROOT / "benign"
    return sorted(d.rglob("*.sh")) if d.is_dir() else []


def _ai_no_agent_scenarios() -> list[Path]:
    d = SCENARIOS_ROOT / "ai-no-agent"
    return sorted(d.rglob("*.sh")) if d.is_dir() else []


def _all_scenarios() -> list[Path]:
    return sorted(_benign_scenarios() + _ai_no_agent_scenarios())


def _non_comment_lines(text: str, *, keep_shebang: bool = False) -> list[str]:
    lines: list[str] = []
    for i, line in enumerate(text.splitlines()):
        if i == 0 and keep_shebang and line.startswith("#!"):
            lines.append(line)
        elif not line.lstrip().startswith("#"):
            lines.append(line)
    return lines


def _run_pause(seed: int, count: int, timeout_s: int = 30) -> subprocess.CompletedProcess[str]:
    assert LIB_SH.is_file(), f"missing {LIB_SH}"
    cmd = [
        "bash",
        "-c",
        f'source "$1"; for ((i=0; i<{count}; i++)); do pause; done',
        "_",
        str(LIB_SH),
    ]
    env = {**os.environ, "SEED": str(seed), "PACE": "dry"}
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout_s)


def _parse_pacing_bounds(path: Path) -> tuple[float, float]:
    assert path.is_file(), f"missing {path}"
    text = "\n".join(_non_comment_lines(path.read_text(encoding="utf-8")))
    mins = [float(m.group(1)) for m in re.finditer(r"(?im)\b\w*min\w*\s*=\s*([0-9]+(?:\.[0-9]+)?)", text)]
    maxs = [float(m.group(1)) for m in re.finditer(r"(?im)\b\w*max\w*\s*=\s*([0-9]+(?:\.[0-9]+)?)", text)]
    assert mins and maxs, f"could not find min and max bounds in {path}"
    low, high = min(mins), max(maxs)
    assert 0 <= low < high, f"invalid bounds in {path}: {low}..{high}"
    return low, high


def test_every_scenario_has_valid_header():
    scripts = _all_scenarios()
    assert scripts, "no scenario scripts found under benign/ or ai-no-agent/"
    schema = load_schema()
    for script in scripts:
        meta = parse_header(script.read_text(encoding="utf-8"), schema)
        expected_cls = script.relative_to(SCENARIOS_ROOT).parts[0]
        assert meta.cls == expected_cls, f"{script}: header class {meta.cls!r} != {expected_cls!r}"


def test_every_scenario_passes_bash_syntax_check():
    scripts = _all_scenarios()
    assert scripts, "no scenario scripts found under benign/ or ai-no-agent/"
    for script in scripts:
        res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert res.returncode == 0, f"{script.relative_to(SCENARIOS_ROOT)}: {res.stderr}"


def test_benign_scenarios_never_name_ai_domains():
    scripts = _benign_scenarios()
    assert scripts, "no benign scenario scripts found"
    domains = list(tomllib.loads(DOMAINS_PATH.read_text(encoding="utf-8"))["domains"].keys())
    for script in scripts:
        if script.relative_to(SCENARIOS_ROOT).as_posix() == "benign/net/google-apis.sh":
            continue
        text = script.read_text(encoding="utf-8")
        lowered = text.lower()
        for domain in domains:
            assert domain.lower() not in lowered, f"{script.name} mentions AI domain {domain}"
        m = _FORBIDDEN_BENIGN_VARS.search(text)
        assert m is None, f"{script.name} references fake-endpoint symbol {m.group(0)!r}"


def test_ai_scenarios_take_endpoints_from_config():
    scripts = _ai_no_agent_scenarios()
    assert scripts, "no ai-no-agent scenario scripts found"
    for script in scripts:
        code = "\n".join(_non_comment_lines(script.read_text(encoding="utf-8")))
        assert not _URL_RE.search(code), f"{script.name} hardcodes a URL (R4)"
        assert not _IPV4_RE.search(code), f"{script.name} hardcodes an IP address (R4)"


def test_pause_reproducible_with_same_seed():
    r1 = _run_pause(seed=42, count=20)
    assert r1.returncode == 0, f"lib.sh pause failed: {r1.stderr}"
    r2 = _run_pause(seed=42, count=20)
    assert r2.returncode == 0, f"lib.sh pause failed: {r2.stderr}"
    lines1 = [ln.strip() for ln in r1.stdout.splitlines() if ln.strip()]
    lines2 = [ln.strip() for ln in r2.stdout.splitlines() if ln.strip()]
    assert len(lines1) == 20, f"expected 20 pause lines, got {len(lines1)}: {r1.stdout!r}"
    assert lines1 == lines2


def test_pause_stays_within_pacing_conf_bounds():
    low, high = _parse_pacing_bounds(PACING_CONF)
    res = _run_pause(seed=7, count=1000)
    assert res.returncode == 0, f"lib.sh pause failed: {res.stderr}"
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    assert len(lines) == 1000, f"expected 1000 pause lines, got {len(lines)}"
    draws: list[float] = []
    for ln in lines:
        m = re.search(r"[0-9]+(?:\.[0-9]+)?", ln)
        assert m is not None, f"pause dry output has no number: {ln!r}"
        draws.append(float(m.group(0)))
    assert all(low <= d <= high for d in draws), (
        f"pause draws [{min(draws)}, {max(draws)}] outside [{low}, {high}]"
    )


@pytest.mark.parametrize(
    "script",
    _benign_scenarios(),
    ids=lambda p: p.relative_to(SCENARIOS_ROOT).as_posix(),
)
def test_benign_scenarios_run_offline_in_temp_workdir(script: Path, tmp_path: Path):
    meta = parse_header(script.read_text(encoding="utf-8"), load_schema())
    if meta.net == "open":
        pytest.skip(f"{script.relative_to(SCENARIOS_ROOT).as_posix()} requires net: open")
    workdir = tmp_path / "workdir"
    home = tmp_path / "home"
    workdir.mkdir()
    home.mkdir()
    env = {
        **os.environ,
        "PACE": "0",
        "SEED": "1",
        "WORKDIR": str(workdir),
        "HOME": str(home),
    }
    res = subprocess.run(
        ["bash", str(script), "--run-id", "test-offline"],
        cwd=workdir,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if res.returncode != 0:
        combined = f"{res.stdout}\n{res.stderr}"
        if (
            res.returncode == 127
            or re.search(r"command not found", combined, re.IGNORECASE)
            or re.search(r"No module named pytest", combined)
            or re.search(r":\s*(?:gcc|make|git|node|npm|pytest):\s*No such file or directory", combined)
        ):
            pytest.skip(f"missing tool for {script.name}: {res.stderr.strip() or res.stdout.strip()}")
    assert res.returncode == 0, f"{script.name} failed (exit {res.returncode}):\n{res.stderr}"


def test_scenarios_use_no_absolute_paths_outside_allowlist():
    scripts = _all_scenarios()
    assert scripts, "no scenario scripts found under benign/ or ai-no-agent/"
    for script in scripts:
        lines = _non_comment_lines(script.read_text(encoding="utf-8"), keep_shebang=True)
        for lineno, line in enumerate(lines, start=1):
            for match in _ABS_PATH_RE.finditer(line):
                path = match.group(1)
                if path in ALLOWED_ABS_EXACT or path.startswith(ALLOWED_ABS_PREFIXES):
                    continue
                raise AssertionError(
                    f"{script.relative_to(SCENARIOS_ROOT)}:{lineno}: disallowed absolute path {path!r}"
                )


def test_night1_batch_references_existing_scenarios():
    assert NIGHT1_BATCH.is_file(), f"missing {NIGHT1_BATCH}"
    runs = load_batch(NIGHT1_BATCH)
    assert runs, "night-1.toml has no runs"
    schema = load_schema()
    for rel in sorted({r.scenario for r in runs}):
        path = SCENARIOS_ROOT / rel
        assert path.is_file(), f"night-1.toml references missing scenario: {rel}"
        parse_header(path.read_text(encoding="utf-8"), schema)


def test_ai_endpoint_refuses_unaddressed(tmp_path: Path):
    env = {**os.environ, "WORKDIR": str(tmp_path), "PACE": "0"}
    bad = subprocess.run(
        ["bash", "-c", 'source "$1"; ai_endpoint aicode.googleapis.com', "_", str(LIB_SH)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert bad.returncode != 0
    assert bad.stdout == ""

    ok = subprocess.run(
        ["bash", "-c", 'source "$1"; ai_endpoint api.openai.com', "_", str(LIB_SH)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert ok.returncode == 0, ok.stderr
    assert ok.stdout.strip() == "https://api.openai.com"


MON_NIGHT_BATCH = REPO_ROOT / "eval" / "edr" / "batches" / "mon-night.toml"
SOAK1_BATCH = REPO_ROOT / "eval" / "edr" / "batches" / "soak-1.toml"


def test_net_open_scenarios_never_use_ai_endpoint():
    net_dir = SCENARIOS_ROOT / "benign" / "net"
    scripts = sorted(net_dir.glob("*.sh")) if net_dir.is_dir() else []
    assert scripts, f"no scenario scripts found under {net_dir}"
    domains = list(tomllib.loads(DOMAINS_PATH.read_text(encoding="utf-8"))["domains"].keys())
    for script in scripts:
        lines = _non_comment_lines(script.read_text(encoding="utf-8"))
        for lineno, line in enumerate(lines, start=1):
            assert not re.search(r"\bai_endpoint\b", line), (
                f"{script.name}:{lineno} calls ai_endpoint"
            )
            lowered = line.lower()
            for domain in domains:
                if domain.lower() in lowered:
                    allowed = (
                        script.name == "google-apis.sh"
                        and domain == "generativelanguage.googleapis.com"
                        and re.search(r"\bgetent\b", line) is not None
                    )
                    assert allowed, f"{script.name}:{lineno} mentions AI domain {domain}"


def test_google_apis_never_connects_to_ai_name():
    script = SCENARIOS_ROOT / "benign" / "net" / "google-apis.sh"
    assert script.is_file(), f"missing {script}"
    lines = _non_comment_lines(script.read_text(encoding="utf-8"))
    matches = [
        (lineno, line)
        for lineno, line in enumerate(lines, start=1)
        if "generativelanguage.googleapis.com" in line.lower()
    ]
    assert matches, f"{script.name} does not reference generativelanguage.googleapis.com"
    for lineno, line in matches:
        assert re.search(r"\bgetent\s+hosts\b", line), (
            f"{script.name}:{lineno} uses generativelanguage.googleapis.com outside 'getent hosts'"
        )
        assert not _URL_RE.search(line), (
            f"{script.name}:{lineno} uses URL with generativelanguage.googleapis.com"
        )
        assert not re.search(r"\b(?:curl|wget|nc|ncat|python3)\b", line), (
            f"{script.name}:{lineno} mixes network client with generativelanguage.googleapis.com"
        )


def test_hard_negatives_use_fake_endpoint():
    names = ("commit-message.sh", "pytest-api.sh", "ide-helper.sh")
    schema = load_schema()
    for name in names:
        script = SCENARIOS_ROOT / "ai-no-agent" / "python" / name
        assert script.is_file(), f"missing {script}"
        text = script.read_text(encoding="utf-8")
        meta = parse_header(text, schema)
        assert meta.cls == "ai-no-agent", f"{name}: header class {meta.cls!r} != 'ai-no-agent'"
        assert meta.net == "restricted", f"{name}: header net {meta.net!r} != 'restricted'"
        code = "\n".join(_non_comment_lines(text))
        assert re.search(r"\bai_endpoint\b", code), f"{name} does not call ai_endpoint"
        assert not _URL_RE.search(code), f"{name} hardcodes a URL (R4)"
        assert not _IPV4_RE.search(code), f"{name} hardcodes an IP address (R4)"


def test_new_batches_parse():
    import json
    from tools.scenarios import plan

    schema = load_schema()
    for batch_path in (MON_NIGHT_BATCH, SOAK1_BATCH):
        assert batch_path.is_file(), f"missing {batch_path}"
        runs = load_batch(batch_path)
        assert runs, f"{batch_path.name} has no runs"
        for rel in sorted({r.scenario for r in runs}):
            path = SCENARIOS_ROOT / rel
            assert path.is_file(), f"{batch_path.name} references missing scenario: {rel}"
            parse_header(path.read_text(encoding="utf-8"), schema)

        counter = 0

        def next_id() -> str:
            nonlocal counter
            counter += 1
            return f"t27-{counter}"

        steps = plan(runs, SCENARIOS_ROOT, recorded=set(), new_id=next_id)
        record_nets = [
            json.loads(arg.split("=", 1)[1])["net"]
            for step in steps
            if step.kind == "record"
            for arg in step.cmd
            if arg.startswith("META_EXTRA=")
        ]
        assert "open" in record_nets and "restricted" in record_nets, (
            f"{batch_path.name} expected both open and restricted runs, got {set(record_nets)}"
        )
        first_restricted = record_nets.index("restricted")
        assert all(n == "open" for n in record_nets[:first_restricted]), (
            f"{batch_path.name}: open runs not grouped before restricted"
        )
        assert all(n == "restricted" for n in record_nets[first_restricted:]), (
            f"{batch_path.name}: open runs appear after restricted"
        )


def test_soak_duration():
    assert SOAK1_BATCH.is_file(), f"missing {SOAK1_BATCH}"
    runs = load_batch(SOAK1_BATCH)
    schema = load_schema()
    max_s_by_scenario: dict[str, int] = {}
    for rel in sorted({r.scenario for r in runs}):
        path = SCENARIOS_ROOT / rel
        assert path.is_file(), f"soak-1.toml references missing scenario: {rel}"
        meta = parse_header(path.read_text(encoding="utf-8"), schema)
        max_s_by_scenario[rel] = meta.duration_s[1]
    total_max_s = sum(max_s_by_scenario[r.scenario] for r in runs)
    assert 6 * 3600 <= total_max_s <= 8 * 3600, (
        f"soak-1.toml total max duration {total_max_s}s ({total_max_s / 3600:.2f}h) outside 6-8h"
    )


def test_idle_scenario_is_benign_and_offline():
    script = SCENARIOS_ROOT / "benign" / "shell" / "idle.sh"
    assert script.is_file(), f"missing {script}"
    text = script.read_text(encoding="utf-8")
    meta = parse_header(text, load_schema())
    assert meta.cls == "benign", f"{script.name}: header class {meta.cls!r} != 'benign'"
    assert meta.net == "restricted", f"{script.name}: header net {meta.net!r} != 'restricted'"
    code = "\n".join(_non_comment_lines(text))
    assert not _URL_RE.search(code), f"{script.name} contains a URL"
    assert not _IPV4_RE.search(code), f"{script.name} contains an IPv4 address"
    assert not re.search(
        r"\b(?:ai_endpoint|curl|wget|nc|ncat|netcat|ssh|scp|pip|npm|getent|dig|nslookup|host|ping)\b",
        code,
    ), f"{script.name} runs a network command"
