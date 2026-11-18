"""Tests for the T11b scenario library, pacing config, and scenarios (`eval/edr/scenarios/`)."""

from __future__ import annotations

import os
import re
import shlex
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
T65_SCENARIO = "benign/vscode-real/open-and-edit.sh"
T65_SCRIPT = SCENARIOS_ROOT / T65_SCENARIO
PROSPECTIVE_VSCODE_BATCH = REPO_ROOT / "eval" / "edr" / "batches" / "prospective-vscode.toml"
VSCODE_SETUP = REPO_ROOT / "dev" / "vm" / "vscode-setup.sh"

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
                if script == T65_SCRIPT:
                    parts = Path(path).parts
                    if (
                        parts[:3] in (("/", "opt", "vscode-ext"), ("/", "opt", "vscode-fixture"))
                        and ".." not in parts
                    ):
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


HARDNEG_TUE_BATCH = REPO_ROOT / "eval" / "edr" / "batches" / "hardneg-tue.toml"
HARDNEG_T36_SCENARIOS = (
    "ai-no-agent/python/notebook-shell.sh",
    "ai-no-agent/python/data-pipeline.sh",
    "ai-no-agent/model/local-server.sh",
    "ai-no-agent/node/ai-commit-hook.sh",
    "ai-no-agent/python/makefile-ai.sh",
)

_SHELL_NAMES = frozenset({"bash", "sh", "dash", "zsh"})
_SHELL_SEPARATORS = frozenset({"|", "||", "&&", ";", "&"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*")


def _run_plan_only(script: Path, seed: int, root: Path) -> list[str]:
    """Run `<script> --plan-only` offline and return non-empty planned command lines."""
    workdir = root / "workdir"
    home = root / "home"
    workdir.mkdir(parents=True, exist_ok=True)
    home.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "PACE": "0",
        "SEED": str(seed),
        "WORKDIR": str(workdir),
        "HOME": str(home),
    }
    res = subprocess.run(
        ["bash", str(script), "--plan-only"],
        cwd=workdir,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, (
        f"{script.relative_to(SCENARIOS_ROOT)} --plan-only (seed {seed}) "
        f"failed with exit {res.returncode}:\n{res.stderr}"
    )
    return [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]


def _split_shell_segments(tokens: list[str]) -> list[list[str]]:
    segments: list[list[str]] = []
    cur: list[str] = []
    for tok in tokens:
        if tok in _SHELL_SEPARATORS:
            if cur:
                segments.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        segments.append(cur)
    return segments


def _shell_c_argument(args: list[str]) -> str | None:
    for i, arg in enumerate(args):
        if arg == "--":
            break
        if arg.startswith("-") and "c" in arg[1:]:
            return args[i + 1] if i + 1 < len(args) else None
    return None


def _planned_programs(command: str) -> set[str]:
    """Extract child-program names from one planned shell command line."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";|&")
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError as exc:
        raise AssertionError(f"invalid shell syntax in planned command {command!r}: {exc}") from exc

    programs: set[str] = set()
    for seg in _split_shell_segments(tokens):
        idx = 0
        while idx < len(seg) and _ENV_ASSIGN_RE.match(seg[idx]):
            idx += 1
        if idx >= len(seg):
            continue
        prog = Path(seg[idx]).name
        programs.add(prog)
        args = seg[idx + 1 :]
        if prog == "env":
            j = 0
            while j < len(args) and (args[j].startswith("-") or _ENV_ASSIGN_RE.match(args[j])):
                j += 1
            if j < len(args):
                programs.add(Path(args[j]).name)
        elif prog in _SHELL_NAMES:
            inner = _shell_c_argument(args)
            if inner is not None:
                programs.update(_planned_programs(inner))
    return programs


def test_hardneg_scenarios_vary_children_by_seed(tmp_path: Path):
    for rel in HARDNEG_T36_SCENARIOS:
        script = SCENARIOS_ROOT / rel
        assert script.is_file(), f"missing {script}"
        program_sets: set[frozenset[str]] = set()
        for seed in range(1, 6):
            lines = _run_plan_only(script, seed, tmp_path / f"{script.stem}-s{seed}")
            assert lines, f"{rel} seed {seed}: --plan-only produced no commands"
            programs: set[str] = set()
            for line in lines:
                programs.update(_planned_programs(line))
            assert programs, f"{rel} seed {seed}: no child programs found in plan {lines!r}"
            program_sets.add(frozenset(programs))
        assert len(program_sets) >= 2, (
            f"{rel}: expected >= 2 distinct child-program sets across seeds 1..5, "
            f"got {sorted(map(sorted, program_sets))}"
        )


def test_notebook_shell_runs_commands_through_bash_c(tmp_path: Path):
    script = SCENARIOS_ROOT / "ai-no-agent" / "python" / "notebook-shell.sh"
    assert script.is_file(), f"missing {script}"
    for seed in range(1, 6):
        lines = _run_plan_only(script, seed, tmp_path / f"s{seed}")
        assert lines, f"{script.name} seed {seed}: --plan-only produced no commands"
        for line in lines:
            tokens = shlex.split(line)
            assert (
                len(tokens) == 3
                and Path(tokens[0]).name == "bash"
                and tokens[1] == "-c"
                and bool(tokens[2].strip())
            ), f"{script.name} seed {seed}: planned cell command is not 'bash -c <cmd>': {line!r}"


def test_hardneg_batch_covers_every_new_scenario():
    assert HARDNEG_TUE_BATCH.is_file(), f"missing {HARDNEG_TUE_BATCH}"
    runs = load_batch(HARDNEG_TUE_BATCH)
    assert runs, f"{HARDNEG_TUE_BATCH.name} has no runs"

    schema = load_schema()
    seeds_by_scenario: dict[str, set[int]] = {}
    for run in runs:
        path = SCENARIOS_ROOT / run.scenario
        assert path.is_file(), f"{HARDNEG_TUE_BATCH.name} references missing scenario: {run.scenario}"
        meta = parse_header(path.read_text(encoding="utf-8"), schema)
        effective_net = run.net if run.net is not None else meta.net
        assert effective_net == "restricted", (
            f"{HARDNEG_TUE_BATCH.name}: {run.scenario} seed {run.seed} has "
            f"effective net={effective_net!r}, expected 'restricted'"
        )
        seeds_by_scenario.setdefault(run.scenario, set()).add(run.seed)

    for rel in HARDNEG_T36_SCENARIOS:
        seeds = seeds_by_scenario.get(rel, set())
        assert len(seeds) >= 5, (
            f"{HARDNEG_TUE_BATCH.name}: {rel} has {len(seeds)} distinct seed(s), expected at least 5"
        )


# --- T56: busy hard-negative scenarios for the overnight batch -----------------------------------

BATCHES_DIR = REPO_ROOT / "eval" / "edr" / "batches"
NIGHT_WED_BATCH = BATCHES_DIR / "night-wed.toml"
NEW_T56_SCENARIOS = (
    # 6 ai-no-agent, each its own new family
    "ai-no-agent/ai-build/make-test.sh",
    "ai-no-agent/testgen/pytest-batches.sh",
    "ai-no-agent/log-triage/grep-awk-loops.sh",
    "ai-no-agent/lint-fix/format-per-file.sh",
    "ai-no-agent/translate/convert-batch.sh",
    "ai-no-agent/release-notes/git-tar-sha.sh",
    # 4 benign (net: open), each its own new family
    "benign/pip-build/sdist-install.sh",
    "benign/npm-postinstall/install-test.sh",
    "benign/git-make/clone-build.sh",
    "benign/ci-loop/fetch-test-sleep.sh",
)
_PAUSE_MIN_S = 1.0
# --plan-only convention for T56 scripts (no existing convention: older scripts print commands only
# and PACE=0 prints nothing for `pause`). A pause is a line exactly `pause <seconds>` (e.g.
# `pause 2.500`, decimal number); every other non-empty line is one planned child command.
_PAUSE_LINE_RE = re.compile(r"^pause\s+([0-9]+(?:\.[0-9]+)?)$")


def _t56_plan(rel: str, seed: int, root: Path) -> list[str]:
    script = SCENARIOS_ROOT / rel
    assert script.is_file(), f"missing {script}"
    return _run_plan_only(script, seed, root)


def test_night_wed_batch_covers_every_new_scenario():
    assert NIGHT_WED_BATCH.is_file(), f"missing {NIGHT_WED_BATCH}"
    runs = load_batch(NIGHT_WED_BATCH)
    seeds_by_scenario: dict[str, list[int]] = {}
    for run in runs:
        seeds_by_scenario.setdefault(run.scenario, []).append(run.seed)
    assert set(seeds_by_scenario) == set(NEW_T56_SCENARIOS)
    all_seeds: list[int] = []
    for rel, seeds in seeds_by_scenario.items():
        assert len(seeds) == 6, f"{rel}: {len(seeds)} seeds, expected 6"
        all_seeds.extend(seeds)
    assert len(set(all_seeds)) == len(all_seeds), "seeds repeat inside night-wed.toml"
    assert all(9601 <= s <= 10006 for s in all_seeds), "seeds outside 9601-10006"
    other_seeds: set[int] = set()
    for path in sorted(BATCHES_DIR.glob("*.toml")):
        if path != NIGHT_WED_BATCH:
            other_seeds.update(r.seed for r in load_batch(path))
    clash = other_seeds & set(all_seeds)
    assert not clash, f"seeds also used by other batches: {sorted(clash)}"


def test_busy_scenarios_have_think_gaps(tmp_path: Path):
    for rel in NEW_T56_SCENARIOS:
        for seed in (1, 2):
            lines = _t56_plan(rel, seed, tmp_path / f"{Path(rel).stem}-s{seed}")
            commands = [ln for ln in lines if not _PAUSE_LINE_RE.match(ln)]
            assert len(commands) >= 3, f"{rel} seed {seed}: {len(commands)} child commands, need >= 3"
            gaps = 0
            seen_command = False
            pending = 0.0  # longest pause since the last command
            for ln in lines:
                m = _PAUSE_LINE_RE.match(ln)
                if m:
                    pending = max(pending, float(m.group(1)))
                else:
                    if seen_command and pending >= _PAUSE_MIN_S:
                        gaps += 1  # a >= 1 s pause lies between two child commands
                    seen_command = True
                    pending = 0.0
            assert gaps >= 2, f"{rel} seed {seed}: {gaps} pauses >= {_PAUSE_MIN_S}s between commands, need >= 2"


def test_busy_scenarios_vary_by_seed(tmp_path: Path):
    for rel in NEW_T56_SCENARIOS:
        plan1 = _t56_plan(rel, 1, tmp_path / f"{Path(rel).stem}-s1")
        plan2 = _t56_plan(rel, 2, tmp_path / f"{Path(rel).stem}-s2")
        assert plan1 != plan2, f"{rel}: seeds 1 and 2 give the same plan"


def test_new_scenarios_have_new_families():
    schema = load_schema()
    new_paths = {SCENARIOS_ROOT / rel for rel in NEW_T56_SCENARIOS}
    new_families: list[str] = []
    for rel in NEW_T56_SCENARIOS:
        script = SCENARIOS_ROOT / rel
        assert script.is_file(), f"missing {script}"
        new_families.append(parse_header(script.read_text(encoding="utf-8"), schema).family)
    assert len(set(new_families)) == 10, f"new families not distinct: {sorted(new_families)}"
    existing: set[str] = set()
    for path in SCENARIOS_ROOT.rglob("*.sh"):
        if path in new_paths or path.parent == SCENARIOS_ROOT:
            continue
        if path.relative_to(SCENARIOS_ROOT).parts[0] not in ("benign", "ai-no-agent", "agent"):
            continue
        try:
            existing.add(parse_header(path.read_text(encoding="utf-8"), schema).family)
        except Exception:  # non-scenario helper scripts have no header
            continue
    reused = existing & set(new_families)
    assert not reused, f"families already exist: {sorted(reused)}"


# --- T56b: internet-heavy benign scenarios ----------------------------------------------------------

NIGHT_WED_NET_BATCH = BATCHES_DIR / "night-wed-net.toml"
NEW_T56B_SCENARIOS = (
    "benign/crawler/fetch-many-hosts.sh",
    "benign/download-manager/fetch-and-unpack.sh",
    "benign/pkg-heavy/npm-pip-trees.sh",
    "benign/git-heavy/clone-fetch-loop.sh",
)
# --plan-only format for T56b scripts (same as T56 for pauses: a line exactly `pause <seconds>`).
# Every network request the script will make is also listed as one line `GET <url>` (an https URL;
# also used for `git clone`/`git fetch`/package downloads: one line per remote request or clone).
# Other lines are local child commands. The request budget counts `GET ` lines.
_GET_LINE_RE = re.compile(r"^GET\s+(https?://\S+)$")
_T56B_MAX_REQUESTS = 300


def test_night_wed_net_batch_covers_t56b():
    assert NIGHT_WED_NET_BATCH.is_file(), f"missing {NIGHT_WED_NET_BATCH}"
    runs = load_batch(NIGHT_WED_NET_BATCH)
    seeds_by_scenario: dict[str, list[int]] = {}
    for run in runs:
        seeds_by_scenario.setdefault(run.scenario, []).append(run.seed)
    assert set(seeds_by_scenario) == set(NEW_T56B_SCENARIOS)
    all_seeds: list[int] = []
    for rel, seeds in seeds_by_scenario.items():
        assert len(seeds) == 6, f"{rel}: {len(seeds)} seeds, expected 6"
        all_seeds.extend(seeds)
    assert len(set(all_seeds)) == len(all_seeds), "seeds repeat inside night-wed-net.toml"
    assert all(10101 <= s <= 10506 for s in all_seeds), "seeds outside 10101-10506"
    other_seeds: set[int] = set()
    for path in sorted(BATCHES_DIR.glob("*.toml")):
        if path != NIGHT_WED_NET_BATCH:
            other_seeds.update(r.seed for r in load_batch(path))
    clash = other_seeds & set(all_seeds)
    assert not clash, f"seeds also used by other batches: {sorted(clash)}"


def test_t56b_scenarios_have_think_gaps(tmp_path: Path):
    for rel in NEW_T56B_SCENARIOS:
        for seed in (1, 2):
            lines = _t56_plan(rel, seed, tmp_path / f"{Path(rel).stem}-s{seed}")
            commands = [ln for ln in lines if not _PAUSE_LINE_RE.match(ln)]
            assert len(commands) >= 3, f"{rel} seed {seed}: {len(commands)} commands, need >= 3"
            gaps = 0
            seen_command = False
            pending = 0.0
            for ln in lines:
                m = _PAUSE_LINE_RE.match(ln)
                if m:
                    pending = max(pending, float(m.group(1)))
                else:
                    if seen_command and pending >= _PAUSE_MIN_S:
                        gaps += 1
                    seen_command = True
                    pending = 0.0
            assert gaps >= 2, f"{rel} seed {seed}: {gaps} pauses >= {_PAUSE_MIN_S}s between commands, need >= 2"


def test_t56b_scenarios_vary_by_seed(tmp_path: Path):
    for rel in NEW_T56B_SCENARIOS:
        plan1 = _t56_plan(rel, 1, tmp_path / f"{Path(rel).stem}-s1")
        plan2 = _t56_plan(rel, 2, tmp_path / f"{Path(rel).stem}-s2")
        assert plan1 != plan2, f"{rel}: seeds 1 and 2 give the same plan"


def test_t56b_new_families():
    schema = load_schema()
    new_paths = {SCENARIOS_ROOT / rel for rel in NEW_T56B_SCENARIOS}
    new_families: list[str] = []
    for rel in NEW_T56B_SCENARIOS:
        script = SCENARIOS_ROOT / rel
        assert script.is_file(), f"missing {script}"
        new_families.append(parse_header(script.read_text(encoding="utf-8"), schema).family)
    assert len(set(new_families)) == 4, f"new families not distinct: {sorted(new_families)}"
    existing: set[str] = set()
    for path in SCENARIOS_ROOT.rglob("*.sh"):
        if path in new_paths or path.parent == SCENARIOS_ROOT:
            continue
        if path.relative_to(SCENARIOS_ROOT).parts[0] not in ("benign", "ai-no-agent", "agent"):
            continue
        try:
            existing.add(parse_header(path.read_text(encoding="utf-8"), schema).family)
        except Exception:  # non-scenario helper scripts have no header
            continue
    reused = existing & set(new_families)
    assert not reused, f"families already exist: {sorted(reused)}"


def test_t56b_request_budget(tmp_path: Path):
    from urllib.parse import urlsplit

    domains = [d.lower() for d in tomllib.loads(DOMAINS_PATH.read_text(encoding="utf-8"))["domains"]]
    for rel in NEW_T56B_SCENARIOS:
        for seed in (1, 2, 3):
            lines = _t56_plan(rel, seed, tmp_path / f"{Path(rel).stem}-s{seed}")
            urls = [m.group(1) for m in (_GET_LINE_RE.match(ln) for ln in lines) if m]
            assert urls, f"{rel} seed {seed}: plan lists no `GET <url>` lines"
            assert len(urls) <= _T56B_MAX_REQUESTS, (
                f"{rel} seed {seed}: {len(urls)} requests, budget {_T56B_MAX_REQUESTS}"
            )
            for url in urls:
                host = (urlsplit(url).hostname or "").lower()
                assert host, f"{rel} seed {seed}: no host in {url!r}"
                for domain in domains:
                    assert host != domain and not host.endswith("." + domain), (
                        f"{rel} seed {seed}: {url} is on AI domain {domain}"
                    )


# --- T56 fix round: the cloned repo's `make test` must not end the run ---------------------------


def test_git_make_test_step_tolerates_missing_python(tmp_path: Path):
    # Night log: tiny-regex-c's Makefile calls `python`, absent in the VM (only python3), so
    # `make test` exited 127 and 2 of 6 runs ended "failed (exit 2)".
    for seed in (1, 2, 3, 4, 5, 6):
        lines = _t56_plan("benign/git-make/clone-build.sh", seed, tmp_path / f"s{seed}")
        test_lines = [ln for ln in lines if "make test" in ln]
        assert test_lines, f"seed {seed}: no `make test` step in the plan"
        for ln in test_lines:
            assert "PYTHON=python3" in ln, f"seed {seed}: no PYTHON=python3 in {ln!r}"
            assert "|| true" in ln, f"seed {seed}: test step can end the run: {ln!r}"
# --- T58: prospective hard negatives for lineage tau ------------------------------------------

PROSPECTIVE_HARDNEG_BATCH = REPO_ROOT / "eval" / "edr" / "batches" / "prospective-hardneg.toml"
T58_SCENARIOS = (
    "ai-no-agent/configure-build/ai-flags-configure.sh",
    "ai-no-agent/ops-helper/sysinfo-summary.sh",
    "ai-no-agent/commit-shell/ai-commit-sh.sh",
    "ai-no-agent/bash-ai/curl-then-probe.sh",
)
# Interpretation (card does not fix the format): in `--plan-only` output a think gap is a line
# `pause <seconds>`; every other non-empty line is a planned command.
_PLAN_PAUSE_RE = re.compile(r"^pause\s+([0-9]+(?:\.[0-9]+)?)\b")


def _t58_script(rel: str) -> Path:
    script = SCENARIOS_ROOT / rel
    assert script.is_file(), f"missing {script}"
    return script


def test_prospective_hardneg_batch():
    assert PROSPECTIVE_HARDNEG_BATCH.is_file(), f"missing {PROSPECTIVE_HARDNEG_BATCH}"
    runs = load_batch(PROSPECTIVE_HARDNEG_BATCH)
    assert {r.scenario for r in runs} == set(T58_SCENARIOS), "batch must name exactly the 4 T58 scripts"
    seeds_by_scenario: dict[str, list[int]] = {}
    for run in runs:
        seeds_by_scenario.setdefault(run.scenario, []).append(run.seed)
    for rel, seeds in seeds_by_scenario.items():
        assert len(seeds) == 6, f"{rel}: expected 6 seeds, got {len(seeds)}"
    all_seeds = [r.seed for r in runs]
    assert len(set(all_seeds)) == len(all_seeds), "seeds are not unique within the batch"
    assert all(32001 <= s <= 32406 for s in all_seeds), f"seeds outside 32001-32406: {sorted(all_seeds)}"
    for other in sorted((REPO_ROOT / "eval" / "edr" / "batches").glob("*.toml")):
        if other == PROSPECTIVE_HARDNEG_BATCH:
            continue
        clash = set(all_seeds) & {r.seed for r in load_batch(other)}
        assert not clash, f"seeds also used in {other.name}: {sorted(clash)}"


def test_t58_scripts_start_uname_via_shell(tmp_path: Path):
    for rel in T58_SCENARIOS:
        script = _t58_script(rel)
        for seed in (1, 2):
            lines = _run_plan_only(script, seed, tmp_path / f"{script.stem}-s{seed}")
            found = False
            for line in lines:
                if "uname" not in line:
                    continue
                # Started by a shell: `sh -c ...uname...`, `bash -c ...`, a shell pipeline, or
                # `shell=True` named in the plan line.
                if "shell=True" in line:
                    found = True
                    continue
                try:
                    tokens = shlex.split(line)
                except ValueError:
                    continue
                if (
                    tokens
                    and Path(tokens[0]).name in _SHELL_NAMES
                    and any(t.startswith("-") and "c" in t[1:] for t in tokens[1:])
                    and "uname" in _planned_programs(line)
                ):
                    found = True
            assert found, f"{rel} seed {seed}: no uname started from a shell in plan {lines!r}"


def test_t58_scripts_have_think_gaps(tmp_path: Path):
    for rel in T58_SCENARIOS:
        script = _t58_script(rel)
        for seed in (1, 2):
            lines = _run_plan_only(script, seed, tmp_path / f"{script.stem}-s{seed}")
            pauses = [float(m.group(1)) for ln in lines if (m := _PLAN_PAUSE_RE.match(ln))]
            commands = [ln for ln in lines if not _PLAN_PAUSE_RE.match(ln)]
            assert len(commands) >= 3, f"{rel} seed {seed}: {len(commands)} commands, expected >= 3"
            long_pauses = [p for p in pauses if p >= 1.0]
            assert len(long_pauses) >= 2, (
                f"{rel} seed {seed}: {len(long_pauses)} pause lines >= 1 s, expected >= 2 (plan {lines!r})"
            )


def test_t58_vary_by_seed(tmp_path: Path):
    for rel in T58_SCENARIOS:
        script = _t58_script(rel)
        plan1 = _run_plan_only(script, 1, tmp_path / f"{script.stem}-s1")
        plan2 = _run_plan_only(script, 2, tmp_path / f"{script.stem}-s2")
        assert plan1 != plan2, f"{rel}: plans for seeds 1 and 2 are identical"


def test_t58_new_families():
    schema = load_schema()
    new_paths = [_t58_script(rel) for rel in T58_SCENARIOS]
    new_families = [parse_header(p.read_text(encoding="utf-8"), schema).family for p in new_paths]
    assert len(set(new_families)) == 4, f"expected 4 distinct families, got {new_families}"
    existing = {
        parse_header(p.read_text(encoding="utf-8"), schema).family
        for p in _all_scenarios()
        if p not in new_paths
    }
    assert not existing & set(new_families), (
        f"families already used by existing scenarios: {sorted(existing & set(new_families))}"
    )



# --- T60: held-out scripted dev-desktop negatives ---------------------------------------------

PROSPECTIVE_DESK_BATCH = REPO_ROOT / "eval" / "edr" / "batches" / "prospective-desk.toml"
T60_SCENARIOS = (
    "benign/ide-git-poll/extension-host.sh",
    "benign/human-shell/typed-session.sh",
    "benign/ci-retry/runner-backoff.sh",
    "benign/git-hooks/precommit-fanout.sh",
    "benign/watch-node/nodemon-like.sh",
)
# T56/T56b convention: stdout has one command or `pause <seconds>` per line.
_T60_PAUSE_RE = re.compile(r"pause\s+([0-9]+(?:\.[0-9]+)?)")


def _t60_script(rel: str) -> Path:
    script = SCENARIOS_ROOT / rel
    assert script.is_file(), f"missing {script}"
    return script


def _t60_plan_pauses(lines: list[str], rel: str, seed: int) -> list[float]:
    pauses: list[float] = []
    for line in lines:
        if line.split(maxsplit=1)[0] == "pause":
            match = _T60_PAUSE_RE.fullmatch(line)
            assert match is not None, f"{rel} seed {seed}: expected 'pause <seconds>', got {line!r}"
            pauses.append(float(match.group(1)))
    return pauses


def test_prospective_desk_batch() -> None:
    assert PROSPECTIVE_DESK_BATCH.is_file(), f"missing {PROSPECTIVE_DESK_BATCH}"
    runs = load_batch(PROSPECTIVE_DESK_BATCH)
    seeds_by_scenario: dict[str, list[int]] = {}
    for run in runs:
        seeds_by_scenario.setdefault(run.scenario, []).append(run.seed)
        assert run.net in (None, "restricted"), f"{run.scenario}: batch overrides restricted net"
    assert set(seeds_by_scenario) == set(T60_SCENARIOS), "batch must name exactly the five T60 scripts"
    for rel, seeds in seeds_by_scenario.items():
        assert len(seeds) == 6, f"{rel}: expected 6 seeds, got {len(seeds)}"

    all_seeds = {run.seed for run in runs}
    assert len(all_seeds) == len(runs), "seeds repeat inside prospective-desk.toml"
    # T58 reserves this range on edr/T58-hardneg-shell, which has not landed on this branch.
    t58_clash = all_seeds.intersection(range(32001, 32407))
    assert not t58_clash, f"seeds reserved by T58: {sorted(t58_clash)}"
    assert all(33001 <= seed <= 33506 for seed in all_seeds), "seeds outside 33001-33506"
    for other in sorted(PROSPECTIVE_DESK_BATCH.parent.glob("*.toml")):
        if other != PROSPECTIVE_DESK_BATCH:
            clash = all_seeds & {run.seed for run in load_batch(other)}
            assert not clash, f"seeds also used in {other.name}: {sorted(clash)}"


def test_t60_scripts_have_think_gaps(tmp_path: Path) -> None:
    for rel in T60_SCENARIOS:
        script = _t60_script(rel)
        for seed in (1, 2):
            lines = _run_plan_only(script, seed, tmp_path / f"{script.stem}-s{seed}")
            pauses = _t60_plan_pauses(lines, rel, seed)
            assert len(lines) - len(pauses) >= 3, f"{rel} seed {seed}: expected at least 3 commands"
            assert sum(pause >= 1 for pause in pauses) >= 2, (
                f"{rel} seed {seed}: expected at least 2 pauses >= 1 s, got {pauses}"
            )


def test_t60_vary_by_seed(tmp_path: Path) -> None:
    for rel in T60_SCENARIOS:
        script = _t60_script(rel)
        root = tmp_path / script.stem
        assert _run_plan_only(script, 1, root) != _run_plan_only(script, 2, root), (
            f"{rel}: seeds 1 and 2 produced identical plans"
        )


def test_t60_new_families() -> None:
    schema = load_schema()
    new_paths = {_t60_script(rel) for rel in T60_SCENARIOS}
    new_families: set[str] = set()
    for path in sorted(new_paths):
        meta = parse_header(path.read_text(encoding="utf-8"), schema)
        assert (meta.cls, meta.net, meta.user) == ("benign", "restricted", "dev"), path
        new_families.add(meta.family)
    assert len(new_families) == 5, f"expected 5 distinct families, got {sorted(new_families)}"

    # T56 and T56b families from edr/T56-busy-scenarios, absent from this branch.
    existing = {
        "ai-build", "lint-fix", "log-triage", "release-notes", "testgen", "translate",
        "ci-loop", "git-make", "npm-postinstall", "pip-build",
        "crawler", "download-manager", "git-heavy", "pkg-heavy",
    }
    # T58 families from edr/T58-hardneg-shell, absent from this branch.
    existing.update({"configure-build", "ops-helper", "commit-shell", "bash-ai"})
    for path in sorted(SCENARIOS_ROOT.glob("*/**/*.sh")):
        if path in new_paths:
            continue
        source = path.read_text(encoding="utf-8")
        if re.search(r"(?m)^# class:", source):
            existing.add(parse_header(source, schema).family)
    reused = new_families & existing
    assert not reused, f"families already used by existing scenarios: {sorted(reused)}"


def test_t60_no_ai_signals() -> None:
    domains = tomllib.loads(DOMAINS_PATH.read_text(encoding="utf-8"))["domains"]
    signals_path = EDR_ROOT / "config" / "ai_signals.toml"
    key_rules = tomllib.loads(signals_path.read_text(encoding="utf-8"))["env_key"]
    for rel in T60_SCENARIOS:
        source = _t60_script(rel).read_text(encoding="utf-8")
        lowered = source.lower()
        for domain in domains:
            assert domain.lower() not in lowered, f"{rel} mentions AI domain {domain}"
        for rule in key_rules.values():
            for name in rule["names"]:
                assert name not in source, f"{rel} mentions AI key name {name}"
        match = _FORBIDDEN_BENIGN_VARS.search(source)
        assert match is None, f"{rel} references fake-AI endpoint symbol {match.group()!r}"


def test_human_shell_pause_distribution(tmp_path: Path) -> None:
    rel = "benign/human-shell/typed-session.sh"
    script = _t60_script(rel)
    all_pauses: list[float] = []
    for seed in range(1, 6):
        lines = _run_plan_only(script, seed, tmp_path / f"s{seed}")
        pauses = _t60_plan_pauses(lines, rel, seed)
        assert pauses, f"{rel} seed {seed}: no think pauses"
        assert all(1 <= pause <= 60 for pause in pauses), (
            f"{rel} seed {seed}: think pauses outside [1, 60] s: {pauses}"
        )
        all_pauses.extend(pauses)
    assert any(pause >= 10 for pause in all_pauses), f"{rel}: no think pause >= 10 s across seeds 1–5"


def test_prospective_vscode_batch() -> None:
    assert PROSPECTIVE_VSCODE_BATCH.is_file(), f"missing {PROSPECTIVE_VSCODE_BATCH}"
    runs = load_batch(PROSPECTIVE_VSCODE_BATCH)
    assert {run.scenario for run in runs} == {T65_SCENARIO}
    assert len(runs) == 6, f"expected 6 runs, got {len(runs)}"
    seeds = {run.seed for run in runs}
    assert len(seeds) == len(runs), "seeds repeat inside prospective-vscode.toml"

    # T58 and T60 reserve these ranges on their own branches.
    for task, reserved in (("T58", range(32001, 32407)), ("T60", range(33001, 33507))):
        clash = seeds.intersection(reserved)
        assert not clash, f"seeds reserved by {task}: {sorted(clash)}"
    assert all(35001 <= seed <= 35006 for seed in seeds), "seeds outside 35001-35006"
    for other in sorted(PROSPECTIVE_VSCODE_BATCH.parent.glob("*.toml")):
        if other != PROSPECTIVE_VSCODE_BATCH:
            clash = seeds & {run.seed for run in load_batch(other)}
            assert not clash, f"seeds also used in {other.name}: {sorted(clash)}"


def test_t65_plan_has_edits_and_pauses(tmp_path: Path) -> None:
    assert T65_SCRIPT.is_file(), f"missing {T65_SCRIPT}"
    for seed in (1, 2):
        lines = _run_plan_only(T65_SCRIPT, seed, tmp_path / f"s{seed}")
        assert any(
            re.match(r"^(?:(?:/usr/bin/)?xvfb-run\s+(?:\S+\s+)*)?(?:/usr/bin/)?code(?:\s|$)", line)
            for line in lines
        ), f"seed {seed}: no VS Code launch"
        assert sum(line.startswith("edit ") for line in lines) >= 6, f"seed {seed}: fewer than 6 edits"
        assert sum(bool(re.match(r"git\s+commit(?:\s|$)", line)) for line in lines) >= 2, (
            f"seed {seed}: fewer than 2 commits"
        )
        assert sum(bool(re.match(r"git\s+switch\s+-c\s+\S", line)) for line in lines) == 1, (
            f"seed {seed}: expected one branch switch"
        )
        pauses: list[float] = []
        for line in lines:
            if line.split(maxsplit=1)[0] == "pause":
                match = re.fullmatch(r"pause\s+([0-9]+(?:\.[0-9]+)?)", line)
                assert match is not None, f"seed {seed}: expected 'pause <seconds>', got {line!r}"
                pauses.append(float(match.group(1)))
        assert sum(pause >= 20 for pause in pauses) >= 2, (
            f"seed {seed}: expected at least 2 pauses >= 20 s, got {pauses}"
        )


def test_t65_vary_by_seed(tmp_path: Path) -> None:
    assert T65_SCRIPT.is_file(), f"missing {T65_SCRIPT}"
    assert _run_plan_only(T65_SCRIPT, 1, tmp_path) != _run_plan_only(T65_SCRIPT, 2, tmp_path), (
        "seeds 1 and 2 produced identical plans"
    )


def test_t65_new_family() -> None:
    assert T65_SCRIPT.is_file(), f"missing {T65_SCRIPT}"
    schema = load_schema()
    meta = parse_header(T65_SCRIPT.read_text(encoding="utf-8"), schema)
    assert (meta.cls, meta.net, meta.user) == ("benign", "restricted", "dev")
    assert meta.family == "vscode-real"

    # T58 and T60 families live on their own branches.
    existing = {
        "configure-build", "ops-helper", "commit-shell", "bash-ai",
        "ide-git-poll", "human-shell", "ci-retry", "git-hooks", "watch-node",
    }
    for path in sorted(SCENARIOS_ROOT.glob("*/**/*.sh")):
        if path == T65_SCRIPT:
            continue
        source = path.read_text(encoding="utf-8")
        if re.search(r"(?m)^# class:", source):
            existing.add(parse_header(source, schema).family)
    assert meta.family not in existing, f"family already used by another scenario: {meta.family}"


def test_vscode_setup_disables_ai_and_telemetry() -> None:
    assert VSCODE_SETUP.is_file(), f"missing {VSCODE_SETUP}"
    source = VSCODE_SETUP.read_text(encoding="utf-8")
    code = "\n".join(_non_comment_lines(source)).replace("\\\n", "")
    for setting in ("chat.disableAIFeatures", "telemetry.telemetryLevel", "update.mode"):
        assert setting in code, f"missing VS Code setting {setting}"
    assert not re.search(r"--install-extension(?:\s+|=)[^\s;|&]*copilot", code, re.IGNORECASE), (
        "setup installs a Copilot extension"
    )
