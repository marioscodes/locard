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
