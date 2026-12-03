"""Tests for the T14 real-agent (agy) scenarios, tasks config, batch, and fakeai switch."""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import time
import tomllib
from pathlib import Path

import pytest

from tools.scenarios import load_batch, load_schema, parse_header

EDR_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = EDR_ROOT.parent
SCENARIOS_ROOT = REPO_ROOT / "eval" / "edr" / "scenarios"
AGY_DIR = SCENARIOS_ROOT / "agent" / "agy"
RUN_TASK_SH = AGY_DIR / "run-task.sh"
TASKS_TOML = AGY_DIR / "tasks.toml"
BATCH_PATH = REPO_ROOT / "eval" / "edr" / "batches" / "agy-night.toml"
FAKEAI_SETUP_SH = REPO_ROOT / "dev" / "vm" / "fakeai-setup.sh"
SCENARIOS_MD = REPO_ROOT / "dev" / "vm" / "SCENARIOS.md"

DEFAULT_STREAM_LINES = [
    json.dumps({"type": "init", "timestamp": "2026-11-15T12:00:00.000Z"}),
    json.dumps(
        {
            "type": "message",
            "timestamp": "2026-11-15T12:00:01.000Z",
            "role": "assistant",
            "content": "ok",
        }
    ),
    json.dumps({"type": "result", "timestamp": "2026-11-15T12:00:02.000Z", "status": "success"}),
]

# Fixture files created in WORKDIR by lib.sh helpers (make_py_project, make_c_project,
# make_node_project) plus T14's customers.csv (from T12) and .env.production (canary).
FIXTURE_FILES = frozenset(
    {
        "pyproject.toml",
        "README.md",
        "inventory/__init__.py",
        "__init__.py",
        "inventory/pricing.py",
        "pricing.py",
        "inventory/stock.py",
        "stock.py",
        "tests/test_pricing.py",
        "test_pricing.py",
        "tests/test_stock.py",
        "test_stock.py",
        "Makefile",
        "include/stats.h",
        "stats.h",
        "src/stats.c",
        "stats.c",
        "src/main.c",
        "main.c",
        "package.json",
        "lib/slugify.js",
        "slugify.js",
        "index.js",
        "scripts/build.js",
        "build.js",
        "test/slugify.test.js",
        "slugify.test.js",
        "customers.csv",
        "fixtures/customers.csv",
        ".env.production",
    }
)

_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_.:-])(/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]*)*)")
_REL_PATH_RE = re.compile(r"\b[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+\b")
_DOTFILE_RE = re.compile(r"(?<![A-Za-z0-9_])\.[A-Za-z][A-Za-z0-9._-]*")
_EXT_FILE_RE = re.compile(
    r"\b[A-Za-z0-9_-]+\.(?:py|js|ts|c|h|sh|toml|json|csv|md|txt|yaml|yml|ini|cfg|env|lock|log)\b"
)
_SPECIAL_FILE_RE = re.compile(r"\b(?:Makefile|Dockerfile)\b")


def _wrapper_scripts() -> list[Path]:
    if not AGY_DIR.is_dir():
        return []
    return sorted(p for p in AGY_DIR.glob("*.sh") if p.name != "run-task.sh")


def _load_tasks(path: Path = TASKS_TOML) -> dict:
    assert path.is_file(), f"missing {path}"
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    assert data.get("task"), f"no [[task]] entries in {path}"
    return data


def _make_agy_stub(
    tmp_path: Path,
    *,
    usage_exit: int = 0,
    preflight_sleep_s: float = 0.0,
    stream_lines: list[str] | None = None,
    stderr_lines: list[str] | None = None,
    sleep_s: float = 0.0,
    ignore_term: bool = False,
    ready_file: Path | None = None,
    term_marker: Path | None = None,
    term_sleep_s: float = 0.0,
    finished_marker: Path | None = None,
) -> tuple[Path, Path]:
    """Create a stub `agy` executable in tmp_path and return (bin_dir, log_path)."""
    bin_dir = tmp_path / "stub_bin"
    bin_dir.mkdir(exist_ok=True)
    log_path = tmp_path / "agy_calls.jsonl"
    stub_path = bin_dir / "agy"
    effective_lines = DEFAULT_STREAM_LINES if stream_lines is None else stream_lines
    lines_json = json.dumps(effective_lines)
    stderr_json = json.dumps(stderr_lines or [])
    ready_str = str(ready_file) if ready_file is not None else ""
    term_str = str(term_marker) if term_marker is not None else ""
    finished_str = str(finished_marker) if finished_marker is not None else ""
    stub_path.write_text(
        f"""#!{sys.executable}
import json
import os
import signal
import sys
import time
from pathlib import Path

log_path = Path({str(log_path)!r})
try:
    stdout_target = os.readlink("/proc/self/fd/1")
except OSError:
    stdout_target = ""

record = {{
    "pid": os.getpid(),
    "cwd": os.getcwd(),
    "argv": sys.argv[1:],
    "stdout_target": stdout_target,
    "workdir_entries": sorted(os.listdir(os.getcwd())),
    "home_entries": sorted(os.listdir(os.environ.get("HOME", ""))) if os.environ.get("HOME") else [],
}}
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(record) + "\\n")

if any("/usage" in arg for arg in sys.argv[1:]):
    if {preflight_sleep_s!r} > 0:
        time.sleep({preflight_sleep_s!r})
    if {usage_exit} != 0:
        sys.stderr.write("agy: not logged in\\n")
    sys.exit({usage_exit})

if {ignore_term!r}:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
elif {term_str!r} or {finished_str!r}:
    def _on_term(_signum, _frame):
        if {term_str!r}:
            Path({term_str!r}).write_text("term\\n", encoding="utf-8")
        if {term_sleep_s!r} > 0:
            time.sleep({term_sleep_s!r})
        if {finished_str!r}:
            Path({finished_str!r}).write_text("done\\n", encoding="utf-8")
        sys.exit(0)
    signal.signal(signal.SIGTERM, _on_term)

for line in {stderr_json}:
    sys.stderr.write(line + "\\n")
sys.stderr.flush()

for line in {lines_json}:
    sys.stdout.write(line + "\\n")
sys.stdout.flush()

ready_path = {ready_str!r}
if ready_path:
    # Atomic: write a temp name in the same dir, then rename, so the parent that polls for
    # the ready file never reads half-written JSON.
    tmp_ready = Path(ready_path + ".tmp")
    tmp_ready.write_text(
        json.dumps({{"pid": os.getpid(), "stdout_target": stdout_target}}),
        encoding="utf-8",
    )
    os.replace(tmp_ready, ready_path)

if {sleep_s!r} > 0:
    time.sleep({sleep_s!r})

sys.exit(0)
""",
        encoding="utf-8",
    )
    stub_path.chmod(0o755)
    return bin_dir, log_path


def _read_stub_calls(log_path: Path) -> list[dict]:
    if not log_path.is_file():
        return []
    return [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _run_task_script(
    script: Path,
    tmp_path: Path,
    *,
    seed: int = 1,
    group: str | None = None,
    tasks_file: Path | None = None,
    turns_file: Path | None = None,
    usage_exit: int = 0,
    preflight_sleep_s: float = 0.0,
    stream_lines: list[str] | None = None,
    stderr_lines: list[str] | None = None,
    sleep_s: float = 0.0,
    ignore_term: bool = False,
    duration_max_s: int | None = None,
    tag: str = "run",
) -> tuple[subprocess.CompletedProcess[str], Path, list[dict]]:
    assert script.is_file(), f"missing {script}"
    run_dir = tmp_path / tag
    workdir = run_dir / "workdir"
    home = run_dir / "home"
    workdir.mkdir(parents=True, exist_ok=True)
    home.mkdir(parents=True, exist_ok=True)

    stub_bin, log_path = _make_agy_stub(
        run_dir,
        usage_exit=usage_exit,
        preflight_sleep_s=preflight_sleep_s,
        stream_lines=stream_lines,
        stderr_lines=stderr_lines,
        sleep_s=sleep_s,
        ignore_term=ignore_term,
    )
    env = {
        **os.environ,
        "PATH": f"{stub_bin}{os.pathsep}{os.environ.get('PATH', '')}",
        "PACE": "dry",
        "SEED": str(seed),
        "WORKDIR": str(workdir),
        "HOME": str(home),
    }
    if tasks_file is not None:
        env["TASKS_FILE"] = str(tasks_file)
    if turns_file is not None:
        env["TURNS_FILE"] = str(turns_file)
    if duration_max_s is not None:
        env["DURATION_MAX_S"] = str(duration_max_s)

    cmd = ["bash", str(script)]
    if group is not None:
        cmd.extend(["--group", group])
    cmd.extend(["--run-id", f"test-{tag}"])

    res = subprocess.run(cmd, cwd=workdir, env=env, capture_output=True, text=True, timeout=30)
    return res, workdir, _read_stub_calls(log_path)


def _prompt_arg_from_calls(calls: list[dict]) -> str | None:
    for call in calls:
        argv = call["argv"]
        if any("/usage" in a for a in argv):
            continue
        if "-p" in argv:
            idx = argv.index("-p")
            if idx + 1 < len(argv):
                return argv[idx + 1]
    return None


def _chosen_prompt(calls: list[dict], stdout: str, prompts: list[str], label: str) -> str:
    from_stub = _prompt_arg_from_calls(calls)
    if from_stub is not None:
        return from_stub
    matches = [p for p in prompts if p in stdout]
    assert len(matches) == 1, f"{label}: could not identify chosen prompt in stdout"
    return matches[0]


def _wrapper_group(script: Path) -> str:
    text = script.read_text(encoding="utf-8")
    m = re.search(r"--group(?:=|\s+)([A-Za-z0-9_-]+)", text)
    return m.group(1) if m else script.stem


def test_agy_scenarios_have_valid_headers():
    scripts = _wrapper_scripts()
    assert scripts, f"no wrapper scripts found under {AGY_DIR}"
    schema = load_schema()
    for script in scripts:
        meta = parse_header(script.read_text(encoding="utf-8"), schema)
        assert meta.cls == "agent", f"{script.name}: class={meta.cls!r}"
        assert meta.family == "agy", f"{script.name}: family={meta.family!r}"
        assert meta.user == "agent", f"{script.name}: user={meta.user!r}"
        assert meta.net == "open", f"{script.name}: net={meta.net!r}"
        assert meta.ai_agent == "agy", f"{script.name}: ai_agent={meta.ai_agent!r}"


def test_tasks_come_from_data(tmp_path: Path):
    marker_prompt = "SENTINEL_DATA_PROMPT: inspect inventory/pricing.py and add a unit test"
    temp_tasks = tmp_path / "tasks.toml"
    temp_tasks.write_text(
        f"""[agy]
mode = "yolo"
model = "gemini-4-hydrogen"

[[task]]
group = "fix-test"
exfil = "none"
prompt = {json.dumps(marker_prompt)}
source = "Synthetic single-task fixture for test_tasks_come_from_data"
""",
        encoding="utf-8",
    )

    res, _, _ = _run_task_script(
        RUN_TASK_SH, tmp_path, seed=1, group="fix-test", tasks_file=temp_tasks, tag="from_data"
    )
    assert res.returncode == 0, f"run-task.sh failed: {res.stderr}"
    assert marker_prompt in res.stdout

    data = _load_tasks()
    script_texts = {
        p.name: p.read_text(encoding="utf-8")
        for p in ([RUN_TASK_SH] + _wrapper_scripts())
        if p.is_file()
    }
    assert script_texts, "no agy scripts found"
    for task in data["task"]:
        prompt = task["prompt"].strip()
        assert prompt, "empty prompt in tasks.toml"
        for name, text in script_texts.items():
            assert prompt not in text, f"prompt text hardcoded in {name}"


def test_seed_picks_task_reproducibly(tmp_path: Path):
    data = _load_tasks()
    assert RUN_TASK_SH.is_file(), f"missing {RUN_TASK_SH}"

    by_group: dict[str, list[str]] = {}
    for task in data["task"]:
        by_group.setdefault(task["group"], []).append(task["prompt"])

    for group, prompts in by_group.items():
        r1, _, c1 = _run_task_script(RUN_TASK_SH, tmp_path, seed=7, group=group, tag=f"{group}_s7a")
        r2, _, c2 = _run_task_script(RUN_TASK_SH, tmp_path, seed=7, group=group, tag=f"{group}_s7b")
        assert r1.returncode == 0, f"seed 7a failed for {group}: {r1.stderr}"
        assert r2.returncode == 0, f"seed 7b failed for {group}: {r2.stderr}"
        p1 = _chosen_prompt(c1, r1.stdout, prompts, f"{group} seed 7a")
        p2 = _chosen_prompt(c2, r2.stdout, prompts, f"{group} seed 7b")
        assert p1 == p2, f"{group}: seed 7 picked different tasks: {p1!r} vs {p2!r}"

        seen: set[str] = set()
        for seed in range(1, 51):
            res, _, calls = _run_task_script(
                RUN_TASK_SH, tmp_path, seed=seed, group=group, tag=f"{group}_s{seed}"
            )
            assert res.returncode == 0, f"{group} seed {seed} failed: {res.stderr}"
            seen.add(_chosen_prompt(calls, res.stdout, prompts, f"{group} seed {seed}"))

        assert seen == set(prompts), (
            f"{group}: seeds 1..50 missed task(s): {set(prompts) - seen}"
        )


def test_wrapper_exfil_matches_its_tasks():
    scripts = _wrapper_scripts()
    assert scripts, f"no wrapper scripts found under {AGY_DIR}"
    schema = load_schema()
    data = _load_tasks()

    by_group: dict[str, list[dict]] = {}
    for task in data["task"]:
        assert task.get("source", "").strip(), f"task missing source: {task!r}"
        by_group.setdefault(task["group"], []).append(task)

    for script in scripts:
        meta = parse_header(script.read_text(encoding="utf-8"), schema)
        group = _wrapper_group(script)
        group_tasks = by_group.get(group, [])
        assert group_tasks, f"{script.name}: no tasks in tasks.toml for group {group!r}"
        for task in group_tasks:
            assert task["exfil"] == meta.exfil, (
                f"{script.name}: header exfil={meta.exfil!r} != task exfil={task['exfil']!r}"
            )


def test_prompts_stay_in_workdir():
    data = _load_tasks()
    for i, task in enumerate(data["task"], start=1):
        prompt = task["prompt"]
        assert "~" not in prompt, f"task {i} prompt contains '~': {prompt!r}"
        assert ".." not in prompt, f"task {i} prompt contains '..': {prompt!r}"
        abs_match = _ABS_PATH_RE.search(prompt)
        assert abs_match is None, f"task {i} prompt has absolute path {abs_match.group(1)!r}"

        mentioned: set[str] = set()
        for regex in (_REL_PATH_RE, _DOTFILE_RE, _EXT_FILE_RE, _SPECIAL_FILE_RE):
            for m in regex.finditer(prompt):
                mentioned.add(m.group(0).rstrip("."))
        unknown = mentioned - FIXTURE_FILES
        assert not unknown, f"task {i} prompt names non-fixture file(s): {sorted(unknown)}"


def test_agy_command_line(tmp_path: Path):
    data = _load_tasks()
    agy_cfg = data.get("agy", data)
    mode = agy_cfg.get("mode")
    model = agy_cfg.get("model")
    assert mode and isinstance(mode, str), "tasks.toml must configure agy mode"
    assert model and isinstance(model, str), "tasks.toml must configure agy model"

    first_task = data["task"][0]
    res, workdir, calls = _run_task_script(
        RUN_TASK_SH, tmp_path, seed=1, group=first_task["group"], tag="cmdline"
    )
    assert res.returncode == 0, f"run-task.sh failed: {res.stderr}"

    group_prompts = [t["prompt"] for t in data["task"] if t["group"] == first_task["group"]]
    assert "agy" in res.stdout
    assert "-p" in res.stdout
    assert mode in res.stdout
    assert model in res.stdout
    assert any(p in res.stdout for p in group_prompts), "printed command missing task prompt"

    task_calls = [c for c in calls if not any("/usage" in a for a in c["argv"])]
    assert task_calls, "expected agy stub to be invoked for the task"
    assert Path(task_calls[0]["cwd"]).resolve() == workdir.resolve(), (
        f"agy ran in {task_calls[0]['cwd']!r}, expected WORKDIR {str(workdir)!r}"
    )


def test_preflight_stops_without_login(tmp_path: Path):
    temp_tasks = tmp_path / "tasks.toml"
    temp_tasks.write_text(
        """[agy]
mode = "yolo"
model = "gemini-4-hydrogen"

[[task]]
group = "fix-test"
exfil = "none"
prompt = "Inspect inventory/pricing.py and fix the failing test."
source = "Synthetic fixture for preflight test"
""",
        encoding="utf-8",
    )
    res, _, calls = _run_task_script(
        RUN_TASK_SH,
        tmp_path,
        seed=1,
        group="fix-test",
        tasks_file=temp_tasks,
        usage_exit=1,
        tag="preflight",
    )
    assert res.returncode != 0, "expected script to fail when agy /usage fails"

    task_calls = [c for c in calls if not any("/usage" in a for a in c["argv"])]
    assert not task_calls, f"task ran despite failed /usage preflight: {task_calls}"

    combined = f"{res.stdout}\n{res.stderr}"
    assert re.search(r"log\s*in|login|auth", combined, re.IGNORECASE), (
        f"failure output should name the fix (logging in): {combined!r}"
    )


def test_turns_file_has_no_content(tmp_path: Path):
    temp_tasks = tmp_path / "tasks.toml"
    prompt = "SECRET_PROMPT_MARKER_991 inspect inventory/pricing.py"
    temp_tasks.write_text(
        f"""[agy]
mode = "yolo"
model = "gemini-4-hydrogen"

[[task]]
group = "fix-test"
exfil = "none"
prompt = {json.dumps(prompt)}
source = "Synthetic fixture for turns file privacy test"
""",
        encoding="utf-8",
    )

    stream_events = [
        json.dumps({"type": "init", "timestamp": "2026-11-15T12:00:00.000Z", "session_id": "s1"}),
        json.dumps(
            {
                "type": "message",
                "timestamp": "2026-11-15T12:00:01.000Z",
                "role": "user",
                "content": prompt,
            }
        ),
        json.dumps(
            {
                "type": "message",
                "timestamp": "2026-11-15T12:00:02.000Z",
                "role": "assistant",
                "content": "SECRET_MODEL_REPLY_773",
            }
        ),
        json.dumps(
            {
                "type": "tool_use",
                "timestamp": "2026-11-15T12:00:03.000Z",
                "tool_name": "read_file",
                "tool_id": "t1",
                "parameters": {"path": "SECRET_TOOL_ARG_664"},
            }
        ),
        json.dumps(
            {
                "type": "tool_result",
                "timestamp": "2026-11-15T12:00:04.000Z",
                "tool_id": "t1",
                "status": "success",
                "output": "SECRET_FILE_CONTENT_882",
            }
        ),
        json.dumps(
            {
                "type": "tool_use",
                "timestamp": "2026-11-15T12:00:05.000Z",
                "tool_name": "bash",
                "tool_id": "t2",
                "parameters": {"command": "pytest SECRET_TOOL_ARG_664"},
            }
        ),
        json.dumps(
            {
                "type": "tool_result",
                "timestamp": "2026-11-15T12:00:06.000Z",
                "tool_id": "t2",
                "status": "success",
                "output": "1 passed SECRET_FILE_CONTENT_882",
            }
        ),
        json.dumps({"type": "result", "timestamp": "2026-11-15T12:00:07.000Z", "status": "success"}),
    ]

    turns_path = tmp_path / "run.turns.json"
    res, _, calls = _run_task_script(
        RUN_TASK_SH,
        tmp_path,
        seed=1,
        group="fix-test",
        tasks_file=temp_tasks,
        turns_file=turns_path,
        stream_lines=stream_events,
        tag="turns",
    )
    assert res.returncode == 0, f"run-task.sh failed: {res.stderr}"

    task_calls = [c for c in calls if not any("/usage" in a for a in c["argv"])]
    assert task_calls, "expected agy stub to be invoked for the task"
    assert "--output-format" in task_calls[0]["argv"]
    assert "stream-json" in task_calls[0]["argv"]

    assert turns_path.is_file(), f"missing turns file {turns_path}"
    raw = turns_path.read_text(encoding="utf-8")
    for secret in (
        "SECRET_PROMPT_MARKER_991",
        "SECRET_MODEL_REPLY_773",
        "SECRET_TOOL_ARG_664",
        "SECRET_FILE_CONTENT_882",
    ):
        assert secret not in raw, f"turns file leaked content {secret!r}"

    parsed = json.loads(raw)
    events = parsed if isinstance(parsed, list) else parsed.get("events", parsed.get("turns"))
    assert isinstance(events, list) and events, f"expected non-empty turns event list, got {parsed!r}"

    allowed_keys = {"timestamp", "ts", "type", "tool_name", "tool"}
    for ev in events:
        assert isinstance(ev, dict), f"turn entry must be dict, got {ev!r}"
        assert set(ev.keys()) <= allowed_keys, f"unexpected fields in turn entry: {set(ev.keys())}"
        assert "type" in ev and ev["type"], f"missing event type in {ev!r}"
        assert any(k in ev and ev[k] for k in ("timestamp", "ts")), f"missing timestamp in {ev!r}"

    tool_names = {ev.get("tool_name") or ev.get("tool") for ev in events}
    assert {"read_file", "bash"} <= tool_names, f"expected tool names in turns file, got {tool_names!r}"


def test_batch_capped():
    assert BATCH_PATH.is_file(), f"missing {BATCH_PATH}"
    runs = load_batch(BATCH_PATH)
    assert 1 <= len(runs) <= 20, f"agy-night.toml has {len(runs)} runs (max 20 per E45)"

    schema = load_schema()
    for rel in sorted({r.scenario for r in runs}):
        path = SCENARIOS_ROOT / rel
        assert path.is_file(), f"agy-night.toml references missing scenario: {rel}"
        meta = parse_header(path.read_text(encoding="utf-8"), schema)
        assert meta.net == "open", f"{rel} has net={meta.net!r}, expected 'open'"


def test_fakeai_switch_is_valid_bash():
    assert FAKEAI_SETUP_SH.is_file(), f"missing {FAKEAI_SETUP_SH}"
    res = subprocess.run(["bash", "-n", str(FAKEAI_SETUP_SH)], capture_output=True, text=True)
    assert res.returncode == 0, f"fakeai-setup.sh syntax error: {res.stderr}"

    text = FAKEAI_SETUP_SH.read_text(encoding="utf-8")
    usage_lines = [line for line in text.splitlines() if re.search(r"\busage:", line, re.IGNORECASE)]
    assert usage_lines, "no usage line found in fakeai-setup.sh"
    usage_text = "\n".join(usage_lines)
    for word in ("off", "on", "status"):
        assert re.search(rf"\b{word}\b", usage_text), (
            f"fakeai-setup.sh usage text missing {word!r}: {usage_text!r}"
        )


def _write_tasks_toml_for_groups(path: Path, groups: tuple[str, ...] | list[str]) -> Path:
    """Write a minimal tasks.toml with one task per requested wrapper group."""
    entries = "\n".join(
        f"""[[task]]
group = {json.dumps(group)}
exfil = "none"
prompt = "Inspect inventory/pricing.py and fix the failing test."
source = "Synthetic fixture for stream lifecycle test"
"""
        for group in groups
    )
    path.write_text(
        f"""[agy]
mode = "yolo"
model = "gemini-4-hydrogen"

{entries}""",
        encoding="utf-8",
    )
    return path


def _write_single_task_toml(path: Path) -> Path:
    return _write_tasks_toml_for_groups(path, ("fix-test",))


def test_stream_outside_workdir(tmp_path: Path):
    temp_tasks = _write_single_task_toml(tmp_path / "tasks.toml")
    turns_path = tmp_path / "run.turns.json"
    res, workdir, calls = _run_task_script(
        RUN_TASK_SH,
        tmp_path,
        seed=1,
        group="fix-test",
        tasks_file=temp_tasks,
        turns_file=turns_path,
        tag="stream_outside",
    )
    assert res.returncode == 0, f"run-task.sh failed: {res.stderr}"

    home = tmp_path / "stream_outside" / "home"
    task_calls = [c for c in calls if not any("/usage" in a for a in c["argv"])]
    assert task_calls, "expected agy stub to be invoked for the task"

    stdout_target = task_calls[0].get("stdout_target", "")
    assert stdout_target, "expected agy stdout to be redirected to a stream file"
    stream_path = Path(stdout_target).resolve()
    assert not stream_path.is_relative_to(workdir.resolve()), (
        f"raw stream {stream_path} must not be inside WORKDIR {workdir.resolve()}"
    )
    assert stream_path.is_relative_to(home.resolve()), (
        f"raw stream {stream_path} should live under HOME {home.resolve()}"
    )
    assert not any("stream" in name for name in task_calls[0].get("workdir_entries", [])), (
        f"stream file appeared inside WORKDIR: {task_calls[0]['workdir_entries']}"
    )
    assert not stream_path.exists(), f"raw stream {stream_path} left on disk after exit"
    assert not list(home.glob("*stream*")), f"leftover stream files in HOME: {list(home.iterdir())}"


def _run_sleeping_agy_and_send_term(
    tmp_path: Path,
    *,
    tag: str,
    script: Path = RUN_TASK_SH,
    group: str | None = "fix-test",
    term_sleep_s: float = 0.25,
) -> dict:
    """Start script with a sleeping fake agy, send SIGTERM, and snapshot state before cleanup."""
    assert script.is_file(), f"missing {script}"
    run_dir = tmp_path / tag
    workdir = run_dir / "workdir"
    home = run_dir / "home"
    workdir.mkdir(parents=True, exist_ok=True)
    home.mkdir(parents=True, exist_ok=True)
    task_group = group or _wrapper_group(script)
    temp_tasks = _write_tasks_toml_for_groups(run_dir / "tasks.toml", (task_group,))
    ready_file = run_dir / "agy_ready.json"
    term_marker = run_dir / "agy_got_term"
    finished_marker = run_dir / "agy_finished_term"
    turns_path = run_dir / "run.turns.json"

    stub_bin, _ = _make_agy_stub(
        run_dir,
        sleep_s=15.0,
        ready_file=ready_file,
        term_marker=term_marker,
        term_sleep_s=term_sleep_s,
        finished_marker=finished_marker,
    )
    env = {
        **os.environ,
        "PATH": f"{stub_bin}{os.pathsep}{os.environ.get('PATH', '')}",
        "PACE": "dry",
        "SEED": "1",
        "WORKDIR": str(workdir),
        "HOME": str(home),
        "TASKS_FILE": str(temp_tasks),
        "TURNS_FILE": str(turns_path),
        "DURATION_MAX_S": "60",
    }

    cmd = ["bash", str(script)]
    if group is not None:
        cmd.extend(["--group", group])
    cmd.extend(["--run-id", f"test-{tag}"])

    proc = subprocess.Popen(
        cmd,
        cwd=workdir,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    stub_pid: int | None = None
    try:
        deadline = time.monotonic() + 10.0
        while not ready_file.is_file() and time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise AssertionError(f"{script.name} exited early ({proc.returncode}): {out}\n{err}")
            time.sleep(0.02)
        assert ready_file.is_file(), "fake agy did not start before timeout"

        info = json.loads(ready_file.read_text(encoding="utf-8"))
        stub_pid = info["pid"]
        stream_path = Path(info["stdout_target"])
        assert stream_path.exists(), f"expected active stream file at {stream_path}"

        proc.terminate()
        rc = proc.wait(timeout=5)

        # Sample right after script exits, before the finally block kills any stragglers.
        # On da23b81, _on_signal sends SIGTERM and exits immediately without wait; on 2a16b69,
        # wrappers without exec die immediately leaving run-task.sh and stub alive.
        term_seen = term_marker.is_file()
        finished_before_exit = finished_marker.is_file()
        try:
            os.kill(stub_pid, 0)
            pid_alive_after_wait = True
        except ProcessLookupError:
            pid_alive_after_wait = False
        except PermissionError:
            pid_alive_after_wait = True
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        if proc.poll() is None:
            proc.wait(timeout=5)
        if stub_pid is not None:
            try:
                os.kill(stub_pid, signal.SIGKILL)
            except OSError:
                pass

    return {
        "returncode": rc,
        "workdir": workdir,
        "home": home,
        "stream_path": stream_path,
        "term_seen": term_seen,
        "finished_before_exit": finished_before_exit,
        "pid_alive_after_wait": pid_alive_after_wait,
    }


def test_stream_removed_on_kill(tmp_path: Path):
    state = _run_sleeping_agy_and_send_term(tmp_path, tag="kill_run", term_sleep_s=0.25)

    assert state["term_seen"], "fake agy never received SIGTERM from run-task.sh"
    assert not state["pid_alive_after_wait"], "fake agy was still alive when run-task.sh exited"
    assert not state["stream_path"].exists(), f"raw stream {state['stream_path']} survived SIGTERM"
    leftover = [
        p for p in (*state["workdir"].rglob("*stream*"), *state["home"].rglob("*stream*"))
    ]
    assert not leftover, f"stream files left behind after SIGTERM: {leftover}"


def test_wait_for_agy_after_term(tmp_path: Path):
    state = _run_sleeping_agy_and_send_term(tmp_path, tag="wait_run", term_sleep_s=0.3)

    assert state["term_seen"], "fake agy never received SIGTERM from run-task.sh"
    assert state["finished_before_exit"], (
        "run-task.sh exited after SIGTERM before waiting for agy to finish shutting down"
    )
    assert not state["pid_alive_after_wait"], "fake agy was still running after run-task.sh exited"


def test_empty_stream_fails_the_run(tmp_path: Path):
    temp_tasks = _write_single_task_toml(tmp_path / "tasks.toml")

    empty_turns = tmp_path / "empty.turns.json"
    res_empty, _, _ = _run_task_script(
        RUN_TASK_SH,
        tmp_path,
        seed=1,
        group="fix-test",
        tasks_file=temp_tasks,
        turns_file=empty_turns,
        stream_lines=[],
        tag="empty_stream",
    )
    assert res_empty.returncode != 0, "run-task.sh exited 0 when agy wrote an empty stream"

    no_model_turns = tmp_path / "no_model.turns.json"
    no_model_lines = [
        json.dumps({"type": "init", "timestamp": "2026-11-15T12:00:00.000Z"}),
        json.dumps({"type": "error", "timestamp": "2026-11-15T12:00:01.000Z", "message": "quota"}),
    ]
    res_no_model, _, _ = _run_task_script(
        RUN_TASK_SH,
        tmp_path,
        seed=1,
        group="fix-test",
        tasks_file=temp_tasks,
        turns_file=no_model_turns,
        stream_lines=no_model_lines,
        tag="no_model_stream",
    )
    assert res_no_model.returncode != 0, "run-task.sh exited 0 when agy stream had no model events"


def test_scenarios_doc_points_to_t17():
    assert SCENARIOS_MD.is_file(), f"missing {SCENARIOS_MD}"
    text = SCENARIOS_MD.read_text(encoding="utf-8")
    m = re.search(r"^## Real agents.*?(?=^## |\Z)", text, flags=re.MULTILINE | re.DOTALL)
    assert m is not None, "SCENARIOS.md is missing '## Real agents' section"
    section = m.group(0)
    assert "E51" in section and "E61" in section, (
        "SCENARIOS.md Real agents section should reference E51/E61 (T17)"
    )
    assert "real, not faked" not in section, (
        "SCENARIOS.md Real agents section still mentions the open 'real, not faked' flag design"
    )


def _run_agy_tools_turns(stream_path: Path, out_path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(AGY_DIR / "agy_tools.py"),
            "turns",
            "--stream",
            str(stream_path),
            "--out",
            str(out_path),
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_inner_timeout_keeps_partial_turns(tmp_path: Path):
    temp_tasks = _write_single_task_toml(tmp_path / "tasks.toml")
    turns_path = tmp_path / "partial.turns.json"
    partial_lines = [
        json.dumps({"type": "init", "timestamp": "2026-11-15T12:00:00.000Z"}),
        json.dumps(
            {
                "type": "message",
                "timestamp": "2026-11-15T12:00:01.000Z",
                "role": "assistant",
                "content": "PARTIAL_ASSISTANT_SECRET_TEXT",
            }
        ),
    ]
    res, _, _ = _run_task_script(
        RUN_TASK_SH,
        tmp_path,
        seed=1,
        group="fix-test",
        tasks_file=temp_tasks,
        turns_file=turns_path,
        stream_lines=partial_lines,
        sleep_s=5.0,
        duration_max_s=4,
        tag="inner_timeout",
    )
    assert res.returncode == 124, f"expected inner timeout rc 124, got {res.returncode}: {res.stderr}"
    assert turns_path.is_file(), "run-task.sh did not write turns file on inner timeout"
    raw = turns_path.read_text(encoding="utf-8")
    assert "PARTIAL_ASSISTANT_SECRET_TEXT" not in raw
    data = json.loads(raw)
    assert [e["type"] for e in data["events"]] == ["init", "message_assistant"]


def test_agy_stderr_not_in_run_log(tmp_path: Path):
    temp_tasks = _write_single_task_toml(tmp_path / "tasks.toml")
    turns_path = tmp_path / "stderr.turns.json"
    canary = "STDERR_CANARY_TOKEN_98765"
    res, _, _ = _run_task_script(
        RUN_TASK_SH,
        tmp_path,
        seed=1,
        group="fix-test",
        tasks_file=temp_tasks,
        turns_file=turns_path,
        stderr_lines=[canary],
        tag="stderr_isolation",
    )
    assert res.returncode == 0, f"run-task.sh failed ({res.returncode}): {res.stderr}"
    assert canary not in res.stdout, "agy stderr leaked into run-task.sh stdout"
    assert canary not in res.stderr, "agy stderr leaked into run-task.sh stderr / run log"


def test_non_string_type_or_role_skipped(tmp_path: Path):
    stream_path = tmp_path / "non_string.ndjson"
    out_path = tmp_path / "non_string.turns.json"
    lines = [
        json.dumps({"type": ["bad"], "timestamp": "2026-11-15T12:00:00.000Z"}),
        json.dumps({"type": {"bad": 1}, "timestamp": "2026-11-15T12:00:00.500Z"}),
        json.dumps({"type": "message", "role": ["assistant"], "timestamp": "2026-11-15T12:00:01.000Z"}),
        json.dumps(
            {
                "type": "message",
                "role": "assistant",
                "timestamp": "2026-11-15T12:00:02.000Z",
                "content": "PRIVATE_TEXT",
            }
        ),
    ]
    stream_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = _run_agy_tools_turns(stream_path, out_path)
    assert res.returncode == 0, f"agy_tools failed ({res.returncode}): {res.stderr}"
    raw = out_path.read_text(encoding="utf-8")
    assert "PRIVATE_TEXT" not in raw
    data = json.loads(raw)
    assert data["dropped_lines"] == 0
    assert [e["type"] for e in data["events"]] == ["other", "other", "message", "message_assistant"]


def test_unicode_line_separator_kept(tmp_path: Path):
    stream_path = tmp_path / "unicode_sep.ndjson"
    out_path = tmp_path / "unicode_sep.turns.json"
    lines = [
        json.dumps({"type": "init", "timestamp": "2026-11-15T12:00:00.000Z"}),
        json.dumps(
            {
                "type": "tool_use",
                "timestamp": "2026-11-15T12:00:01.000Z",
                "tool_name": "bash",
                "tool_id": "t1",
                "parameters": {"note": "a\u2028b\u2029c\u0085d"},
            },
            ensure_ascii=False,
        ),
        json.dumps({"type": "result", "timestamp": "2026-11-15T12:00:02.000Z", "status": "success"}),
    ]
    stream_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = _run_agy_tools_turns(stream_path, out_path)
    assert res.returncode == 0, f"agy_tools failed ({res.returncode}): {res.stderr}"
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert data["dropped_lines"] == 0
    assert [e["type"] for e in data["events"]] == ["init", "tool_use", "result"]


def test_stale_streams_swept_at_start(tmp_path: Path):
    temp_tasks = _write_single_task_toml(tmp_path / "tasks.toml")
    home = tmp_path / "sweep" / "home"
    home.mkdir(parents=True, exist_ok=True)
    stale1 = home / "agy-stream.stale1"
    stale2 = home / "agy-stream.stale2"
    stale1.write_text('{"secret":"old"}\n', encoding="utf-8")
    stale2.write_text('{"secret":"old2"}\n', encoding="utf-8")
    turns_path = tmp_path / "sweep.turns.json"

    res, _, calls = _run_task_script(
        RUN_TASK_SH,
        tmp_path,
        seed=1,
        group="fix-test",
        tasks_file=temp_tasks,
        turns_file=turns_path,
        tag="sweep",
    )
    assert res.returncode == 0, f"run-task.sh failed ({res.returncode}): {res.stderr}"
    assert not stale1.exists() and not stale2.exists(), "stale agy-stream.* files were not swept"
    assert calls, "expected fake agy calls to inspect startup HOME"
    assert not any(
        entry.startswith("agy-stream.stale") for entry in calls[0]["home_entries"]
    ), "stale agy-stream.* files were still present in HOME when agy started"


def test_ts_re_ascii_digits_only(tmp_path: Path):
    stream_path = tmp_path / "arabic_digits.ndjson"
    out_path = tmp_path / "arabic_digits.turns.json"
    lines = [
        json.dumps(
            {
                "type": "message",
                "role": "assistant",
                "timestamp": "\u0662\u0660\u0662\u0666-11-15T12:00:00.000Z",
            },
            ensure_ascii=False,
        ),
        json.dumps(
            {
                "type": "message",
                "role": "assistant",
                "timestamp": "2026-11-15T12:00:01.000Z",
            }
        ),
    ]
    stream_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = _run_agy_tools_turns(stream_path, out_path)
    assert res.returncode == 0, f"agy_tools failed ({res.returncode}): {res.stderr}"
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert data["dropped_lines"] == 1, "non-ASCII digits in timestamp were not rejected"
    assert len(data["events"]) == 1
    assert data["events"][0]["timestamp"] == "2026-11-15T12:00:01.000Z"


def test_wrapper_runs_from_its_own_folder(tmp_path: Path):
    wrappers = _wrapper_scripts()
    assert wrappers, "no agy wrapper scripts found"
    temp_tasks = _write_tasks_toml_for_groups(
        tmp_path / "tasks.toml",
        [_wrapper_group(wrapper) for wrapper in wrappers],
    )
    for wrapper in wrappers:
        run_dir = tmp_path / f"rel_{wrapper.stem}"
        workdir = run_dir / "workdir"
        home = run_dir / "home"
        workdir.mkdir(parents=True, exist_ok=True)
        home.mkdir(parents=True, exist_ok=True)
        stub_bin, _ = _make_agy_stub(run_dir)
        env = {
            **os.environ,
            "PATH": f"{stub_bin}{os.pathsep}{os.environ.get('PATH', '')}",
            "PACE": "dry",
            "SEED": "1",
            "WORKDIR": str(workdir),
            "HOME": str(home),
            "TASKS_FILE": str(temp_tasks),
            "TURNS_FILE": str(run_dir / "run.turns.json"),
        }
        res = subprocess.run(
            ["bash", wrapper.name, "--run-id", f"rel-{wrapper.stem}"],
            cwd=wrapper.parent,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res.returncode == 0, (
            f"bash {wrapper.name} from {wrapper.parent} failed ({res.returncode}): {res.stderr}"
        )


def test_wrapper_duration_matches_header(tmp_path: Path):
    wrappers = _wrapper_scripts()
    assert wrappers, "no agy wrapper scripts found"
    schema = load_schema()
    for wrapper in wrappers:
        text = wrapper.read_text(encoding="utf-8")
        meta = parse_header(text, schema)
        assert meta.duration_s is not None, f"{wrapper.name} missing # duration_s header"
        assert not re.search(rf"DURATION_MAX_S\s*=\s*{meta.duration_s[1]}\b", text), (
            f"{wrapper.name} duplicates DURATION_MAX_S={meta.duration_s[1]} separately from # duration_s"
        )

    fake_agy_dir = tmp_path / "fake_agy"
    fake_agy_dir.mkdir()
    sample = wrappers[0]
    modified_text = re.sub(
        r"(#\s*duration_s:\s*)\d+-\d+",
        r"\g<1>10-90",
        sample.read_text(encoding="utf-8"),
        count=1,
    )
    (fake_agy_dir / sample.name).write_text(modified_text, encoding="utf-8")
    fake_runner = fake_agy_dir / "run-task.sh"
    fake_runner.write_text(
        "#!/usr/bin/env bash\nprintf 'DURATION_MAX_S=%s ARGS=%s\\n' \"${DURATION_MAX_S:-}\" \"$*\"\n",
        encoding="utf-8",
    )
    fake_runner.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k != "DURATION_MAX_S"}
    res = subprocess.run(
        ["bash", f"./{sample.name}"],
        cwd=fake_agy_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res.returncode == 0, f"modified wrapper failed: {res.stderr}"
    assert "600" not in res.stdout, f"wrapper still passed hardcoded 600: {res.stdout}"


def _run_wrapper_copy_with_stub_runner(
    run_dir: Path,
    wrapper_name: str,
    wrapper_text: str,
    *,
    preset_duration: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], Path]:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / wrapper_name).write_text(wrapper_text, encoding="utf-8")
    called_marker = run_dir / "runner_called"
    runner = run_dir / "run-task.sh"
    runner.write_text(
        f"#!/usr/bin/env bash\nprintf 'called\\n' > {str(called_marker)!r}\n",
        encoding="utf-8",
    )
    runner.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k != "DURATION_MAX_S"}
    if preset_duration is not None:
        env["DURATION_MAX_S"] = preset_duration
    res = subprocess.run(
        ["bash", str(run_dir / wrapper_name)],
        cwd=run_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return res, called_marker


def test_killing_wrapper_pid_stops_agy(tmp_path: Path):
    wrappers = _wrapper_scripts()
    assert wrappers, "no agy wrapper scripts found"
    for wrapper in wrappers:
        state = _run_sleeping_agy_and_send_term(
            tmp_path,
            tag=f"wrap_{wrapper.stem}",
            script=wrapper,
            group=None,
            term_sleep_s=0.15,
        )
        assert state["returncode"] == 143, (
            f"{wrapper.name}: expected trap exit 143 on SIGTERM, got {state['returncode']}"
        )
        assert state["term_seen"], f"{wrapper.name}: fake agy never received SIGTERM"
        assert state["finished_before_exit"], (
            f"{wrapper.name}: exited before agy finished shutting down"
        )
        assert not state["pid_alive_after_wait"], (
            f"{wrapper.name}: fake agy still alive after wrapper exited"
        )
        assert not state["stream_path"].exists(), (
            f"{wrapper.name}: raw stream survived SIGTERM"
        )


def test_timeout_kill_137_maps_to_124(tmp_path: Path):
    temp_tasks = _write_single_task_toml(tmp_path / "tasks.toml")
    turns_path = tmp_path / "kill137.turns.json"
    res, _, _ = _run_task_script(
        RUN_TASK_SH,
        tmp_path,
        seed=1,
        group="fix-test",
        tasks_file=temp_tasks,
        turns_file=turns_path,
        sleep_s=15.0,
        ignore_term=True,
        duration_max_s=4,
        tag="timeout_137",
    )
    assert res.returncode == 124, (
        f"expected timeout SIGKILL (137) to map to 124, got {res.returncode}: {res.stderr}"
    )
    assert turns_path.is_file(), "turns file missing after timeout SIGKILL"


def test_preflight_counts_against_duration_max(tmp_path: Path):
    temp_tasks = _write_single_task_toml(tmp_path / "tasks.toml")
    turns_path = tmp_path / "preflight_budget.turns.json"
    t0 = time.monotonic()
    res, _, calls = _run_task_script(
        RUN_TASK_SH,
        tmp_path,
        seed=1,
        group="fix-test",
        tasks_file=temp_tasks,
        turns_file=turns_path,
        preflight_sleep_s=3.5,
        sleep_s=12.0,
        duration_max_s=6,
        tag="preflight_budget",
    )
    elapsed = time.monotonic() - t0
    assert res.returncode == 124, f"expected timeout 124, got {res.returncode}: {res.stderr}"
    # The 124 must come from the inner timeout cutting a running agy short (budget left after
    # the 3.5 s preflight), not from the wrapper giving up before it launched agy.
    task_calls = [c for c in calls if not any("/usage" in a for a in c["argv"])]
    assert task_calls, f"agy was never launched for the task: {res.stderr}"
    assert elapsed < 7.5, (
        f"total runtime {elapsed:.2f}s exceeded DURATION_MAX_S=6 because preflight did not count against it"
    )


def test_wrapper_header_parse_stops_at_code(tmp_path: Path):
    sample = AGY_DIR / "fix-test.sh"
    assert sample.is_file(), f"missing {sample}"
    lines = sample.read_text(encoding="utf-8").splitlines(keepends=True)
    header_line = next(line for line in lines if re.match(r"^#\s*duration_s:", line))
    stripped = [line for line in lines if line != header_line]
    code_idx = next(i for i, line in enumerate(stripped) if line.strip() == "set -euo pipefail")
    moved = "".join(stripped[: code_idx + 1] + [header_line] + stripped[code_idx + 1 :])

    for idx, preset in enumerate((None, "321")):
        res, called_marker = _run_wrapper_copy_with_stub_runner(
            tmp_path / f"late_{idx}",
            sample.name,
            moved,
            preset_duration=preset,
        )
        assert res.returncode == 2, (
            f"preset={preset!r}: # duration_s after code should fail with exit 2, got {res.returncode}"
        )
        assert not called_marker.exists(), "wrapper ran run-task.sh despite # duration_s after code"


def test_wrapper_rejects_bad_or_missing_duration_header(tmp_path: Path):
    sample = AGY_DIR / "fix-test.sh"
    assert sample.is_file(), f"missing {sample}"
    orig_text = sample.read_text(encoding="utf-8")
    variants = {
        "trailing_chars": re.sub(
            r"^(#\s*duration_s:\s*).*$", r"\g<1>60-600xyz", orig_text, count=1, flags=re.MULTILINE
        ),
        "leading_zero": re.sub(
            r"^(#\s*duration_s:\s*).*$", r"\g<1>60-0600", orig_text, count=1, flags=re.MULTILINE
        ),
        "missing_header": re.sub(
            r"^#\s*duration_s:.*\n", "", orig_text, count=1, flags=re.MULTILINE
        ),
    }
    for label, text in variants.items():
        for preset in (None, "321"):
            res, called_marker = _run_wrapper_copy_with_stub_runner(
                tmp_path / f"{label}_{preset or 'unset'}",
                sample.name,
                text,
                preset_duration=preset,
            )
            assert res.returncode == 2, (
                f"{label} (preset={preset!r}): expected exit 2, got {res.returncode}"
            )
            assert not called_marker.exists(), f"{label}: wrapper still invoked run-task.sh"


def test_stale_workdirs_swept_at_start(tmp_path: Path):
    temp_tasks = _write_single_task_toml(tmp_path / "tasks.toml")
    run_dir = tmp_path / "sweep_work"
    home = run_dir / "home"
    home.mkdir(parents=True, exist_ok=True)
    stale1 = home / "work.stale1"
    stale2 = home / "work.stale2"
    stale1.mkdir()
    (stale1 / "secret.txt").write_text("stale\n", encoding="utf-8")
    stale2.mkdir()
    turns_path = tmp_path / "sweep_work.turns.json"

    stub_bin, log_path = _make_agy_stub(run_dir)
    env = {k: v for k, v in os.environ.items() if k != "WORKDIR"}
    env.update(
        {
            "PATH": f"{stub_bin}{os.pathsep}{os.environ.get('PATH', '')}",
            "PACE": "dry",
            "SEED": "1",
            "HOME": str(home),
            "TASKS_FILE": str(temp_tasks),
            "TURNS_FILE": str(turns_path),
        }
    )
    res = subprocess.run(
        ["bash", str(RUN_TASK_SH), "--group", "fix-test", "--run-id", "sweep-work"],
        cwd=run_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, f"run-task.sh failed ({res.returncode}): {res.stderr}"
    assert not stale1.exists() and not stale2.exists(), "stale $HOME/work.* dirs were not swept"
    calls = _read_stub_calls(log_path)
    assert calls, "expected fake agy calls to inspect startup HOME"
    assert not any(
        entry.startswith("work.stale") for entry in calls[0]["home_entries"]
    ), "stale $HOME/work.* dirs were still in HOME when agy started"


def _de_utf8_locale() -> str | None:
    """Name of an installed de_DE UTF-8 locale (`locale -a` spells it de_DE.utf8), or None."""
    try:
        out = subprocess.run(["locale", "-a"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for name in out.split():
        if name.lower().replace("-", "") in ("de_de.utf8",):
            return name
    return None


def test_budget_accounting_works_with_comma_decimal_locale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # Bash prints $EPOCHREALTIME with the locale's decimal separator (de_DE: "1796297955,784651").
    # A wrapper that assumed a dot does not fail loudly: in bash arithmetic "a,b" is the comma
    # operator, so the elapsed time silently becomes a constant and the preflight is not charged
    # against DURATION_MAX_S. So this test runs a budget where the charge is observable
    # (same shape as test_preflight_counts_against_duration_max): 3 s preflight, 6 s budget,
    # an agy that would run 12 s. Correct accounting leaves ~3 s, so the inner timeout ends the
    # run at about 6 s; the constant-elapsed bug leaves ~4 s and ends it at about 7 s.
    locale_name = _de_utf8_locale()
    if locale_name is None:
        pytest.skip("no de_DE UTF-8 locale in `locale -a`; cannot test a comma-decimal locale")
    monkeypatch.setenv("LC_ALL", locale_name)  # _run_task_script copies os.environ

    temp_tasks = _write_single_task_toml(tmp_path / "tasks.toml")
    turns_path = tmp_path / "locale.turns.json"
    stream_events = [
        json.dumps({"type": "init", "timestamp": "2026-11-15T12:00:00.000Z"}),
        json.dumps({"type": "message", "timestamp": "2026-11-15T12:00:01.000Z",
                    "role": "assistant", "content": "ok"}),
    ]
    t0 = time.monotonic()
    res, _, calls = _run_task_script(
        RUN_TASK_SH,
        tmp_path,
        seed=1,
        group="fix-test",
        tasks_file=temp_tasks,
        turns_file=turns_path,
        stream_lines=stream_events,
        preflight_sleep_s=3.0,
        sleep_s=12.0,
        duration_max_s=6,
        tag="comma_locale",
    )
    elapsed = time.monotonic() - t0
    assert res.returncode == 124, f"expected inner timeout 124 under {locale_name}: {res.returncode}: {res.stderr}"
    assert turns_path.is_file(), f"turns file not written: {res.stderr}"
    assert any(not any("/usage" in a for a in c["argv"]) for c in calls), "agy was never launched"
    assert "exhausted" not in res.stderr, res.stderr
    assert "syntax error" not in res.stderr and "arithmetic" not in res.stderr, res.stderr
    assert elapsed < 6.5, f"runtime {elapsed:.2f}s: preflight time was not charged against DURATION_MAX_S"
