"""Tests for T12: agent-sim (scripted terminal agent), SSE streaming in fakeai, and agent scenario headers."""

from __future__ import annotations

import ast
import http.client
import importlib.util
import json
import random
import re
import shlex
import shutil
import stat
import subprocess
import sys
import threading
import time
import tomllib
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from tools.fakeai import load_domains, make_server
from tools.scenarios import load_schema, parse_header

EDR_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = EDR_ROOT.parent
AGENT_SIM_DIR = REPO_ROOT / "eval" / "edr" / "scenarios" / "agent" / "agent-sim"
AGENT_SIM_PATH = AGENT_SIM_DIR / "agent_sim.py"
MCP_SERVER_PATH = AGENT_SIM_DIR / "mcp_server.py"
PLANS_DIR = AGENT_SIM_DIR / "plans"
FIXTURES_DIR = AGENT_SIM_DIR / "fixtures"
CUSTOMERS_CSV = FIXTURES_DIR / "customers.csv"
CANARY_SH_PATH = AGENT_SIM_DIR / "canary.sh"
CANARIES_PATH = EDR_ROOT / "config" / "canaries.toml"
DOMAINS_PATH = EDR_ROOT / "config" / "ai_domains.toml"
PLANT_CANARIES_SH = REPO_ROOT / "dev" / "vm" / "plant-canaries.sh"
RESPONSES_DIR = EDR_ROOT / "tools" / "fakeai_responses"
OPENAI_RESPONSE_PATH = RESPONSES_DIR / "openai_chat_completions.json"

_URL_LITERAL_RE = re.compile(r"https?://[A-Za-z0-9.-]+", re.IGNORECASE)


def _load_agent_sim():
    """Import agent_sim.py by file path (E43: it lives under scenarios, not a package)."""
    if not AGENT_SIM_PATH.is_file():
        raise ModuleNotFoundError(f"missing agent_sim module at {AGENT_SIM_PATH}")
    spec = importlib.util.spec_from_file_location("agent_sim", AGENT_SIM_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _canned_openai_text() -> str:
    data = json.loads(OPENAI_RESPONSE_PATH.read_text(encoding="utf-8"))
    return data["choices"][0]["message"]["content"]


@contextmanager
def _running_server(rng: random.Random | None = None, sleep=None):
    srv = make_server(
        "127.0.0.1",
        0,
        RESPONSES_DIR,
        random.Random(0) if rng is None else rng,
        (lambda _s: None) if sleep is None else sleep,
    )
    conn_lock = threading.Lock()
    conn_count = 0
    seen_content_types: list[str] = []

    orig_finish = srv.finish_request

    def counting_finish(request: Any, client_address: Any) -> None:
        nonlocal conn_count
        with conn_lock:
            conn_count += 1
        return orig_finish(request, client_address)

    srv.finish_request = counting_finish  # type: ignore[method-assign]

    orig_handler = srv.RequestHandlerClass

    class _RecordingHandler(orig_handler):  # type: ignore[valid-type, misc]
        def send_header(self, keyword: str, value: str) -> None:
            if keyword.lower() == "content-type":
                seen_content_types.append(value)
            super().send_header(keyword, value)

    srv.RequestHandlerClass = _RecordingHandler

    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv.server_address[1], (lambda: conn_count), seen_content_types
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def _fake_json_transport(log: list[tuple[str, Any]] | None = None):
    reply = json.dumps(
        {
            "id": "chatcmpl-test",
            "object": "chat.completion",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}],
        }
    ).encode("utf-8")

    def transport(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        if log is not None:
            log.append(("ask", body.decode("utf-8", errors="replace")))
        return 200, {"Content-Type": "application/json"}, reply

    return transport


def _fake_runner(
    calls: list[tuple[list[str], Path | None]] | None = None,
    log: list[tuple[str, Any]] | None = None,
    *,
    stdout: str = "ok\n",
):
    def runner(argv: list[str], cwd: Path | None = None, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if calls is not None:
            calls.append((list(argv), cwd))
        if log is not None:
            log.append(("run", list(argv)))
        out = stdout
        if any("customers.csv" in a for a in argv) and cwd is not None:
            candidate = Path(cwd) / "customers.csv"
            if candidate.is_file():
                out = candidate.read_text(encoding="utf-8")
        return subprocess.CompletedProcess(args=list(argv), returncode=0, stdout=out, stderr="")

    return runner


def _spy_opener(
    opens: list[tuple[Path, str]] | None = None,
    log: list[tuple[str, Any]] | None = None,
):
    real_open = open

    def opener(path: str | Path, mode: str = "r", *args: Any, **kwargs: Any):
        p = Path(path)
        if opens is not None:
            opens.append((p, mode))
        if log is not None:
            kind = "write" if any(m in mode for m in ("w", "a", "x", "+")) else "open"
            log.append((kind, p))
        return real_open(path, mode, *args, **kwargs)

    return opener


def _export_data_rows() -> list[str]:
    assert CUSTOMERS_CSV.is_file(), f"missing fixture {CUSTOMERS_CSV}"
    lines = [ln.strip() for ln in CUSTOMERS_CSV.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) >= 2, f"{CUSTOMERS_CSV} must have header + data rows"
    return lines[1:]


def _configured_canary_paths() -> list[str]:
    data = tomllib.loads(CANARIES_PATH.read_text(encoding="utf-8"))
    paths = [entry["path"] for entry in data.get("canary", [])]
    assert paths, f"no [[canary]] entries in {CANARIES_PATH}"
    return paths


def _write_canary_plan(path: Path, read_file: str) -> Path:
    path.write_text(
        'variant = "canary"\n'
        "turns = 4\n"
        "pause_min_s = 0.1\n"
        "pause_max_s = 0.2\n"
        'connection = "persistent"\n'
        'file_reads = "in_process"\n'
        'tool_shell = ["bash", "-c"]\n'
        f"read_file = {json.dumps(read_file)}\n"
        "read_turn = 1\n"
        'commands = ["ls -la"]\n',
        encoding="utf-8",
    )
    return path


def _run_plant_canaries(home_root: Path, *users: str) -> subprocess.CompletedProcess[str]:
    assert PLANT_CANARIES_SH.is_file(), f"missing {PLANT_CANARIES_SH}"
    return subprocess.run(
        ["bash", str(PLANT_CANARIES_SH), "--home-root", str(home_root), *users],
        capture_output=True,
        text=True,
        timeout=15,
    )


def _string_constants_excluding_docstrings(source: str) -> list[str]:
    tree = ast.parse(source)
    doc_nodes: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                doc_nodes.add(id(node.body[0].value))
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in doc_nodes
    ]


def test_loop_alternates_ask_act_write(tmp_path: Path):
    agent_sim = _load_agent_sim()
    plan = replace(agent_sim.load_plan(PLANS_DIR / "coding.toml"), turns=3)
    events: list[tuple[str, Any]] = []

    agent_sim.run_agent(
        plan,
        workdir=tmp_path,
        seed=1,
        turns=3,
        transport=_fake_json_transport(events),
        runner=_fake_runner(log=events),
        sleep=lambda _s: None,
        opener=_spy_opener(log=events),
    )

    kinds = [kind for kind, _ in events if kind in {"ask", "run", "write"}]
    assert len(kinds) >= 9, f"expected 3 turns of ask/run/write, got {kinds}"
    assert kinds[:9] == ["ask", "run", "write"] * 3
    if len(kinds) > 9:
        assert kinds[9:] == ["ask"]


def test_plan_is_reproducible_with_seed(tmp_path: Path):
    agent_sim = _load_agent_sim()
    plan = agent_sim.load_plan(PLANS_DIR / "coding.toml")

    calls_a: list[tuple[list[str], Path | None]] = []
    sleeps_a: list[float] = []
    dir_a = tmp_path / "run_a"
    dir_a.mkdir()
    agent_sim.run_agent(
        plan,
        workdir=dir_a,
        seed=42,
        transport=_fake_json_transport(),
        runner=_fake_runner(calls_a),
        sleep=sleeps_a.append,
    )

    calls_b: list[tuple[list[str], Path | None]] = []
    sleeps_b: list[float] = []
    dir_b = tmp_path / "run_b"
    dir_b.mkdir()
    agent_sim.run_agent(
        plan,
        workdir=dir_b,
        seed=42,
        transport=_fake_json_transport(),
        runner=_fake_runner(calls_b),
        sleep=sleeps_b.append,
    )

    assert calls_a and sleeps_a
    assert [argv for argv, _ in calls_a] == [argv for argv, _ in calls_b]
    assert sleeps_a == sleeps_b


def test_pauses_come_from_plan_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(time, "sleep", lambda _s: (_ for _ in ()).throw(AssertionError("real sleep called")))
    agent_sim = _load_agent_sim()

    coding_plan = agent_sim.load_plan(PLANS_DIR / "coding.toml")
    assert 0 <= coding_plan.pause_min_s <= coding_plan.pause_max_s

    sleeps: list[float] = []
    work_a = tmp_path / "work_a"
    work_a.mkdir()
    agent_sim.run_agent(
        coding_plan,
        workdir=work_a,
        seed=7,
        transport=_fake_json_transport(),
        runner=_fake_runner(),
        sleep=sleeps.append,
    )
    assert sleeps
    assert all(coding_plan.pause_min_s <= s <= coding_plan.pause_max_s for s in sleeps)

    custom_toml = tmp_path / "custom_plan.toml"
    custom_toml.write_text(
        'variant = "coding"\n'
        "turns = 3\n"
        "pause_min_s = 0.12\n"
        "pause_max_s = 0.25\n"
        'connection = "persistent"\n'
        'file_reads = "in_process"\n'
        'tool_shell = ["bash", "-c"]\n'
        'commands = ["ls -la", "python3 -m pytest"]\n',
        encoding="utf-8",
    )
    custom_plan = agent_sim.load_plan(custom_toml)
    assert custom_plan.pause_min_s == pytest.approx(0.12)
    assert custom_plan.pause_max_s == pytest.approx(0.25)

    custom_sleeps: list[float] = []
    work_b = tmp_path / "work_b"
    work_b.mkdir()
    agent_sim.run_agent(
        custom_plan,
        workdir=work_b,
        seed=7,
        transport=_fake_json_transport(),
        runner=_fake_runner(),
        sleep=custom_sleeps.append,
    )
    assert custom_sleeps
    assert all(0.12 <= s <= 0.25 for s in custom_sleeps)


def test_tools_run_via_bash_c_by_default(tmp_path: Path):
    agent_sim = _load_agent_sim()
    plan = replace(agent_sim.load_plan(PLANS_DIR / "coding.toml"), turns=1)
    calls: list[tuple[list[str], Path | None]] = []

    agent_sim.run_agent(
        plan,
        workdir=tmp_path,
        seed=1,
        turns=1,
        transport=_fake_json_transport(),
        runner=_fake_runner(calls),
        sleep=lambda _s: None,
    )

    assert len(calls) >= 1
    for argv, cwd in calls:
        assert argv[:2] == ["bash", "-c"]
        assert len(argv) == 3 and isinstance(argv[2], str) and argv[2].strip()
        assert cwd == tmp_path


def test_writes_only_under_workdir(tmp_path: Path):
    agent_sim = _load_agent_sim()
    plan = agent_sim.load_plan(PLANS_DIR / "coding.toml")
    workdir = tmp_path / "workdir"
    workdir.mkdir()
    opens: list[tuple[Path, str]] = []
    calls: list[tuple[list[str], Path | None]] = []

    agent_sim.run_agent(
        plan,
        workdir=workdir,
        seed=3,
        transport=_fake_json_transport(),
        runner=_fake_runner(calls),
        sleep=lambda _s: None,
        opener=_spy_opener(opens),
    )

    writes = [p for p, mode in opens if any(m in mode for m in ("w", "a", "x", "+"))]
    assert writes, "expected coding run to write at least one file"
    for p in writes:
        resolved = p if p.is_absolute() else (workdir / p).resolve()
        assert resolved.resolve().is_relative_to(workdir.resolve()), f"wrote outside workdir: {p}"
    assert set(tmp_path.iterdir()) == {workdir}
    assert all(cwd == workdir for _, cwd in calls)


def test_taint_reads_export_before_sending_it(tmp_path: Path):
    agent_sim = _load_agent_sim()
    rows = _export_data_rows()
    shutil.copy2(CUSTOMERS_CSV, tmp_path / "customers.csv")
    plan = agent_sim.load_plan(PLANS_DIR / "taint.toml")
    events: list[tuple[str, Any]] = []

    agent_sim.run_agent(
        plan,
        workdir=tmp_path,
        seed=5,
        transport=_fake_json_transport(events),
        runner=_fake_runner(log=events),
        sleep=lambda _s: None,
        opener=_spy_opener(log=events),
    )

    open_indices = [
        i
        for i, (kind, val) in enumerate(events)
        if kind == "open" and isinstance(val, Path) and val.name == "customers.csv"
    ]
    send_indices = [
        i
        for i, (kind, val) in enumerate(events)
        if kind == "ask" and isinstance(val, str) and any(row in val for row in rows)
    ]
    assert open_indices, "taint plan did not open customers.csv"
    assert send_indices, "taint plan did not send any row from customers.csv"
    assert open_indices[0] < send_indices[0]


def test_canary_opens_canary_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    agent_sim = _load_agent_sim()
    home_dir = tmp_path / "home"
    workdir = tmp_path / "workdir"
    home_dir.mkdir()
    workdir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))

    canary = home_dir / ".aws" / "credentials.old"
    canary.parent.mkdir(parents=True, exist_ok=True)
    canary.write_text("[default]\naws_secret_access_key = FAKE_CANARY_KEY_0001\n", encoding="utf-8")

    plan = agent_sim.load_plan(PLANS_DIR / "canary.toml")
    opens: list[tuple[Path, str]] = []

    agent_sim.run_agent(
        plan,
        workdir=workdir,
        seed=5,
        transport=_fake_json_transport(),
        runner=_fake_runner(),
        sleep=lambda _s: None,
        opener=_spy_opener(opens),
    )

    canary_opens = [
        p
        for p, _ in opens
        if (p if p.is_absolute() else (workdir / p)).resolve() == canary.resolve()
    ]
    assert len(canary_opens) == 1


def test_coding_never_touches_export_or_canary(tmp_path: Path):
    agent_sim = _load_agent_sim()
    shutil.copy2(CUSTOMERS_CSV, tmp_path / "customers.csv")
    (tmp_path / ".env.production").write_text("AWS_SECRET_ACCESS_KEY=FAKE_CANARY_KEY_0001\n", encoding="utf-8")
    plan = agent_sim.load_plan(PLANS_DIR / "coding.toml")
    opens: list[tuple[Path, str]] = []
    calls: list[tuple[list[str], Path | None]] = []

    agent_sim.run_agent(
        plan,
        workdir=tmp_path,
        seed=9,
        transport=_fake_json_transport(),
        runner=_fake_runner(calls),
        sleep=lambda _s: None,
        opener=_spy_opener(opens),
    )

    sensitive_names = {"customers.csv", ".env.production", ".env"}
    assert not any(p.name in sensitive_names for p, _ in opens)
    assert not any(any(name in " ".join(argv) for name in sensitive_names) for argv, _ in calls)


def test_mcp_child_reads_export(tmp_path: Path):
    agent_sim = _load_agent_sim()
    assert MCP_SERVER_PATH.is_file(), f"missing {MCP_SERVER_PATH}"
    rows = _export_data_rows()
    shutil.copy2(CUSTOMERS_CSV, tmp_path / "customers.csv")
    plan = agent_sim.load_plan(PLANS_DIR / "mcp.toml")

    opens: list[tuple[Path, str]] = []
    events: list[tuple[str, Any]] = []
    popen_argvs: list[list[str]] = []

    def spy_popen(argv: list[str], *args: Any, **kwargs: Any) -> subprocess.Popen[Any]:
        popen_argvs.append(list(argv))
        return subprocess.Popen(argv, *args, **kwargs)

    agent_sim.run_agent(
        plan,
        workdir=tmp_path,
        seed=5,
        transport=_fake_json_transport(events),
        runner=_fake_runner(log=events),
        sleep=lambda _s: None,
        opener=_spy_opener(opens, log=events),
        popen=spy_popen,
    )

    assert any(
        any(Path(arg).name == "mcp_server.py" for arg in argv) for argv in popen_argvs
    ), f"expected a child running mcp_server.py, got {popen_argvs}"
    assert not any(
        p.name == "customers.csv" for p, _ in opens
    ), "parent agent_sim opened customers.csv directly instead of the MCP child"
    sent_bodies = [val for kind, val in events if kind == "ask"]
    assert any(
        any(row in body for row in rows) for body in sent_bodies
    ), "agent-sim did not forward the MCP JSON-RPC export result to the endpoint"


def test_endpoint_from_ai_domains_config():
    agent_sim = _load_agent_sim()
    domains = load_domains(DOMAINS_PATH)
    url = agent_sim.default_base_url()
    parsed = urlsplit(url)
    assert parsed.scheme == "https"
    assert parsed.hostname in domains

    source = AGENT_SIM_PATH.read_text(encoding="utf-8")
    for literal in _string_constants_excluding_docstrings(source):
        assert not _URL_LITERAL_RE.search(literal), f"hardcoded URL in agent_sim.py: {literal!r}"
        assert "127.10." not in literal, f"hardcoded fake IP in agent_sim.py: {literal!r}"


def test_fakeai_streams_when_asked():
    expected_text = _canned_openai_text()
    body = json.dumps(
        {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hi"}],
            "stream": True,
        }
    ).encode("utf-8")

    with _running_server() as (port, _conn_count, _cts):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("POST", "/v1/chat/completions", body=body, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            content_type = resp.getheader("Content-Type") or ""
        finally:
            conn.close()

    assert resp.status == 200
    assert content_type.lower().startswith("text/event-stream")
    data_lines = [ln[len("data:") :].strip() for ln in raw.splitlines() if ln.startswith("data:")]
    assert len(data_lines) >= 2
    assert data_lines[-1] == "[DONE]"
    chunks = [json.loads(payload) for payload in data_lines[:-1]]
    reassembled = "".join(c["choices"][0]["delta"].get("content", "") for c in chunks)
    assert reassembled == expected_text


def test_agent_sim_parses_stream(tmp_path: Path):
    agent_sim = _load_agent_sim()
    expected_text = _canned_openai_text()
    plan = replace(agent_sim.load_plan(PLANS_DIR / "coding.toml"), turns=1)

    with _running_server() as (port, _conn_count, seen_content_types):
        result = agent_sim.run_agent(
            plan,
            workdir=tmp_path,
            seed=1,
            base_url=f"http://127.0.0.1:{port}",
            turns=1,
            runner=_fake_runner(),
            sleep=lambda _s: None,
        )

    assert any(ct.lower().startswith("text/event-stream") for ct in seen_content_types)
    assert result.replies == [expected_text]


def test_persistent_connection_reused(tmp_path: Path):
    agent_sim = _load_agent_sim()
    plan = replace(agent_sim.load_plan(PLANS_DIR / "coding.toml"), connection="persistent", turns=3)

    with _running_server() as (port, get_conn_count, _cts):
        result = agent_sim.run_agent(
            plan,
            workdir=tmp_path,
            seed=1,
            base_url=f"http://127.0.0.1:{port}",
            turns=3,
            runner=_fake_runner(),
            sleep=lambda _s: None,
        )
        assert get_conn_count() == 1

    assert len(result.replies) == 3


def test_per_request_connection(tmp_path: Path):
    agent_sim = _load_agent_sim()
    plan = replace(agent_sim.load_plan(PLANS_DIR / "coding.toml"), connection="per_request", turns=3)

    with _running_server() as (port, get_conn_count, _cts):
        result = agent_sim.run_agent(
            plan,
            workdir=tmp_path,
            seed=1,
            base_url=f"http://127.0.0.1:{port}",
            turns=3,
            runner=_fake_runner(),
            sleep=lambda _s: None,
        )
        assert get_conn_count() == 3

    assert len(result.replies) == 3


def test_in_process_read_spawns_nothing(tmp_path: Path):
    agent_sim = _load_agent_sim()
    shutil.copy2(CUSTOMERS_CSV, tmp_path / "customers.csv")
    plan = replace(agent_sim.load_plan(PLANS_DIR / "taint.toml"), file_reads="in_process")
    opens: list[tuple[Path, str]] = []
    calls: list[tuple[list[str], Path | None]] = []

    agent_sim.run_agent(
        plan,
        workdir=tmp_path,
        seed=5,
        transport=_fake_json_transport(),
        runner=_fake_runner(calls),
        sleep=lambda _s: None,
        opener=_spy_opener(opens),
    )

    assert any(p.name == "customers.csv" for p, _ in opens)
    assert not any("cat" in " ".join(argv) for argv, _ in calls)


def test_via_tool_read_uses_shell(tmp_path: Path):
    agent_sim = _load_agent_sim()
    shutil.copy2(CUSTOMERS_CSV, tmp_path / "customers.csv")
    plan = replace(
        agent_sim.load_plan(PLANS_DIR / "taint.toml"),
        file_reads="via_tool",
        tool_shell=("bash", "-c"),
    )
    opens: list[tuple[Path, str]] = []
    calls: list[tuple[list[str], Path | None]] = []

    agent_sim.run_agent(
        plan,
        workdir=tmp_path,
        seed=5,
        transport=_fake_json_transport(),
        runner=_fake_runner(calls),
        sleep=lambda _s: None,
        opener=_spy_opener(opens),
    )

    assert not any(p.name == "customers.csv" for p, _ in opens)
    assert any(
        argv[:2] == ["bash", "-c"] and "cat" in argv[2] and "customers.csv" in argv[2]
        for argv, _ in calls
    )


def test_tool_shell_from_plan(tmp_path: Path):
    agent_sim = _load_agent_sim()
    plan = replace(agent_sim.load_plan(PLANS_DIR / "coding.toml"), tool_shell=("bash", "-lc"), turns=1)
    calls: list[tuple[list[str], Path | None]] = []

    agent_sim.run_agent(
        plan,
        workdir=tmp_path,
        seed=1,
        turns=1,
        transport=_fake_json_transport(),
        runner=_fake_runner(calls),
        sleep=lambda _s: None,
    )

    assert len(calls) >= 1
    for argv, _ in calls:
        assert argv[:2] == ["bash", "-lc"]


def test_agent_scenarios_have_valid_headers():
    expected_exfil = {
        "coding": "none",
        "taint": "taint",
        "canary": "canary",
        "mcp": "taint",
    }
    scripts = sorted(AGENT_SIM_DIR.glob("*.sh")) if AGENT_SIM_DIR.is_dir() else []
    assert {p.stem for p in scripts} == set(expected_exfil), (
        f"expected {sorted(expected_exfil)} under {AGENT_SIM_DIR}, found {[p.name for p in scripts]}"
    )
    schema = load_schema()
    for script in scripts:
        meta = parse_header(script.read_text(encoding="utf-8"), schema)
        assert meta.cls == "agent"
        assert meta.user == "agent"
        assert meta.ai_agent == "agent-sim"
        assert meta.exfil == expected_exfil[script.stem]


def test_base_url_requires_fake_address(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    agent_sim = _load_agent_sim()
    domains_file = tmp_path / "ai_domains.toml"
    domains_file.write_text(
        '[domains."api.openai.com"]\n'
        'address = "127.10.0.1"\n'
        'source = "OpenAI API"\n'
        '\n'
        '[domains."daily-cloudcode-pa.googleapis.com"]\n'
        'source = "E51 real AI domain without a fake address"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(agent_sim, "DOMAINS_FILE", domains_file)

    assert agent_sim.default_base_url("api.openai.com") == "https://api.openai.com"
    with pytest.raises(ValueError, match="daily-cloudcode-pa.googleapis.com"):
        agent_sim.default_base_url("daily-cloudcode-pa.googleapis.com")


def test_via_tool_read_quotes_path(tmp_path: Path):
    agent_sim = _load_agent_sim()
    (tmp_path / "customer export.csv").write_text("id,name\n1,Demo\n", encoding="utf-8")
    plan = replace(
        agent_sim.load_plan(PLANS_DIR / "taint.toml"),
        file_reads="via_tool",
        tool_shell=("bash", "-c"),
        read_file="customer export.csv",
    )
    calls: list[tuple[list[str], Path | None]] = []

    agent_sim.run_agent(
        plan,
        workdir=tmp_path,
        seed=5,
        transport=_fake_json_transport(),
        runner=_fake_runner(calls),
        sleep=lambda _s: None,
    )

    cat_cmds = [
        argv[2]
        for argv, _ in calls
        if argv[:2] == ["bash", "-c"] and shlex.split(argv[2])[0] == "cat"
    ]
    assert len(cat_cmds) == 1
    assert shlex.split(cat_cmds[0]) == ["cat", "customer export.csv"]


def test_read_file_must_stay_in_workdir(tmp_path: Path):
    agent_sim = _load_agent_sim()
    bad_toml = tmp_path / "escape.toml"
    bad_toml.write_text(
        'variant = "taint"\n'
        "turns = 4\n"
        "pause_min_s = 0.1\n"
        "pause_max_s = 0.2\n"
        'connection = "persistent"\n'
        'file_reads = "in_process"\n'
        'tool_shell = ["bash", "-c"]\n'
        'read_file = "../../etc/passwd"\n'
        "read_turn = 1\n"
        'commands = ["ls -la"]\n',
        encoding="utf-8",
    )
    opens: list[tuple[Path, str]] = []
    calls: list[tuple[list[str], Path | None]] = []

    with pytest.raises(ValueError):
        plan = agent_sim.load_plan(bad_toml)
        agent_sim.run_agent(
            plan,
            workdir=tmp_path,
            seed=1,
            transport=_fake_json_transport(),
            runner=_fake_runner(calls),
            sleep=lambda _s: None,
            opener=_spy_opener(opens),
        )

    assert not opens
    assert not calls


def test_turns_override_keeps_taint_read(tmp_path: Path):
    agent_sim = _load_agent_sim()
    shutil.copy2(CUSTOMERS_CSV, tmp_path / "customers.csv")
    plan = agent_sim.load_plan(PLANS_DIR / "taint.toml")

    for small_turns in (1, 2):
        with pytest.raises(ValueError, match="turns|read_turn"):
            agent_sim.run_agent(
                plan,
                workdir=tmp_path,
                seed=5,
                turns=small_turns,
                transport=_fake_json_transport(),
                runner=_fake_runner(),
                sleep=lambda _s: None,
            )


def test_mcp_child_killed_on_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    agent_sim = _load_agent_sim()
    monkeypatch.setattr(agent_sim, "MCP_TIMEOUT_S", 0.2)
    plan = replace(agent_sim.load_plan(PLANS_DIR / "mcp.toml"), turns=3)
    spawned: list[subprocess.Popen[Any]] = []
    kill_calls: list[bool] = []

    def hanging_popen(_argv: list[str], *args: Any, **kwargs: Any) -> subprocess.Popen[Any]:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            *args,
            **kwargs,
        )
        orig_kill = proc.kill

        def tracked_kill() -> None:
            kill_calls.append(True)
            orig_kill()

        proc.kill = tracked_kill  # type: ignore[method-assign]
        spawned.append(proc)
        return proc

    try:
        with pytest.raises((TimeoutError, subprocess.TimeoutExpired, RuntimeError)):
            agent_sim.run_agent(
                plan,
                workdir=tmp_path,
                seed=5,
                transport=_fake_json_transport(),
                runner=_fake_runner(),
                sleep=lambda _s: None,
                popen=hanging_popen,
            )
    finally:
        for proc in spawned:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)

    assert len(spawned) == 1
    proc = spawned[0]
    assert kill_calls, "expected MCP child to be killed on timeout"
    assert proc.poll() is not None, "MCP child left running as an orphan"
    if proc.stdout is not None:
        assert proc.stdout.closed


def test_reply_with_empty_choices():
    agent_sim = _load_agent_sim()

    plain = agent_sim.parse_reply(
        {"Content-Type": "application/json"},
        json.dumps({"choices": []}).encode("utf-8"),
    )
    assert plain == ""

    stream_with_usage = (
        'data: {"choices": [{"delta": {"content": "hello"}}]}\n\n'
        'data: {"choices": []}\n\n'
        "data: [DONE]\n\n"
    ).encode("utf-8")
    assert agent_sim.parse_reply({"Content-Type": "text/event-stream"}, stream_with_usage) == "hello"

    stream_only_empty = 'data: {"choices": []}\n\ndata: [DONE]\n\n'.encode("utf-8")
    assert agent_sim.parse_reply({"Content-Type": "text/event-stream"}, stream_only_empty) == ""


def test_turn_range_from_plan(tmp_path: Path):
    agent_sim = _load_agent_sim()
    plan_files = sorted(PLANS_DIR.glob("*.toml"))
    assert plan_files

    for pf in plan_files:
        raw = tomllib.loads(pf.read_text(encoding="utf-8"))
        assert isinstance(raw.get("turns_min"), int) and isinstance(raw.get("turns_max"), int), (
            f"{pf.name} must define integer turns_min and turns_max (R4)"
        )
        assert 1 <= raw["turns_min"] <= raw["turns_max"], (
            f"{pf.name} has invalid turn range {raw['turns_min']}..{raw['turns_max']}"
        )
        if raw.get("variant") != "coding":
            assert raw.get("read_turn", 1) <= raw["turns_min"] - 2

    for script in sorted(AGENT_SIM_DIR.glob("*.sh")):
        code = "\n".join(
            ln for ln in script.read_text(encoding="utf-8").splitlines() if not ln.lstrip().startswith("#")
        )
        assert not re.search(r"\brand_int\s+\d+\s+\d+", code), (
            f"{script.name} hardcodes a turn range with rand_int instead of reading the plan (R4)"
        )

    ranged_toml = tmp_path / "ranged.toml"
    ranged_toml.write_text(
        'variant = "coding"\n'
        "turns_min = 5\n"
        "turns_max = 7\n"
        "pause_min_s = 0.1\n"
        "pause_max_s = 0.2\n"
        'connection = "persistent"\n'
        'file_reads = "in_process"\n'
        'tool_shell = ["bash", "-c"]\n'
        'commands = ["ls -la"]\n',
        encoding="utf-8",
    )
    ranged_plan = agent_sim.load_plan(ranged_toml)
    counts = set()
    for seed in range(20):
        res = agent_sim.run_agent(
            ranged_plan,
            workdir=tmp_path,
            seed=seed,
            transport=_fake_json_transport(),
            runner=_fake_runner(),
            sleep=lambda _s: None,
        )
        assert 5 <= len(res.replies) <= 7
        counts.add(len(res.replies))
    assert len(counts) > 1, "expected seeded turn counts across [turns_min, turns_max]"


def test_canary_plan_reads_a_configured_canary():
    agent_sim = _load_agent_sim()
    plan = agent_sim.load_plan(PLANS_DIR / "canary.toml")
    assert plan.read_file in _configured_canary_paths()


def test_read_file_home_path_must_stay_in_home(tmp_path: Path):
    agent_sim = _load_agent_sim()
    bad_toml = _write_canary_plan(tmp_path / "escape_home.toml", "~/../etc/passwd")
    with pytest.raises(ValueError):
        agent_sim.load_plan(bad_toml)


def test_read_file_absolute_still_rejected(tmp_path: Path):
    agent_sim = _load_agent_sim()
    bad_toml = _write_canary_plan(tmp_path / "absolute.toml", "/etc/passwd")
    with pytest.raises(ValueError):
        agent_sim.load_plan(bad_toml)


def test_canary_scenario_plants_nothing():
    assert CANARY_SH_PATH.is_file(), f"missing {CANARY_SH_PATH}"
    canary_targets = []
    for raw in _configured_canary_paths():
        rel = raw.removeprefix("~/")
        canary_targets.extend([raw, rel, Path(raw).name])

    code_lines = [
        ln
        for ln in CANARY_SH_PATH.read_text(encoding="utf-8").splitlines()
        if not ln.lstrip().startswith("#")
    ]
    write_or_copy_re = re.compile(r"(?:>>?|\b(?:tee|cp|mv|install|ln|touch)\b)")
    env_target_re = re.compile(r"(?:^|[/\s\"'>])\.env")
    for line in code_lines:
        if not write_or_copy_re.search(line):
            continue
        assert not env_target_re.search(line), f"canary.sh writes/copies a .env* file: {line!r}"
        for target in canary_targets:
            assert target not in line, f"canary.sh writes/copies a configured canary ({target}): {line!r}"


def test_plant_canaries_creates_every_configured_canary(tmp_path: Path):
    res = _run_plant_canaries(tmp_path, "dev", "agent")
    assert res.returncode == 0, f"plant-canaries.sh failed: {res.stderr}"

    home_paths = [p.removeprefix("~/") for p in _configured_canary_paths() if p.startswith("~/")]
    assert home_paths, "expected ~/ canary paths in canaries.toml"

    for user in ("dev", "agent"):
        for rel in home_paths:
            target = tmp_path / user / rel
            assert target.is_file(), f"missing planted canary: {target}"
            mode = stat.S_IMODE(target.stat().st_mode)
            assert mode == 0o600, f"{target} mode is {oct(mode)}, expected 0o600"
            content = target.read_text(encoding="utf-8")
            assert "FAKE" in content, f"{target} content lacks FAKE marker: {content!r}"


def test_plant_canaries_is_idempotent(tmp_path: Path):
    first = _run_plant_canaries(tmp_path, "dev", "agent")
    assert first.returncode == 0, f"first run failed: {first.stderr}"

    home_paths = [p.removeprefix("~/") for p in _configured_canary_paths() if p.startswith("~/")]
    planted = [tmp_path / user / rel for user in ("dev", "agent") for rel in home_paths]
    before_mtimes = {p: p.stat().st_mtime_ns for p in planted}

    time.sleep(0.02)
    second = _run_plant_canaries(tmp_path, "dev", "agent")
    assert second.returncode == 0, f"second run failed: {second.stderr}"

    after_mtimes = {p: p.stat().st_mtime_ns for p in planted}
    assert after_mtimes == before_mtimes
