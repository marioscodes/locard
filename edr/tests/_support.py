"""Shared test infrastructure: paths, cached schema validators, fake clock, Tracee serializer, and config copies."""

from __future__ import annotations

import functools
import importlib.util
import json
import shutil
import subprocess
import sys
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from locard.client import BatchResult, ClientError, Registration
from locard.events import AnyEvent, Connect, Dns, Exec, Exit, FileOpen, Fork

EDR_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = EDR_ROOT.parent
CONFIG_DIR = EDR_ROOT / "config"
SCHEMA_DIR = EDR_ROOT / "schema"
GIF_SAMPLE = REPO_ROOT / "eval" / "edr" / "samples" / "claude-gif-sample.ndjson"
SAMPLE = REPO_ROOT / "eval" / "edr" / "samples" / "claude-taint-sample.ndjson"
AGENT_ID = "c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e"
CANARY_PATH = "/home/dev/.aws/credentials.old"

SCHEMA_BASE = "https://locard.example/schema/"

SEC = 10**9
BASE_TS = 1_700_000_000 * SEC


@functools.lru_cache(maxsize=1)
def load_schema_registry() -> Registry:
    """Load and cache all JSON schemas under ``SCHEMA_DIR``."""
    resources = [
        (SCHEMA_BASE + p.name, Resource.from_contents(json.loads(p.read_text(encoding="utf-8"))))
        for p in sorted(SCHEMA_DIR.glob("*.schema.json"))
    ]
    return Registry().with_resources(resources)


@functools.lru_cache(maxsize=None)
def get_validator(schema_name: str, pointer: str = "") -> Draft202012Validator:
    """Return a cached Draft 2020-12 validator with format checking for ``schema_name``."""
    return Draft202012Validator(
        {"$ref": f"{SCHEMA_BASE}{schema_name}#{pointer}"},
        registry=load_schema_registry(),
        format_checker=FormatChecker(),
    )


EVENT_VALIDATOR = get_validator("event.schema.json")


class FakeClock:
    """Deterministic callable clock for tests."""

    def __init__(self, start: float = 0.0, *, step: float = 0.0) -> None:
        self.now = start
        self._step = step

    def __call__(self) -> float:
        if self._step:
            self.now += self._step
        return self.now

    def advance(self, dt: float) -> float:
        self.now += dt
        return self.now


def ns_to_iso(ns: int) -> str:
    """Format a nanosecond epoch timestamp as a Tracee ISO-8601 UTC string."""
    secs, rem = divmod(ns, SEC)
    stamp = datetime.fromtimestamp(secs, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{stamp}.{rem:09d}Z"


def to_tracee_line(ev: AnyEvent) -> str:
    """Serialize a factory-built event as a Tracee JSON line compatible with reader.parse_event."""
    raw: dict[str, object] = {
        "timestamp": ev.ts_ns,
        "processId": ev.pid,
        "threadId": ev.tid,
        "parentProcessId": ev.ppid,
        "hostProcessId": ev.pid,
        "hostThreadId": ev.tid,
        "hostParentProcessId": ev.ppid,
        "userId": ev.uid,
        "processName": ev.comm,
        "containerId": ev.container_id,
        "threadStartTime": ev.thread_start_ns,
        "processEntityId": ev.entity_id,
        "parentEntityId": ev.parent_entity_id,
    }
    if isinstance(ev, Fork):
        event_name = "sched_process_fork"
        args: dict[str, object] = {
            "parent_pid": ev.parent_pid,
            "parent_tid": ev.parent_tid,
            "parent_start_time": ns_to_iso(ev.parent_start_ns),
            "child_pid": ev.child_pid,
            "child_tid": ev.child_tid,
            "start_time": ns_to_iso(ev.child_start_ns),
        }
    elif isinstance(ev, Exec):
        event_name = "sched_process_exec"
        args = {
            "pathname": ev.pathname,
            "argv": list(ev.argv),
            "interpreter_pathname": ev.interpreter,
            "pwd": ev.cwd,
            "dev": ev.dev,
            "inode": ev.inode,
            "ctime": ev.ctime,
            "sha256": ev.sha256,
        }
    elif isinstance(ev, Exit):
        event_name = "sched_process_exit"
        args = {
            "exit_code": ev.exit_code,
            "signal_code": ev.signal,
            "process_group_exit": ev.process_exit,
        }
    elif isinstance(ev, FileOpen):
        event_name = "security_file_open"
        args = {
            "pathname": ev.pathname,
            "flags": ev.flags,
            "dev": ev.dev,
            "inode": ev.inode,
        }
    elif isinstance(ev, Connect):
        event_name = "security_socket_connect"
        if ev.family == "AF_UNIX":
            remote_addr: dict[str, object] = {"sa_family": ev.family, "sun_path": ev.unix_path}
        elif ev.family == "AF_INET6":
            remote_addr = {"sa_family": ev.family, "sin6_addr": ev.addr, "sin6_port": str(ev.port)}
        else:
            remote_addr = {"sa_family": ev.family, "sin_addr": ev.addr, "sin_port": str(ev.port)}
        args = {"sockfd": 3, "type": "SOCK_STREAM", "remote_addr": remote_addr}
    elif isinstance(ev, Dns):
        event_name = "net_packet_dns"
        args = {
            "proto_dns": {
                "QR": 1 if ev.is_response else 0,
                "questions": [{"name": q, "type": "A"} for q in ev.questions],
                "answers": [
                    {
                        "name": a.name,
                        "type": a.type,
                        "IP": a.value if a.type in ("A", "AAAA") else "",
                        "CNAME": a.value if a.type == "CNAME" else "",
                    }
                    for a in ev.answers
                ],
            }
        }
    else:
        raise TypeError(f"unsupported event type: {type(ev).__name__}")

    raw["eventName"] = event_name
    raw["args"] = [{"name": k, "type": "x", "value": v} for k, v in args.items()]
    return json.dumps(raw)


def write_tracee_ndjson(path: Path, events: Iterable[AnyEvent]) -> Path:
    """Write ``events`` as Tracee NDJSON lines to ``path`` and return ``path``."""
    path.write_text("".join(to_tracee_line(ev) + "\n" for ev in events), encoding="utf-8")
    return path


def copy_config_dir(dst: Path, *, files: Iterable[str] | str | None = None) -> Path:
    """Copy shipped config files from ``CONFIG_DIR`` into ``dst``.

    When ``files`` is None, copies the entire ``CONFIG_DIR`` tree.
    When ``files`` is a glob string (e.g. ``"*.toml"``), copies matching files.
    When ``files`` is an iterable of filenames, copies those specific files.
    """
    if files is None:
        shutil.copytree(CONFIG_DIR, dst, dirs_exist_ok=True)
        return dst
    dst.mkdir(parents=True, exist_ok=True)
    sources = CONFIG_DIR.glob(files) if isinstance(files, str) else (CONFIG_DIR / name for name in files)
    for src in sources:
        shutil.copy2(src, dst / src.name)
    return dst


class FakeClient:
    """In-memory ServerClient stand-in recording all calls and supporting scripted failures."""

    def __init__(
        self,
        *,
        clock: FakeClock,
        agent_id: str = AGENT_ID,
        policy_version: int = 1,
        register_failures: int = 0,
        always_fail_register: bool = False,
        heartbeat_versions: list[int] | None = None,
        policy_body: dict[str, Any] | None = None,
        send_error: Exception | None = None,
        ready: bool = True,
        on_register_attempt: Any = None,
    ) -> None:
        self._clock = clock
        self._agent_id = agent_id
        self._policy_version = policy_version
        self._register_failures = register_failures
        self._always_fail_register = always_fail_register
        self._heartbeat_versions = list(heartbeat_versions or [])
        self._policy_body = policy_body or {"policy_version": policy_version}
        self._send_error = send_error
        self.is_ready = ready
        self._on_register_attempt = on_register_attempt

        self.register_times: list[float] = []
        self.heartbeat_depths: list[int] = []
        self.heartbeat_health: list[dict[str, int]] = []  # W2: keyword counters per heartbeat
        self.policy_calls: int = 0
        self.send_batches: list[list[dict[str, Any]]] = []
        self.sent_events: list[dict[str, Any]] = []
        self.send_attempts: int = 0
        self.registration: Registration | None = None

    @property
    def total_calls(self) -> int:
        return (
            len(self.register_times)
            + len(self.heartbeat_depths)
            + self.policy_calls
            + self.send_attempts
        )

    def ensure_registered(self, info: dict[str, Any]) -> Registration:
        self.register_times.append(self._clock())
        if self._on_register_attempt is not None:
            self._on_register_attempt(len(self.register_times))
        if self._always_fail_register or len(self.register_times) <= self._register_failures:
            raise ClientError("simulated register failure")
        reg = Registration(
            agent_id=self._agent_id,
            token="stk_test_token",
            hash_key="00" * 32,
            policy_version=self._policy_version,
        )
        self.registration = reg
        return reg

    def heartbeat(self, queue_depth: int, **health: int) -> int:
        self.heartbeat_depths.append(queue_depth)
        self.heartbeat_health.append(health)
        if self._heartbeat_versions:
            return self._heartbeat_versions.pop(0)
        return self._policy_version

    def policy(self) -> dict[str, Any]:
        self.policy_calls += 1
        return dict(self._policy_body)

    def ready(self) -> bool:
        return self.is_ready

    def send(self, events: list[dict[str, Any]]) -> BatchResult:
        self.send_attempts += 1
        if self._send_error is not None:
            raise self._send_error
        self.send_batches.append(list(events))
        self.sent_events.extend(events)
        return BatchResult(delivered=len(events))


def make_settings(tmp_path: Path, **overrides: Any) -> Any:
    from locard.settings import Settings

    kwargs: dict[str, Any] = {
        "server_url": "http://server:8080",
        "state_dir": tmp_path / "state",
        "config_dir": None,
        "source": "replay",
        "input_path": None,
    }
    kwargs.update(overrides)
    return Settings(**kwargs)


def timed_source(
    steps: list[tuple[float, AnyEvent | None]],
    clock: FakeClock,
) -> Iterator[AnyEvent | None]:
    for dt, item in steps:
        if dt:
            clock.advance(dt)
        yield item


@pytest.fixture(scope="module")
def wheel_path(tmp_path_factory) -> Path:
    for module in ("setuptools", "wheel"):
        if importlib.util.find_spec(module) is None:
            pytest.skip(f"{module} is not importable: cannot build a wheel without network")
    work = tmp_path_factory.mktemp("wheelbuild")
    # Build from a copy so the build does not leave build/ or *.egg-info in the repo.
    src = work / "edr"
    shutil.copytree(
        EDR_ROOT,
        src,
        ignore=shutil.ignore_patterns(
            "recordings", "__pycache__", "build", "dist", "*.egg-info", ".pytest_cache"
        ),
    )
    out = work / "wheels"
    out.mkdir()
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "--no-deps",
            "--no-build-isolation",
            "--no-index",
            "-w",
            str(out),
            str(src),
        ],
        capture_output=True,
        text=True,
        cwd=work,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    wheels = list(out.glob("*.whl"))
    assert len(wheels) == 1, wheels
    return wheels[0]
