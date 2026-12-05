"""Tests for locard.client (T8).

Uses a local ThreadingHTTPServer on 127.0.0.1:0 with per-test scripted responses
and validates every outgoing request body against edr/schema/.
"""

from __future__ import annotations

import json
import logging
import stat
import threading
import time
import urllib.request
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from locard.client import (
    BatchResult,
    ClientError,
    EventQueue,
    Registration,
    ServerClient,
    registration_info,
)

SCHEMA_DIR = Path(__file__).resolve().parents[1] / "schema"
SCHEMA_BASE = "https://locard.example/schema/"
AGENT_ID = "8d116ece-1738-47d9-bd9c-172411e20b8f"
TOKEN_1 = "stk_test_token_one_0123456789abcdef0123456789abcdef"
TOKEN_2 = "stk_test_token_two_fedcba9876543210fedcba9876543210"
HASH_KEY = "9c" * 32


def _build_registry() -> Registry:
    resources = [
        (SCHEMA_BASE + path.name, Resource.from_contents(json.loads(path.read_text())))
        for path in SCHEMA_DIR.glob("*.schema.json")
    ]
    return Registry().with_resources(resources)


_REGISTRY = _build_registry()


def validator_for(schema_file: str, pointer: str = "") -> Draft202012Validator:
    return Draft202012Validator(
        {"$ref": f"{SCHEMA_BASE}{schema_file}#{pointer}"},
        registry=_REGISTRY,
        format_checker=FormatChecker(),
    )


@dataclass
class RecordedRequest:
    method: str
    path: str
    headers: dict[str, str]
    body: Any


class FakeServer:
    """In-process HTTP server on 127.0.0.1:0 recording requests and playing scripted responses."""

    def __init__(self) -> None:
        self.requests: list[RecordedRequest] = []
        self.responses: list[tuple[int, Any]] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b""
                body = json.loads(raw.decode("utf-8")) if raw else None
                headers = {k.lower(): v for k, v in self.headers.items()}
                with parent._lock:
                    parent.requests.append(RecordedRequest(self.command, self.path, headers, body))
                    if parent.responses:
                        status, resp_body = parent.responses.pop(0)
                    else:
                        status, resp_body = 500, {"error": "no scripted response left"}
                payload = json.dumps(resp_body).encode("utf-8") if resp_body is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if payload:
                    self.wfile.write(payload)

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        host, port = self._httpd.server_address
        return f"http://{host}:{port}"

    def script(self, *responses: tuple[int, Any]) -> None:
        with self._lock:
            self.responses.extend(responses)

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


@pytest.fixture
def fake_server():
    srv = FakeServer()
    try:
        yield srv
    finally:
        srv.close()


def _reg_info() -> dict[str, Any]:
    return {
        "schema_version": 2,
        "kind": "edr",
        "hostname": "dev-laptop-03",
        "os": "linux",
        "os_version": "Ubuntu 24.04 (6.8.0)",
        "agent_version": "0.1.0",
        "os_user": "alice",
        "collector": {"source": "tracee", "name": "tracee", "version": "unknown"},
        "kernel": "6.8.0",
    }


def _reg_response(
    *,
    agent_id: str = AGENT_ID,
    token: str = TOKEN_1,
    policy_version: int = 1,
) -> dict[str, Any]:
    return {
        "agent_id": agent_id,
        "token": token,
        "hash_key": HASH_KEY,
        "employee_id": "6513270e-269e-4d37-b2a7-4de452e6b438",
        "policy_version": policy_version,
    }


def _hb_response(policy_version: int = 1) -> dict[str, Any]:
    return {"policy_version": policy_version, "server_time": "2026-11-16T10:00:00Z"}


def _policy_response(policy_version: int = 1) -> dict[str, Any]:
    return {
        "policy_version": policy_version,
        "mode": "monitor",
        "fail_mode": "open",
        "allowed_ai_tools": ["Microsoft Copilot"],
        "blocked_ai_tools": [],
        "dlp_categories": ["api_key"],
        "ai_tool_domains": {"ChatGPT": ["chatgpt.com"]},
        "heartbeat_seconds": 30,
        "coach_message": "Use sanctioned tools.",
        "approved_alternative": "Microsoft Copilot",
    }


def _batch_ok(accepted: int, duplicates: int = 0, rejected: list[dict[str, str]] | None = None) -> dict[str, Any]:
    return {
        "accepted": accepted,
        "duplicates": duplicates,
        "rejected": rejected or [],
    }


def _make_event(n: int = 0, *, agent_id: str = AGENT_ID) -> dict[str, Any]:
    return {
        "event_id": str(uuid.UUID(int=0x10000000_0000_4000_8000_000000000000 + n)),
        "agent_id": agent_id,
        "occurred_at": "2026-11-16T09:41:07.123Z",
        "event_type": "agent_detected",
        "process": "python3",
        "action_taken": "logged",
        "policy_version": 1,
        "process_chain": ["bash", "node:claude", "python3"],
        "evidence": [{"detector": "agent_loop", "bits": 4.5, "detail": "burst of tool calls"}],
    }


class FakeClock:
    def __init__(self, start: float = 1794823200.0) -> None:  # 2026-11-16T10:00:00Z
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _make_client(
    fake_server: FakeServer,
    tmp_path: Path,
    clock: FakeClock | None = None,
) -> ServerClient:
    return ServerClient(
        fake_server.url,
        tmp_path / "state.json",
        clock=clock if clock is not None else FakeClock(),
    )


def test_register_sends_schema_payload(fake_server: FakeServer, tmp_path: Path) -> None:
    fake_server.script((201, _reg_response(policy_version=4)))
    client = _make_client(fake_server, tmp_path)

    reg = client.ensure_registered(_reg_info())

    assert len(fake_server.requests) == 1
    req = fake_server.requests[0]
    assert req.method == "POST"
    assert req.path == "/api/agents/register"
    validator_for("register-request.schema.json").validate(req.body)
    assert req.body["kind"] == "edr"
    assert reg == Registration(agent_id=AGENT_ID, token=TOKEN_1, hash_key=HASH_KEY, policy_version=4)


def test_registration_saved_and_reused(fake_server: FakeServer, tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    fake_server.script((201, _reg_response(policy_version=2)))

    c1 = ServerClient(fake_server.url, state_path, clock=FakeClock())
    reg1 = c1.ensure_registered(_reg_info())

    assert len(fake_server.requests) == 1
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600

    c2 = ServerClient(fake_server.url, state_path, clock=FakeClock())
    reg2 = c2.ensure_registered(_reg_info())

    assert len(fake_server.requests) == 1
    assert reg2 == reg1


def test_bearer_token_on_sensor_calls(fake_server: FakeServer, tmp_path: Path) -> None:
    fake_server.script(
        (201, _reg_response()),
        (200, _hb_response(1)),
        (200, _policy_response(1)),
        (200, _batch_ok(1)),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_reg_info())

    client.heartbeat(0)
    pol = client.policy()
    res = client.send([_make_event(1)])

    assert isinstance(pol, dict)
    assert isinstance(res, BatchResult)
    assert [r.path for r in fake_server.requests] == [
        "/api/agents/register",
        f"/api/agents/{AGENT_ID}/heartbeat",
        f"/api/agents/{AGENT_ID}/policy",
        "/api/events",
    ]
    for req in fake_server.requests[1:]:
        assert req.headers.get("authorization") == f"Bearer {TOKEN_1}"


def test_token_never_logged(
    fake_server: FakeServer,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    fake_server.script(
        (201, _reg_response(token=TOKEN_1)),
        (500, {"error": "internal server error"}),
        (200, _hb_response(1)),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_reg_info())

    try:
        client.heartbeat(0)
    except Exception as exc:
        assert TOKEN_1 not in str(exc)

    fake_server.responses.clear()
    fake_server.script(
        (500, {"error": "internal server error"}),
        (200, _batch_ok(1)),
    )
    try:
        client.send([_make_event(1)])
    except Exception as exc:
        assert TOKEN_1 not in str(exc)

    assert TOKEN_1 not in caplog.text
    for rec in caplog.records:
        assert TOKEN_1 not in rec.getMessage()
        assert TOKEN_1 not in str(rec.args)


def test_heartbeat_returns_policy_version(fake_server: FakeServer, tmp_path: Path) -> None:
    fake_server.script(
        (201, _reg_response(policy_version=1)),
        (200, _hb_response(policy_version=7)),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_reg_info())

    version = client.heartbeat(queue_depth=4)

    assert version == 7
    hb_req = fake_server.requests[1]
    assert hb_req.method == "POST"
    assert hb_req.path == f"/api/agents/{AGENT_ID}/heartbeat"
    validator_for("heartbeat.schema.json").validate(hb_req.body)


def test_batches_of_at_most_50(fake_server: FakeServer, tmp_path: Path) -> None:
    fake_server.script(
        (201, _reg_response()),
        (200, _batch_ok(50)),
        (200, _batch_ok(50)),
        (200, _batch_ok(20)),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_reg_info())

    queue = EventQueue()
    events = [_make_event(i) for i in range(120)]
    for ev in events:
        queue.put(ev)

    delivered = queue.flush(client)

    assert delivered == 120
    event_reqs = [r for r in fake_server.requests if r.path == "/api/events"]
    assert [len(r.body) for r in event_reqs] == [50, 50, 20]
    batch_validator = validator_for("events-batch.schema.json")
    for r in event_reqs:
        batch_validator.validate(r.body)
    sent_ids = [e["event_id"] for r in event_reqs for e in r.body]
    assert sent_ids == [e["event_id"] for e in events]
    assert queue.flush(client) == 0


def test_send_one_attempt_no_sleep(
    fake_server: FakeServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(TypeError):
        ServerClient(fake_server.url, tmp_path / "unused.json", sleep=lambda _: None)  # type: ignore[call-arg]

    def _forbid_sleep(_: float) -> None:
        raise AssertionError("send() must not sleep")

    monkeypatch.setattr(time, "sleep", _forbid_sleep)
    fake_server.script(
        (201, _reg_response()),
        (500, {"error": "temporary failure"}),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_reg_info())

    res = client.send([_make_event(1)])

    assert isinstance(res, BatchResult)
    assert not res.ok
    assert res.delivered == 0
    event_reqs = [r for r in fake_server.requests if r.path == "/api/events"]
    assert len(event_reqs) == 1


def test_failed_batch_stays_queued(fake_server: FakeServer, tmp_path: Path) -> None:
    clock = FakeClock()
    fake_server.script(
        (201, _reg_response()),
        (500, {"error": "down"}),
        (200, _batch_ok(50)),
        (200, _batch_ok(10)),
    )
    client = _make_client(fake_server, tmp_path, clock)
    client.ensure_registered(_reg_info())

    queue = EventQueue()
    events = [_make_event(i) for i in range(60)]
    for ev in events:
        queue.put(ev)

    assert queue.flush(client) == 0
    assert len(queue) == 60
    assert len([r for r in fake_server.requests if r.path == "/api/events"]) == 1

    clock.advance(1.0)
    assert queue.flush(client) == 60
    assert len(queue) == 0
    event_reqs = [r for r in fake_server.requests if r.path == "/api/events"]
    assert [e["event_id"] for r in event_reqs[1:] for e in r.body] == [e["event_id"] for e in events]


def test_flush_waits_for_next_try(fake_server: FakeServer, tmp_path: Path) -> None:
    clock = FakeClock()
    fake_server.script(
        (201, _reg_response()),
        (500, {"error": "down"}),
        (200, _batch_ok(2)),
    )
    client = _make_client(fake_server, tmp_path, clock)
    client.ensure_registered(_reg_info())

    queue = EventQueue()
    events = [_make_event(1), _make_event(2)]
    for ev in events:
        queue.put(ev)

    assert queue.flush(client) == 0
    clock.advance(0.5)
    assert queue.flush(client) == 0
    assert len([r for r in fake_server.requests if r.path == "/api/events"]) == 1

    clock.advance(0.5)
    assert queue.flush(client) == 2
    event_reqs = [r for r in fake_server.requests if r.path == "/api/events"]
    assert len(event_reqs) == 2
    expected_ids = [e["event_id"] for e in events]
    assert [e["event_id"] for e in event_reqs[0].body] == expected_ids
    assert [e["event_id"] for e in event_reqs[1].body] == expected_ids


def test_backoff_doubles_to_cap(fake_server: FakeServer, tmp_path: Path) -> None:
    clock = FakeClock()
    fake_server.script(
        (201, _reg_response()),
        *[(500, {"error": "still down"}) for _ in range(8)],
        (200, _batch_ok(1)),
        (500, {"error": "down again"}),
        (200, _batch_ok(1)),
    )
    client = _make_client(fake_server, tmp_path, clock)
    client.ensure_registered(_reg_info())

    queue = EventQueue()
    queue.put(_make_event(1))

    def _event_posts() -> int:
        return len([r for r in fake_server.requests if r.path == "/api/events"])

    assert queue.flush(client) == 0
    assert _event_posts() == 1

    expected_gaps = [1, 2, 4, 8, 16, 32, 60, 60]
    for idx, gap in enumerate(expected_gaps):
        clock.advance(gap - 0.25)
        assert queue.flush(client) == 0
        assert _event_posts() == idx + 1

        clock.advance(0.25)
        delivered = queue.flush(client)
        assert _event_posts() == idx + 2
        if idx < len(expected_gaps) - 1:
            assert delivered == 0
        else:
            assert delivered == 1

    # Success resets the backoff back to 1 s.
    queue.put(_make_event(2))
    assert queue.flush(client) == 0
    posts_before = _event_posts()
    clock.advance(0.5)
    assert queue.flush(client) == 0
    assert _event_posts() == posts_before
    clock.advance(0.5)
    assert queue.flush(client) == 1
    assert _event_posts() == posts_before + 1


def test_partial_flush_keeps_rest(fake_server: FakeServer, tmp_path: Path) -> None:
    clock = FakeClock()
    fake_server.script(
        (201, _reg_response()),
        (200, _batch_ok(50)),
        (500, {"error": "down"}),
        (200, _batch_ok(50)),
        (200, _batch_ok(20)),
    )
    client = _make_client(fake_server, tmp_path, clock)
    client.ensure_registered(_reg_info())

    queue = EventQueue()
    events = [_make_event(i) for i in range(120)]
    for ev in events:
        queue.put(ev)

    assert queue.flush(client) == 50
    assert len(queue) == 70

    clock.advance(1.0)
    assert queue.flush(client) == 70
    assert len(queue) == 0
    event_reqs = [r for r in fake_server.requests if r.path == "/api/events"]
    assert [len(r.body) for r in event_reqs] == [50, 50, 50, 20]
    assert event_reqs[2].body[0]["event_id"] == events[50]["event_id"]
    assert [e["event_id"] for r in event_reqs[2:] for e in r.body] == [
        e["event_id"] for e in events[50:]
    ]


def test_exception_during_send_keeps_batch(
    fake_server: FakeServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_server.script(
        (201, _reg_response()),
        (200, _batch_ok(3)),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_reg_info())

    queue = EventQueue()
    events = [_make_event(1), _make_event(2), _make_event(3)]
    for ev in events:
        queue.put(ev)

    def _interrupt(*args: Any, **kwargs: Any) -> Any:
        raise KeyboardInterrupt("interrupted")

    monkeypatch.setattr(urllib.request, "urlopen", _interrupt)
    with pytest.raises(KeyboardInterrupt):
        queue.flush(client)

    assert len(queue) == 3
    monkeypatch.undo()
    assert queue.flush(client) == 3
    event_reqs = [r for r in fake_server.requests if r.path == "/api/events"]
    assert len(event_reqs) == 1
    assert [e["event_id"] for e in event_reqs[0].body] == [e["event_id"] for e in events]


def test_reregister_failure_retried_next_flush(fake_server: FakeServer, tmp_path: Path) -> None:
    clock = FakeClock()
    fake_server.script(
        (201, _reg_response(token=TOKEN_1)),
        (401, {"error": "unknown token"}),
        (503, {"error": "register unavailable"}),
        (401, {"error": "unknown token"}),
        (201, _reg_response(token=TOKEN_2)),
        (200, _batch_ok(2)),
    )
    client = _make_client(fake_server, tmp_path, clock)
    client.ensure_registered(_reg_info())

    queue = EventQueue()
    events = [_make_event(1), _make_event(2)]
    for ev in events:
        queue.put(ev)

    assert queue.flush(client) == 0
    assert len(queue) == 2

    clock.advance(1.0)
    assert queue.flush(client) == 2
    assert len(queue) == 0
    assert [(r.method, r.path) for r in fake_server.requests] == [
        ("POST", "/api/agents/register"),
        ("POST", "/api/events"),
        ("POST", "/api/agents/register"),
        ("POST", "/api/events"),
        ("POST", "/api/agents/register"),
        ("POST", "/api/events"),
    ]
    assert fake_server.requests[5].headers.get("authorization") == f"Bearer {TOKEN_2}"


def test_malformed_200_keeps_batch(fake_server: FakeServer, tmp_path: Path) -> None:
    clock = FakeClock()
    fake_server.script(
        (201, _reg_response()),
        (200, {}),
        (200, {"accepted": None}),
        (200, _batch_ok(1)),
    )
    client = _make_client(fake_server, tmp_path, clock)
    client.ensure_registered(_reg_info())

    queue = EventQueue()
    ev = _make_event(1)
    queue.put(ev)

    assert queue.flush(client) == 0
    assert len(queue) == 1

    clock.advance(0.5)
    assert queue.flush(client) == 0
    assert len([r for r in fake_server.requests if r.path == "/api/events"]) == 1

    clock.advance(0.5)
    assert queue.flush(client) == 0
    assert len(queue) == 1
    assert len([r for r in fake_server.requests if r.path == "/api/events"]) == 2

    clock.advance(1.0)
    assert queue.flush(client) == 0
    assert len([r for r in fake_server.requests if r.path == "/api/events"]) == 2

    clock.advance(1.0)
    assert queue.flush(client) == 1
    assert len(queue) == 0


def test_queue_bound_only_loss_while_down(fake_server: FakeServer, tmp_path: Path) -> None:
    clock = FakeClock()
    fake_server.script(
        (201, _reg_response()),
        (500, {"error": "down"}),
        (200, _batch_ok(50)),
        (200, _batch_ok(50)),
    )
    client = _make_client(fake_server, tmp_path, clock)
    client.ensure_registered(_reg_info())

    queue = EventQueue(max_events=100)
    events = [_make_event(i) for i in range(105)]
    for ev in events[:60]:
        queue.put(ev)

    assert queue.flush(client) == 0
    assert len(queue) == 60

    for ev in events[60:]:
        queue.put(ev)

    assert queue.dropped == 5
    assert len(queue) == 100

    clock.advance(1.0)
    assert queue.flush(client) == 100
    event_reqs = [r for r in fake_server.requests if r.path == "/api/events"]
    delivered_ids = [e["event_id"] for r in event_reqs[1:] for e in r.body]
    assert delivered_ids == [e["event_id"] for e in events[5:]]


def test_policy_version_must_be_int(fake_server: FakeServer, tmp_path: Path) -> None:
    fake_server.script(
        (201, _reg_response()),
        (200, {"policy_version": True, "server_time": "2026-11-16T10:00:00Z"}),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_reg_info())

    with pytest.raises(ClientError):
        client.heartbeat(0)


def test_queue_size_must_be_positive() -> None:
    with pytest.raises(ValueError):
        EventQueue(max_events=0)
    with pytest.raises(ValueError):
        EventQueue(max_events=-1)


def test_os_user_from_env(tmp_path: Path) -> None:
    passwd = tmp_path / "passwd"
    passwd.write_text("bob:x:1000:1000::/home/bob:/bin/bash\n", encoding="utf-8")
    os_rel = tmp_path / "os-release"
    os_rel.write_text('PRETTY_NAME="Ubuntu 24.04"\n', encoding="utf-8")

    info = registration_info(
        env={"LOCARD_OS_USER": "alice"},
        passwd_path=passwd,
        os_release_path=os_rel,
    )

    assert info["os_user"] == "alice"
    validator_for("register-request.schema.json").validate(info)


def test_os_user_lowest_human_uid(tmp_path: Path) -> None:
    passwd = tmp_path / "passwd"
    passwd.write_text(
        "\n".join([
            "root:x:0:0:root:/root:/bin/bash",
            "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
            "carol:x:1001:1001::/home/carol:/bin/bash",
            "dave:x:1000:1000::/home/dave:/bin/bash",
        ]) + "\n",
        encoding="utf-8",
    )
    os_rel = tmp_path / "os-release"
    os_rel.write_text('PRETTY_NAME="Ubuntu 24.04"\n', encoding="utf-8")

    info = registration_info(env={}, passwd_path=passwd, os_release_path=os_rel)

    assert info["os_user"] == "dave"


def test_os_user_none_found(tmp_path: Path) -> None:
    passwd = tmp_path / "passwd"
    passwd.write_text(
        "\n".join([
            "root:x:0:0:root:/root:/bin/bash",
            "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
        ]) + "\n",
        encoding="utf-8",
    )
    os_rel = tmp_path / "os-release"
    os_rel.write_text('PRETTY_NAME="Ubuntu 24.04"\n', encoding="utf-8")

    with pytest.raises(ClientError):
        registration_info(env={}, passwd_path=passwd, os_release_path=os_rel)

    with pytest.raises(ClientError):
        registration_info(env={}, passwd_path=tmp_path / "missing-passwd", os_release_path=os_rel)


def test_rejected_events_dropped_not_retried(
    fake_server: FakeServer,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)
    events = [_make_event(1), _make_event(2), _make_event(3)]
    bad_id = events[1]["event_id"]
    fake_server.script(
        (201, _reg_response()),
        (200, _batch_ok(accepted=2, rejected=[{"event_id": bad_id, "error": "schema error"}])),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_reg_info())

    queue = EventQueue()
    for ev in events:
        queue.put(ev)

    delivered = queue.flush(client)

    assert delivered == 2
    assert queue.flush(client) == 0
    event_reqs = [r for r in fake_server.requests if r.path == "/api/events"]
    assert len(event_reqs) == 1
    assert caplog.records
    assert bad_id in caplog.text or "reject" in caplog.text.lower()


def test_400_drops_batch(
    fake_server: FakeServer,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)
    fake_server.script(
        (201, _reg_response()),
        (400, {"error": "bad request"}),
        (200, _batch_ok(10)),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_reg_info())

    queue = EventQueue()
    events = [_make_event(i) for i in range(60)]
    for ev in events:
        queue.put(ev)

    delivered = queue.flush(client)

    assert delivered == 10
    event_reqs = [r for r in fake_server.requests if r.path == "/api/events"]
    assert [len(r.body) for r in event_reqs] == [50, 10]
    assert [e["event_id"] for e in event_reqs[1].body] == [e["event_id"] for e in events[50:]]
    assert caplog.records
    assert queue.flush(client) == 0


def test_401_reregisters_once(fake_server: FakeServer, tmp_path: Path) -> None:
    fake_server.script(
        (201, _reg_response(token=TOKEN_1)),
        (401, {"error": "unknown token"}),
        (201, _reg_response(token=TOKEN_2)),
        (200, _batch_ok(2)),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_reg_info())

    queue = EventQueue()
    events = [_make_event(1), _make_event(2)]
    for ev in events:
        queue.put(ev)

    delivered = queue.flush(client)

    assert delivered == 2
    assert [(r.method, r.path) for r in fake_server.requests] == [
        ("POST", "/api/agents/register"),
        ("POST", "/api/events"),
        ("POST", "/api/agents/register"),
        ("POST", "/api/events"),
    ]
    assert fake_server.requests[1].headers.get("authorization") == f"Bearer {TOKEN_1}"
    assert fake_server.requests[3].headers.get("authorization") == f"Bearer {TOKEN_2}"
    assert [e["event_id"] for e in fake_server.requests[3].body] == [e["event_id"] for e in events]


def test_queue_full_drops_oldest(fake_server: FakeServer, tmp_path: Path) -> None:
    fake_server.script(
        (201, _reg_response()),
        (200, _batch_ok(3)),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_reg_info())

    queue = EventQueue(max_events=3)
    events = [_make_event(i) for i in range(5)]
    for ev in events:
        queue.put(ev)

    assert queue.dropped == 2
    delivered = queue.flush(client)
    assert delivered == 3
    event_reqs = [r for r in fake_server.requests if r.path == "/api/events"]
    assert len(event_reqs) == 1
    assert [e["event_id"] for e in event_reqs[0].body] == [e["event_id"] for e in events[2:]]


# ---------------------------------------------------------------------- W2: heartbeat health
# API pinned by these tests: the client counts what it sees in send() (`events_dropped_batch`
# for a 400, `events_rejected` for per-event rejects); the caller passes the counters it owns,
# cumulative, as keywords: heartbeat(depth, events_dropped_queue=queue.dropped,
# bad_lines=stats.bad_lines, proc_errors=stats.proc_errors). Omitted keywords mean 0.

HB_COUNTERS = ("events_dropped_queue", "events_dropped_batch", "events_rejected", "bad_lines", "proc_errors")


def _health_after(fake_server: FakeServer) -> dict[str, int]:
    """The `health` of the last heartbeat the fake server saw; the body must pass the schema."""
    body = [r for r in fake_server.requests if r.path.endswith("/heartbeat")][-1].body
    validator_for("heartbeat.schema.json").validate(body)
    return body["health"]


def _registered(fake_server: FakeServer, tmp_path: Path) -> ServerClient:
    fake_server.script((201, _reg_response()))
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_reg_info())
    return client


def _queue_of(n: int) -> EventQueue:
    queue = EventQueue()
    for i in range(n):
        queue.put(_make_event(i))
    return queue


def test_heartbeat_without_losses_sends_all_counters_as_zero(fake_server: FakeServer, tmp_path: Path) -> None:
    client = _registered(fake_server, tmp_path)
    fake_server.script((200, _hb_response()))
    client.heartbeat(0)
    assert _health_after(fake_server) == dict.fromkeys(HB_COUNTERS, 0)


def test_heartbeat_reports_queue_full_drops(fake_server: FakeServer, tmp_path: Path) -> None:
    client = _registered(fake_server, tmp_path)
    queue = EventQueue(max_events=3)
    for i in range(5):
        queue.put(_make_event(i))
    fake_server.script((200, _hb_response()))
    client.heartbeat(len(queue), events_dropped_queue=queue.dropped)
    assert _health_after(fake_server)["events_dropped_queue"] == 2


def test_heartbeat_reports_events_of_a_refused_batch(fake_server: FakeServer, tmp_path: Path) -> None:
    client = _registered(fake_server, tmp_path)
    fake_server.script((400, {"error": "bad request"}), (200, _hb_response()))
    _queue_of(7).flush(client)
    client.heartbeat(0)
    health = _health_after(fake_server)
    assert health["events_dropped_batch"] == 7
    assert health["events_rejected"] == 0


def test_heartbeat_reports_events_rejected_one_by_one(fake_server: FakeServer, tmp_path: Path) -> None:
    client = _registered(fake_server, tmp_path)
    rejected = [{"event_id": _make_event(i)["event_id"], "error": "x"} for i in (0, 1)]
    fake_server.script((200, _batch_ok(accepted=3, rejected=rejected)), (200, _hb_response()))
    _queue_of(5).flush(client)
    client.heartbeat(0)
    health = _health_after(fake_server)
    assert health["events_rejected"] == 2
    assert health["events_dropped_batch"] == 0


def test_heartbeat_passes_source_counters_through(fake_server: FakeServer, tmp_path: Path) -> None:
    client = _registered(fake_server, tmp_path)
    fake_server.script((200, _hb_response()))
    client.heartbeat(0, bad_lines=4, proc_errors=9)
    health = _health_after(fake_server)
    assert (health["bad_lines"], health["proc_errors"]) == (4, 9)


def test_heartbeat_counters_are_cumulative_and_never_reset(fake_server: FakeServer, tmp_path: Path) -> None:
    client = _registered(fake_server, tmp_path)
    fake_server.script((400, {}), (200, _hb_response()), (400, {}), (200, _hb_response()), (200, _hb_response()))
    _queue_of(3).flush(client)
    client.heartbeat(0)
    assert _health_after(fake_server)["events_dropped_batch"] == 3
    _queue_of(2).flush(client)
    client.heartbeat(0)
    assert _health_after(fake_server)["events_dropped_batch"] == 5
    client.heartbeat(0)  # nothing new happened: the total stays, it is not reset to 0
    assert _health_after(fake_server)["events_dropped_batch"] == 5


def test_failed_heartbeat_does_not_lose_counts(fake_server: FakeServer, tmp_path: Path) -> None:
    client = _registered(fake_server, tmp_path)
    fake_server.script((400, {}), (500, {"error": "down"}), (200, _hb_response()))
    _queue_of(3).flush(client)
    with pytest.raises(ClientError):
        client.heartbeat(0)
    client.heartbeat(0)
    assert _health_after(fake_server)["events_dropped_batch"] == 3


# ---------------------------------------------------------------------- P6: enrollment code

ENROLL_CODE = "s3cr3t-enroll-XYZ"
REFUSED_HINT = "check LOCARD_ENROLL_CODE"


def _coded_info(tmp_path: Path, env: dict[str, str]) -> dict[str, Any]:
    """registration_info() with fixed host files, so only `env` varies between tests."""
    passwd = tmp_path / "passwd"
    passwd.write_text("alice:x:1000:1000::/home/alice:/bin/bash\n", encoding="utf-8")
    os_rel = tmp_path / "os-release"
    os_rel.write_text('PRETTY_NAME="Ubuntu 24.04"\n', encoding="utf-8")
    return registration_info(env=env, passwd_path=passwd, os_release_path=os_rel)


def _register_error(fake_server: FakeServer, tmp_path: Path, status: int) -> str:
    fake_server.script((status, {"error": "no"}))
    client = _make_client(fake_server, tmp_path)
    with pytest.raises(ClientError) as excinfo:
        client.ensure_registered(_coded_info(tmp_path, {"LOCARD_ENROLL_CODE": ENROLL_CODE}))
    return str(excinfo.value)


def test_enroll_code_absent_when_not_set(tmp_path: Path) -> None:
    """P6 item 1: without LOCARD_ENROLL_CODE the body has no enroll_code key."""
    info = _coded_info(tmp_path, {})

    assert "enroll_code" not in info


@pytest.mark.parametrize("value", ["", "  \n"])
def test_enroll_code_blank_means_not_configured(tmp_path: Path, value: str) -> None:
    """P6 item 2: an empty or whitespace-only code leaves the key out."""
    info = _coded_info(tmp_path, {"LOCARD_ENROLL_CODE": value})

    assert "enroll_code" not in info
    validator_for("register-request.schema.json").validate(info)


def test_enroll_code_stripped_and_valid(tmp_path: Path) -> None:
    """P6 item 3: surrounding whitespace is stripped and the body validates against the schema."""
    info = _coded_info(tmp_path, {"LOCARD_ENROLL_CODE": "  abc-123\n"})

    assert info["enroll_code"] == "abc-123"
    validator_for("register-request.schema.json").validate(info)


def test_enroll_code_257_chars_rejected_without_echo(tmp_path: Path) -> None:
    """P6 item 4: 257 characters raise ClientError and the message never holds the value."""
    value = "Z" * 257

    with pytest.raises(ClientError) as excinfo:
        _coded_info(tmp_path, {"LOCARD_ENROLL_CODE": value})

    assert "LOCARD_ENROLL_CODE is longer than 256 characters" in str(excinfo.value)
    assert value not in str(excinfo.value)
    assert "ZZZZZ" not in str(excinfo.value)


def test_enroll_code_256_chars_accepted(tmp_path: Path) -> None:
    """P6 item 4: exactly 256 characters are accepted and validate against the schema."""
    value = "Z" * 256

    info = _coded_info(tmp_path, {"LOCARD_ENROLL_CODE": value})

    assert info["enroll_code"] == value
    validator_for("register-request.schema.json").validate(info)


def test_enroll_code_sent_on_register_and_reregister(fake_server: FakeServer, tmp_path: Path) -> None:
    """P6 item 5: the first register and the re-register after a 401 both carry the code."""
    fake_server.script(
        (201, _reg_response(token=TOKEN_1)),
        (401, {"error": "unknown token"}),
        (201, _reg_response(token=TOKEN_2)),
        (200, _batch_ok(1)),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_coded_info(tmp_path, {"LOCARD_ENROLL_CODE": ENROLL_CODE}))
    queue = EventQueue()
    queue.put(_make_event(1))

    assert queue.flush(client) == 1

    registers = [r for r in fake_server.requests if r.path == "/api/agents/register"]
    assert len(registers) == 2
    for req in registers:
        assert req.body["enroll_code"] == ENROLL_CODE
        validator_for("register-request.schema.json").validate(req.body)
    for req in fake_server.requests:
        if req.path != "/api/agents/register":
            assert ENROLL_CODE not in json.dumps(req.body)
            assert ENROLL_CODE not in json.dumps(req.headers)


def test_state_file_does_not_hold_enroll_code(fake_server: FakeServer, tmp_path: Path) -> None:
    """P6 item 6: after a successful register, state.json (raw bytes) lacks the code."""
    fake_server.script((201, _reg_response()))
    client = _make_client(fake_server, tmp_path)

    client.ensure_registered(_coded_info(tmp_path, {"LOCARD_ENROLL_CODE": ENROLL_CODE}))

    assert fake_server.requests[0].body["enroll_code"] == ENROLL_CODE
    raw = (tmp_path / "state.json").read_bytes()
    assert raw
    assert ENROLL_CODE.encode() not in raw


def test_enroll_code_never_logged(
    fake_server: FakeServer,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """P6 item 7: no DEBUG record across register, 401 re-register and a refused register has the code."""
    caplog.set_level(logging.DEBUG, logger="locard")
    caplog.set_level(logging.DEBUG)
    info = _coded_info(tmp_path, {"LOCARD_ENROLL_CODE": ENROLL_CODE})
    fake_server.script(
        (201, _reg_response(token=TOKEN_1)),
        (401, {"error": "unknown token"}),
        (201, _reg_response(token=TOKEN_2)),
        (200, _batch_ok(1)),
        (401, {"error": "unknown token"}),
        (403, {"error": "bad code"}),
    )
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(info)
    queue = EventQueue()
    queue.put(_make_event(1))
    assert queue.flush(client) == 1

    queue.put(_make_event(2))
    queue.flush(client)  # 401 on events, then the re-register is refused (403)

    registers = [r for r in fake_server.requests if r.path == "/api/agents/register"]
    assert len(registers) == 3
    assert caplog.records
    for rec in caplog.records:
        assert ENROLL_CODE not in rec.getMessage()
        assert ENROLL_CODE not in str(rec.args)
    assert ENROLL_CODE not in caplog.text


@pytest.mark.parametrize("status", [403, 401])
def test_refused_register_hints_at_setting_not_value(
    fake_server: FakeServer, tmp_path: Path, status: int
) -> None:
    """P6 item 8: a 401 or 403 on register names LOCARD_ENROLL_CODE and never the value."""
    message = _register_error(fake_server, tmp_path, status)

    assert message == (
        f"POST /api/agents/register: HTTP {status}; "
        "the server refused registration (check LOCARD_ENROLL_CODE)"
    )
    assert ENROLL_CODE not in message


def test_register_503_keeps_plain_message(fake_server: FakeServer, tmp_path: Path) -> None:
    """P6 item 8: a 503 on register keeps today's message, with no enrollment hint."""
    message = _register_error(fake_server, tmp_path, 503)

    assert message == "POST /api/agents/register: HTTP 503"
    assert REFUSED_HINT not in message
    assert ENROLL_CODE not in message


def test_repr_hides_enroll_code(fake_server: FakeServer, tmp_path: Path) -> None:
    """P6 item 9: repr() of the client and of its registration never contains the code."""
    fake_server.script((201, _reg_response()))
    client = _make_client(fake_server, tmp_path)
    client.ensure_registered(_coded_info(tmp_path, {"LOCARD_ENROLL_CODE": ENROLL_CODE}))

    assert client.registration is not None
    assert ENROLL_CODE not in repr(client)
    assert ENROLL_CODE not in repr(client.registration)
    assert ENROLL_CODE not in str(client.registration)


@pytest.mark.parametrize(("length", "ok"), [(0, False), (1, True), (256, True), (257, False)])
def test_schema_enroll_code_length_limits(length: int, ok: bool) -> None:
    """P6 item 10: enroll_code lengths 1 and 256 validate; 0 and 257 are rejected."""
    body = {**_reg_info(), "enroll_code": "a" * length}
    validator = validator_for("register-request.schema.json")

    if ok:
        validator.validate(body)
    else:
        with pytest.raises(Exception) as excinfo:
            validator.validate(body)
        assert type(excinfo.value).__name__ == "ValidationError"


def test_schema_example_still_validates() -> None:
    """P6 item 10: the register-request example still validates after the schema change."""
    example = json.loads((SCHEMA_DIR / "examples" / "register-request.json").read_text())

    validator_for("register-request.schema.json").validate(example)


# ---------------------------------------------------------------------- W1: schema v2 fields
#
# Pinned API (new keyword-only arguments of registration_info):
#   collector_source: str = "tracee"        "tracee" | "proc" | "replay"
#   collector_version: str | None = None    the collector's own version, if the caller knows it
#   uname_release: Callable[[], str] = platform.release    injectable `uname -r`


def _v2_info(tmp_path: Path, **kwargs: Any) -> dict[str, Any]:
    passwd = tmp_path / "passwd"
    passwd.write_text("alice:x:1000:1000::/home/alice:/bin/bash\n", encoding="utf-8")
    os_rel = tmp_path / "os-release"
    os_rel.write_text('PRETTY_NAME="Ubuntu 24.04"\n', encoding="utf-8")
    return registration_info(env={}, passwd_path=passwd, os_release_path=os_rel, **kwargs)


def test_registration_info_sets_schema_version_2(tmp_path: Path) -> None:
    assert _v2_info(tmp_path)["schema_version"] == 2


def test_registration_info_kernel_comes_from_injected_uname(tmp_path: Path) -> None:
    info = _v2_info(tmp_path, uname_release=lambda: "6.8.0-45-generic")
    assert info["kernel"] == "6.8.0-45-generic"


def test_registration_info_tracee_collector_with_known_version(tmp_path: Path) -> None:
    info = _v2_info(tmp_path, collector_source="tracee", collector_version="0.24.1")
    assert info["collector"] == {"source": "tracee", "name": "tracee", "version": "0.24.1"}


def test_registration_info_tracee_collector_version_unknown_when_not_given(tmp_path: Path) -> None:
    info = _v2_info(tmp_path, collector_source="tracee")
    assert info["collector"] == {"source": "tracee", "name": "tracee", "version": "unknown"}


def test_registration_info_proc_collector_is_procfs_with_kernel_version(tmp_path: Path) -> None:
    info = _v2_info(tmp_path, collector_source="proc", uname_release=lambda: "6.8.0-45-generic")
    assert info["collector"] == {"source": "proc", "name": "procfs", "version": "6.8.0-45-generic"}


def test_registration_info_replay_collector_source_is_replay(tmp_path: Path) -> None:
    assert _v2_info(tmp_path, collector_source="replay")["collector"]["source"] == "replay"


@pytest.mark.parametrize("source", ["tracee", "proc", "replay"])
def test_registration_info_v2_validates_against_schema(tmp_path: Path, source: str) -> None:
    info = _v2_info(tmp_path, collector_source=source, uname_release=lambda: "6.8.0-45-generic")
    validator_for("register-request.schema.json").validate(info)
