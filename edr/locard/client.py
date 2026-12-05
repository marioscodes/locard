"""Talk to a compatible server: register, heartbeat, fetch the policy, send events.

    client = ServerClient("http://server:3000", Path("/var/lib/locard/state.json"))
    client.ensure_registered(registration_info())
    queue = EventQueue()
    queue.put(event)            # event dicts built by the event builder
    queue.flush(client)         # sends queued events in batches of up to 50; never blocks

The EDR's JSON payloads are described in `edr/schema/`. The server assigns severity to
the events this module delivers. Why it is built this way:

- **The sensor never waits for the server (E53).** The sensor is one loop: read Tracee, send
  the heartbeat, flush the queue, take turns. If `send()` slept and retried until the server
  came back, a server outage would freeze the loop; Tracee's buffer would overflow and the
  sensor would go blind. So `send()` makes ONE attempt and returns; it never sleeps. If the
  attempt failed (network error, 5xx, 429, a 200 we cannot read, a failed re-register),
  `BatchResult.ok` is False and `flush()` stops, leaving that batch and everything after it
  in the queue. The client then sets `next_try_at` (now + 1 s, doubling to 60 s on each
  further failure, back to 1 s after a success), and a `flush()` before that time returns 0
  at once. The loop just calls `flush()` every turn and nothing blocks. No threads either, so
  there are no locks to explain.
- **Delivery is at least once.** An event leaves the queue only after the server has decided
  (200, or 400). A failed batch is sent again later, unchanged. If the server stored a batch
  but the answer got lost, that sends those events a second time. That is harmless: the
  server inserts with `ON CONFLICT event_id DO NOTHING` and counts them as `duplicates`
  (POST /api/events). So "at least once" here means "exactly once" in the database.
  The queue's size bound is the only place events are lost while the server is down.
- **Rejected events are dropped, not retried.** A 200 lists events that failed the server's
  validation in `rejected[]`. Sending the same bytes again would fail the same way forever and
  block every event behind them, so they are logged and dropped. A 400 means the whole batch
  was refused, for the same kind of reason, so the whole batch is dropped and logged.
- **A 401 re-registers once per attempt.** Re-registering with the same hostname and os_user
  gives the same agent_id with a new token, so queued events stay valid. If the re-register itself
  fails (say a 503), the attempt fails like any other and the next flush tries again.
- **The token is a secret.** It goes only into the `Authorization: Bearer` header and the state
  file (mode 0600). It is never logged and never put into an exception message: errors carry
  only the method, the path (which holds the agent_id, not the token) and the status.
- **The enrollment code is a secret.** `LOCARD_ENROLL_CODE`, when set to a nonblank value,
  goes only into the register request body. It is never written to disk or logged.
- **Standard library only** (E8): `urllib.request` and `json` are enough for a few small JSON
  calls, and nothing extra has to be installed in the sensor image.

`registration_info()` builds the register request body. The EDR watches the whole host as
root, but the server matches `os_user` to one employee, so the user comes from the
`LOCARD_OS_USER` setting, else the owner of the lowest uid >= 1000 (E41).
"""

from __future__ import annotations

import json
import logging
import os
import platform
import re
import socket
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from http.client import HTTPException
from importlib import metadata
from itertools import islice
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

# Wait before the next flush may try again: start at 1 s, double after each failure, never more
# than 60 s. Source: the T8 card and E53 in docs/DECISIONS.md (approved by Marios). The values are a judgement call,
# not measured: 60 s keeps a down server from being hammered and still recovers within a minute.
BACKOFF_START_S = 1.0
BACKOFF_MAX_S = 60.0

# At most 50 events per POST /api/events, as specified by edr/schema/events-batch.schema.json.
MAX_BATCH = 50

# Default in-memory queue size. Source: the T8 card (EventQueue max_events default). Sized by
# judgement (unverified): ~10k events of ~1 KB is ~10 MB, a few hours of a busy laptop's alerts.
DEFAULT_MAX_EVENTS = 10_000

# Limits in edr/schema/register-request.schema.json (hostname up to 128 characters,
# os_version up to 64 characters, agent_version in x.y.z form).
HOSTNAME_MAX = 128
OS_VERSION_MAX = 64
# W1 register schema limits for the kernel release and collector version.
KERNEL_MAX = 64
COLLECTOR_VERSION_MAX = 64
# Longest enrollment code the register schema allows (P6). A longer value is a config error,
# so registration_info() refuses it instead of cutting it.
ENROLL_CODE_MAX = 256
VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)")

# Regular (human) accounts start at uid 1000 on Debian, Ubuntu and Fedora (UID_MIN in
# /etc/login.defs). 65534 is `nobody`, which is >= 1000 but is not a person.
# Source: E41 for the rule; login.defs defaults for the numbers (sure for Debian/Ubuntu/Fedora).
FIRST_HUMAN_UID = 1000
NOBODY_UID = 65534

# The installed package name in pyproject.toml, used to read our own version.
PACKAGE_NAME = "locard"


class ClientError(Exception):
    """A server call failed. The message never contains the token."""


@dataclass(frozen=True)
class Registration:
    """What POST /api/agents/register returned, and what the state file holds."""

    agent_id: str
    token: str
    hash_key: str
    policy_version: int

    def __repr__(self) -> str:
        # Keep the token out of logs and tracebacks that print this object.
        return (
            f"Registration(agent_id={self.agent_id!r}, token='***', "
            f"hash_key='***', policy_version={self.policy_version})"
        )


@dataclass(frozen=True)
class BatchResult:
    """The outcome of one `send`.

    delivered: events the server now has (accepted + duplicates).
    rejected:  event_ids the server refused one by one (dropped, never resent).
    dropped:   events lost because the server refused the whole batch (400).
    ok:        True when the server decided (200 or 400): the batch may leave the queue.
               False when the attempt failed: the batch must stay queued (E53).
    """

    delivered: int
    rejected: tuple[str, ...] = ()
    dropped: int = 0
    ok: bool = True


def _is_count(value: Any) -> bool:
    """A non-negative int. bool is an int subclass in Python, but `true` is not a count."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _utc_now_iso(clock: Callable[[], float]) -> str:
    """Seconds since 1970 -> '2026-11-16T10:00:00Z' (the contract's timestamp format)."""
    return datetime.fromtimestamp(clock(), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ServerClient:
    """One sensor's connection to the server. Not thread-safe: use it from one thread."""

    def __init__(
        self,
        base_url: str,
        state_path: Path,
        *,
        timeout_s: float = 10,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._state_path = Path(state_path)
        self._timeout_s = timeout_s
        self._clock = clock
        self._delay_s = BACKOFF_START_S  # wait to use after the next failure
        self.next_try_at = 0.0  # clock() value before which `send` should not be tried again
        self._info: dict[str, Any] | None = None  # kept so a 401 can re-register
        self.registration: Registration | None = None
        self.events_dropped_batch = 0
        self.events_rejected = 0

    # ------------------------------------------------------------------ public calls

    def ensure_registered(self, info: dict[str, Any]) -> Registration:
        """Load the saved registration, or register now and save it (file mode 0600)."""
        self._info = dict(info)
        saved = self._load_state()
        if saved is not None:
            self.registration = saved
            return saved
        return self._register()

    def heartbeat(
        self,
        queue_depth: int,
        *,
        events_dropped_queue: int = 0,
        bad_lines: int = 0,
        proc_errors: int = 0,
    ) -> int:
        """POST the heartbeat with cumulative counters and return the server's policy_version.

        The caller checks the returned version for changes and fetches `policy()` as needed.
        A failed request raises ClientError and the caller tries again at the next heartbeat.
        The client re-registers and repeats the request once on 401.
        """
        reg = self._require_registration()
        body = {
            "status": "ok",
            "sent_at": _utc_now_iso(self._clock),
            "queue_depth": queue_depth,
            "health": {
                "events_dropped_queue": events_dropped_queue,
                "events_dropped_batch": self.events_dropped_batch,
                "events_rejected": self.events_rejected,
                "bad_lines": bad_lines,
                "proc_errors": proc_errors,
                # Omit collector_lost until a source can report it.
            },
        }
        answer = self._call_with_auth("POST", f"/api/agents/{reg.agent_id}/heartbeat", body)
        version = answer.get("policy_version")
        if not isinstance(version, int) or isinstance(version, bool):
            raise ClientError("heartbeat answer has no integer policy_version")
        return version

    def policy(self) -> dict[str, Any]:
        """GET this sensor's effective policy."""
        reg = self._require_registration()
        return self._call_with_auth("GET", f"/api/agents/{reg.agent_id}/policy", None)

    def ready(self) -> bool:
        """True when the backoff from earlier failures is over, so a `send` may be tried."""
        return self._clock() >= self.next_try_at

    def send(self, events: list[dict[str, Any]]) -> BatchResult:
        """Make ONE attempt to send a batch (1 to 50 events). Never sleeps, never loops (E53).

        `ok=True` when the server decided: 200 (some events may be rejected) or 400 (all
        dropped). `ok=False` for everything else (network error, 5xx, 429, a 200 that does not
        match the contract, a 401 whose re-register failed, any other status): the caller must
        keep the batch, and `next_try_at` says when to try again. Safe to resend because the
        server ignores repeated event_ids.
        """
        if not 1 <= len(events) <= MAX_BATCH:
            raise ValueError(f"a batch holds 1 to {MAX_BATCH} events, got {len(events)}")
        problem = self._attempt(events)
        if isinstance(problem, BatchResult):
            self.events_dropped_batch += problem.dropped
            self.events_rejected += len(problem.rejected)
            self._delay_s = BACKOFF_START_S  # the server answered: forget earlier failures
            self.next_try_at = 0.0
            return problem
        self.next_try_at = self._clock() + self._delay_s
        log.warning(
            "%s; keeping the %d events, next try in %g s", problem, len(events), self._delay_s
        )
        self._delay_s = min(self._delay_s * 2, BACKOFF_MAX_S)
        return BatchResult(delivered=0, ok=False)

    def _attempt(self, events: list[dict[str, Any]]) -> BatchResult | str:
        """The one attempt: a BatchResult if the server decided, else a text saying what failed."""
        reregistered = False
        while True:  # runs twice at most: the second time only after a successful re-register
            token = self._require_registration().token
            try:
                status, answer = self._request("POST", "/api/events", events, token)
            except ClientError as exc:
                return str(exc)
            if status == 200:
                result = self._batch_result(events, answer)
                return result if result is not None else "POST /api/events: HTTP 200 with a bad body"
            if status == 400:
                log.error("server refused a batch of %d events (HTTP 400); dropped", len(events))
                return BatchResult(delivered=0, dropped=len(events))
            if status == 401 and not reregistered:
                log.warning("server does not know our token (HTTP 401); registering again")
                try:
                    self._register()
                except ClientError as exc:
                    return f"re-register failed: {exc}"
                reregistered = True  # only now: a failed register must not block the next try
                continue
            return f"POST /api/events: HTTP {status}"

    # ------------------------------------------------------------------ internals

    def _batch_result(self, events: list[dict[str, Any]], answer: Any) -> BatchResult | None:
        """Turn a 200 answer into a BatchResult, logging every rejected event.

        Returns None if the response lacks the counts or event IDs the client needs from
        edr/schema/events-batch-response.schema.json. The caller then keeps the batch.
        """
        if not isinstance(answer, dict):
            return None
        accepted, duplicates = answer.get("accepted"), answer.get("duplicates")
        rejected = answer.get("rejected")
        if not (_is_count(accepted) and _is_count(duplicates) and isinstance(rejected, list)):
            return None
        if not all(isinstance(i, dict) and isinstance(i.get("event_id"), str) for i in rejected):
            return None
        rejected_ids: list[str] = []
        for item in rejected:
            rejected_ids.append(item["event_id"])
            # The error text comes from the server's validator; it names fields, not secrets.
            log.warning("server rejected event %s: %s; dropped", item["event_id"], item.get("error", ""))
        log.debug(
            "batch of %d sent: %d accepted, %d duplicates, %d rejected",
            len(events), accepted, duplicates, len(rejected_ids),
        )
        return BatchResult(delivered=accepted + duplicates, rejected=tuple(rejected_ids))

    def _require_registration(self) -> Registration:
        if self.registration is None:
            raise ClientError("not registered: call ensure_registered() first")
        return self.registration

    def _register(self) -> Registration:
        """POST /api/agents/register with the saved info, then save the answer."""
        if self._info is None:
            raise ClientError("cannot register: no registration info (call ensure_registered)")
        status, answer = self._request("POST", "/api/agents/register", self._info, token=None)
        if status in (401, 403):
            raise ClientError(
                f"POST /api/agents/register: HTTP {status}; "
                "the server refused registration (check LOCARD_ENROLL_CODE)"
            )
        if status not in (200, 201) or not isinstance(answer, dict):
            raise ClientError(f"POST /api/agents/register: HTTP {status}")
        try:
            reg = Registration(
                agent_id=str(answer["agent_id"]),
                token=str(answer["token"]),
                hash_key=str(answer["hash_key"]),
                policy_version=int(answer["policy_version"]),
            )
        except (KeyError, TypeError, ValueError):
            raise ClientError("POST /api/agents/register: answer is missing fields") from None
        self._save_state(reg)
        self.registration = reg
        log.info("registered with the server as agent %s", reg.agent_id)
        return reg

    def _call_with_auth(self, method: str, path: str, body: Any) -> dict[str, Any]:
        """One authenticated call; on 401 register again once and repeat it. Raises ClientError."""
        status, answer = self._request(method, path, body, self._require_registration().token)
        if status == 401:
            log.warning("server does not know our token (HTTP 401); registering again")
            self._register()
            status, answer = self._request(method, path, body, self._require_registration().token)
        if status != 200 or not isinstance(answer, dict):
            raise ClientError(f"{method} {path}: HTTP {status}")
        return answer

    def _request(self, method: str, path: str, body: Any, token: str | None) -> tuple[int, Any]:
        """Send one HTTP request. Returns (status, parsed JSON or None).

        Any HTTP status comes back as a value; only "no answer at all" raises ClientError.
        """
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self._base_url + path, data=data, method=method)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if token is not None:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=self._timeout_s) as resp:
                return resp.status, _parse_json(resp.read())
        except urllib.error.HTTPError as exc:
            # urllib raises for every status >= 400; for us that is just an answer.
            with exc:
                return exc.code, _parse_json(exc.read())
        except (OSError, HTTPException) as exc:
            # URLError, timeouts, refused or reset connections are all OSError. The message
            # holds only the method, the path and the error type: never the request headers.
            raise ClientError(f"{method} {path}: no answer ({type(exc).__name__})") from None

    def _load_state(self) -> Registration | None:
        """Read the saved registration, or None if there is none or it is unreadable."""
        try:
            saved = json.loads(self._state_path.read_text(encoding="utf-8"))
            return Registration(
                agent_id=str(saved["agent_id"]),
                token=str(saved["token"]),
                hash_key=str(saved["hash_key"]),
                policy_version=int(saved["policy_version"]),
            )
        except FileNotFoundError:
            return None
        except (OSError, ValueError, KeyError, TypeError):
            log.warning("state file %s is unreadable; registering again", self._state_path)
            return None

    def _save_state(self, reg: Registration) -> None:
        """Write the registration with mode 0600, via a temp file so a crash never leaves half a file."""
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._state_path.with_name(self._state_path.name + ".tmp")
        content = json.dumps(
            {
                "agent_id": reg.agent_id,
                "token": reg.token,
                "hash_key": reg.hash_key,
                "policy_version": reg.policy_version,
            }
        ).encode("utf-8")
        # 0o600: only the owner may read it, because it holds the token. os.open sets the mode
        # at creation, so the file is never readable by others, not even for a moment.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)  # in case an old temp file existed with other permissions
            os.write(fd, content)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self._state_path)


def _parse_json(raw: bytes) -> Any:
    """Bytes -> JSON value, or None when the body is empty or not JSON."""
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


class EventQueue:
    """Events waiting to be sent, oldest first. When full, the oldest event is dropped.

    Dropping the oldest keeps the newest evidence, which is what an analyst looks at first;
    `dropped` counts the losses so they can be reported. Kept in memory only: a sensor restart
    loses what is queued (unverified whether that matters for the demo; BACKLOG material).
    Not thread-safe: put and flush from the same thread.
    """

    def __init__(self, max_events: int = DEFAULT_MAX_EVENTS) -> None:
        if max_events < 1:
            raise ValueError(f"max_events must be at least 1, got {max_events}")
        self._events: deque[dict[str, Any]] = deque()
        self._max_events = max_events
        self.dropped = 0

    def __len__(self) -> int:
        return len(self._events)

    def put(self, event: dict[str, Any]) -> None:
        if len(self._events) >= self._max_events:
            self._events.popleft()
            self.dropped += 1
        self._events.append(event)

    def flush(self, client: ServerClient) -> int:
        """Send queued events in batches of at most 50. Returns the number delivered.

        Never blocks (E53). A batch is only *copied* from the queue and is removed after the
        server has decided, so an exception (even KeyboardInterrupt) mid-send loses nothing.
        At the first failed batch it stops: that batch and all after it stay queued, in order,
        and the client's `next_try_at` makes the next flushes return 0 until the backoff is over.
        """
        delivered = 0
        if not client.ready():
            return delivered
        while self._events:
            batch = list(islice(self._events, MAX_BATCH))
            result = client.send(batch)
            if not result.ok:
                break
            for _ in batch:
                self._events.popleft()
            delivered += result.delivered
        return delivered


# ---------------------------------------------------------------------- registration info


def registration_info(
    *,
    os_user: str | None = None,
    env: Mapping[str, str] = os.environ,
    passwd_path: Path = Path("/etc/passwd"),
    os_release_path: Path = Path("/etc/os-release"),
    collector_source: str = "tracee",
    collector_version: str | None = None,
    uname_release: Callable[[], str] = platform.release,
) -> dict[str, Any]:
    """Build the POST /api/agents/register body described in edr/schema/register-request.schema.json.

    `os_user` is the value from the config file, if there is one (E41).
    In a container, pass the host's files (e.g. a bind-mounted /etc/passwd); the container's
    own files describe the image, not the laptop (unverified how compose will mount them).
    """
    enroll_code = env.get("LOCARD_ENROLL_CODE", "").strip()
    if len(enroll_code) > ENROLL_CODE_MAX:
        raise ClientError(f"LOCARD_ENROLL_CODE is longer than {ENROLL_CODE_MAX} characters")
    kernel = uname_release()[:KERNEL_MAX]
    version = "unknown"
    if collector_source == "proc":
        version = kernel
    elif collector_source == "tracee" and collector_version:
        version = collector_version
    info = {
        "schema_version": 2,
        "kind": "edr",
        "hostname": socket.gethostname()[:HOSTNAME_MAX] or "unknown-host",
        "os": "linux",
        "os_version": _os_version(os_release_path, kernel),
        "agent_version": _agent_version(),
        "os_user": os_user or env.get("LOCARD_OS_USER") or _lowest_human_user(passwd_path),
        "collector": {
            "source": collector_source,
            "name": "procfs" if collector_source == "proc" else "tracee",
            "version": version[:COLLECTOR_VERSION_MAX],
        },
        "kernel": kernel,
    }
    if enroll_code:
        info["enroll_code"] = enroll_code
    return info


def _lowest_human_user(passwd_path: Path) -> str:
    """The login name with the lowest uid >= 1000 in /etc/passwd (E41)."""
    best_uid: int | None = None
    best_name = ""
    try:
        lines = passwd_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise ClientError(f"cannot read {passwd_path} ({type(exc).__name__}); set LOCARD_OS_USER") from None
    for line in lines:
        # passwd format: name:password:uid:gid:gecos:home:shell (man 5 passwd)
        fields = line.split(":")
        if len(fields) < 3 or not fields[2].isdigit():
            continue
        uid = int(fields[2])
        if uid < FIRST_HUMAN_UID or uid == NOBODY_UID:
            continue
        if best_uid is None or uid < best_uid:
            best_uid, best_name = uid, fields[0]
    if not best_name:
        raise ClientError(f"no user with uid >= {FIRST_HUMAN_UID} in {passwd_path}; set LOCARD_OS_USER")
    return best_name


def _os_version(os_release_path: Path, kernel: str) -> str:
    """'Ubuntu 24.04.1 LTS (6.8.0-45-generic)', cut to the contract's 64 characters.

    The name is PRETTY_NAME from os-release (man 5 os-release); the part in brackets is the
    kernel release, which a container shares with its host.
    """
    pretty = "Linux"
    try:
        for line in os_release_path.read_text(encoding="utf-8", errors="replace").splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "PRETTY_NAME":
                pretty = value.strip().strip('"').strip("'") or pretty
                break
    except OSError:
        pass  # no os-release: keep "Linux"
    return f"{pretty} ({kernel})"[:OS_VERSION_MAX]


def _agent_version() -> str:
    """Our version as x.y.z (the contract's pattern), read from the installed package."""
    try:
        version = metadata.version(PACKAGE_NAME)
    except metadata.PackageNotFoundError:
        return "0.0.0"  # running from a source tree that was never installed
    match = VERSION_RE.match(version)
    # '0.1.0.dev3' -> '0.1.0'; anything without three numbers -> '0.0.0'
    return ".".join(match.groups()) if match else "0.0.0"
