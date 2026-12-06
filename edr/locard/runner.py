"""Single-threaded main loop wiring a source, Pipeline, EventQueue, and ServerClient (T22).

What: ``run`` registers with the server (unless ``dry_run``), builds the ``Pipeline``,
feeds events, runs periodic ``tick``/``flush``/``heartbeat``/health-log steps, updates
``policy_version`` when the server bumps it, flushes once on stop, and drains at EOF.

Why it is built this way:
- **Bounded requests (E53).** One thread drives everything in sequence: source read (bounded
  by ``poll_s``), pipeline, flush, and heartbeat. ``ClientError`` and ``OSError`` around
  flush, heartbeat, and policy calls are logged and ignored so a server outage never
  stalls Tracee reading (E85).
- **Register first.** Before reading events, live mode waits for registration with
  exponential backoff (1 s -> 60 s via ``time.sleep``, E85) so payloads carry a real
  ``agent_id`` and initial ``policy_version``, while still honouring ``stop()``.
- **Runner stamps ``policy_version`` (E85).** Each emitted payload gets the runner's
  current ``policy_version`` before ``queue.put`` so policy updates apply immediately
  even if ``pipeline_factory`` binds a fixed version callback.
- **Policy mode for the freeze (E106 (c), E131).** When the freeze is wired (``thaw`` is
  given), the runner fetches the policy once right after registering and keeps its ``mode``
  in ``policy.mode``; ``__main__`` reads it to decide whether a trigger may freeze. When a
  later policy leaves ``block``, the runner calls ``thaw()`` once, and it calls ``thaw()``
  again on every clean exit so nothing this sensor stopped stays stopped. Without ``thaw``
  the freeze is off, so the runner makes no extra request: the log-only sensor behaves
  exactly as before.
- **Policy domains (E133).** ``on_policy_domains`` (given by ``__main__`` for live sources
  only, never replay, E39) is called with each fetched policy's ``ai_tool_domains``: once
  after register and again on every version bump, so a dashboard change applies without a
  restart. It needs the policy fetch, so it also turns on the fetch after register.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from typing import Any

from locard.client import (
    BACKOFF_MAX_S,
    BACKOFF_START_S,
    ClientError,
    EventQueue,
    Registration,
    ServerClient,
    registration_info,
)
from locard.pipeline import Pipeline
from locard.report import (
    MIN_POLICY_VERSION as DEFAULT_POLICY_VERSION,
    PLACEHOLDER_AGENT_ID as DRY_RUN_AGENT_ID,
)
from locard.settings import Settings
from locard.sources import NS_PER_S, Source, SourceStats
from locard.tui_socket import FRAME_S, TuiServer

log = logging.getLogger(__name__)

# T22 card rule 5: emit one health summary line every 60 s.
HEALTH_LOG_INTERVAL_S = 60.0

# Modes in edr/schema/policy.schema.json. Until the server says otherwise the
# sensor assumes "monitor", so nothing is frozen by default (E106 (c)).
POLICY_MODES = frozenset({"monitor", "block"})
DEFAULT_POLICY_MODE = "monitor"


@dataclass
class PolicyState:
    """The policy mode the runner last fetched; ``__main__`` reads it for ``freeze_enabled`` (E131)."""

    mode: str = DEFAULT_POLICY_MODE
    # B26/T54: False until one policy GET has succeeded; while False the heartbeat retries it.
    read: bool = False
    # True while policy fetches keep failing, so a streak logs one warning, not one per heartbeat.
    failing: bool = False


def _register_with_backoff(
    client: ServerClient,
    stop: Callable[[], bool],
    *,
    collector_source: str = "tracee",
) -> Registration | None:
    """Register with exponential backoff (1 -> 60 s) until success or ``stop()``."""
    delay = BACKOFF_START_S
    # The pinned Tracee image tag is not visible to the sensor, so its version is unknown.
    info = registration_info(collector_source=collector_source)
    while not stop():
        try:
            return client.ensure_registered(info)
        except (ClientError, OSError) as exc:
            log.warning("registration failed (%s); retrying in %g s", exc, delay)
            if stop():
                return None
            time.sleep(delay)
            delay = min(delay * 2, BACKOFF_MAX_S)
    return None


def _emit_payloads(
    payloads: list[dict[str, Any]],
    *,
    policy_version: int,
    dry_run: bool,
    queue: EventQueue,
    tui_payloads: list[dict[str, Any]] | None = None,
) -> None:
    """Stamp the policy version before emitting and collecting payloads for the TUI."""
    for payload in payloads:
        payload["policy_version"] = policy_version
        if dry_run:
            print(json.dumps(payload), flush=True)
        else:
            queue.put(payload)
    if tui_payloads is not None:
        tui_payloads.extend(payloads)


def _flush_quietly(queue: EventQueue, client: ServerClient) -> int:
    """Flush queued batches, logging and swallowing network/client errors (E53, E85)."""
    try:
        return queue.flush(client)
    except (ClientError, OSError) as exc:
        log.warning("queue flush failed: %s", exc)
        return 0


def _drain_at_eof(
    queue: EventQueue,
    client: ServerClient,
    clock: Callable[[], float],
    budget_s: int,
) -> int:
    # T73 / Astra #5 / E88: give replay payloads time to clear the send backoff.
    deadline = clock() + budget_s
    sent = 0
    while queue and clock() < deadline:
        if client.ready():
            sent += _flush_quietly(queue, client)
        remaining = deadline - clock()
        if queue and remaining > 0:
            # Check readiness at the client's shortest backoff interval (E53).
            time.sleep(min(BACKOFF_START_S, remaining))
    return sent


def _mode_from(policy_body: dict[str, Any], current_mode: str) -> str:
    """Return the body's ``mode`` if it is a contract value, else keep ``current_mode``."""
    mode = policy_body.get("mode")
    if isinstance(mode, str) and mode in POLICY_MODES:
        return mode
    log.warning("policy has no valid mode (%r); keeping %r", mode, current_mode)
    return current_mode


def _push_domains(
    policy_body: dict[str, Any],
    on_policy_domains: Callable[[Mapping[str, Sequence[str]]], None] | None,
) -> None:
    """Hand the policy's ``ai_tool_domains`` to the hook (E133); ignore a malformed value."""
    if on_policy_domains is None:
        return
    domains = policy_body.get("ai_tool_domains")
    if isinstance(domains, dict):
        try:
            on_policy_domains(domains)
        except (TypeError, ValueError, AttributeError) as exc:
            log.warning("policy domain update failed (%s); keeping previous domains", type(exc).__name__)


def _apply_policy(
    client: ServerClient,
    current_mode: str,
    on_policy_domains: Callable[[Mapping[str, Sequence[str]]], None] | None,
) -> tuple[dict[str, Any], str]:
    """Fetch policy, push its ``ai_tool_domains`` (E133), and resolve the new mode."""
    body = client.policy()
    _push_domains(body, on_policy_domains)
    return body, _mode_from(body, current_mode)


def _fetch_policy(
    client: ServerClient,
    policy: PolicyState,
    on_policy_domains: Callable[[Mapping[str, Sequence[str]]], None] | None = None,
) -> None:
    """Fetch the policy, push its domains (E133) and store its mode in ``policy`` (E131).

    B26/T54: a failure leaves ``policy.read`` False so the next heartbeat tries again. Only the
    first failure of a streak is logged as a warning (a server down for minutes would otherwise
    log every 30 s)."""
    try:
        _, policy.mode = _apply_policy(client, policy.mode, on_policy_domains)
    except (ClientError, OSError) as exc:
        if not policy.failing:
            log.warning("policy fetch failed (%s); mode stays %r; will retry", exc, policy.mode)
        policy.failing = True
        return
    policy.read = True
    policy.failing = False


def _poll_heartbeat(
    client: ServerClient,
    queue: EventQueue,
    src_stats: SourceStats,
    current_version: int,
    current_mode: str,
    on_policy_domains: Callable[[Mapping[str, Sequence[str]]], None] | None = None,
) -> tuple[int, str]:
    """Send one heartbeat; if policy_version changed, fetch policy once (E85) and read its mode."""
    try:
        reported_version = client.heartbeat(
            len(queue),
            events_dropped_queue=queue.dropped,
            bad_lines=src_stats.bad_lines,
            proc_errors=src_stats.proc_errors,
        )
        if reported_version != current_version:
            policy_body, mode = _apply_policy(client, current_mode, on_policy_domains)
            fetched = policy_body.get("policy_version", reported_version)
            if isinstance(fetched, int) and not isinstance(fetched, bool) and fetched >= 1:
                return fetched, mode
            return reported_version, mode
    except (ClientError, OSError) as exc:
        log.warning("heartbeat/policy check failed: %s", exc)
    return current_version, current_mode


def _thaw_quietly(thaw: Callable[[], object], why: str) -> None:
    """Call ``thaw()``; a failure is logged, never stops the sensor (E53)."""
    log.info("thawing frozen processes (%s)", why)
    try:
        thaw()
    except OSError as exc:
        log.error("thaw failed (%s); run `python -m locard thaw` by hand", exc)


def run(
    settings: Settings,
    source: Source,
    pipeline_factory: Callable[[str], Pipeline],
    client: ServerClient,
    queue: EventQueue,
    *,
    clock: Callable[[], float],
    stop: Callable[[], bool],
    thaw: Callable[[], object] | None = None,
    policy: PolicyState | None = None,
    on_policy_domains: Callable[[Mapping[str, Sequence[str]]], None] | None = None,
    tui: TuiServer | None = None,
    collector_source: str | None = None,
) -> int:
    """Run the sensor event loop until ``stop()`` is True or ``source`` ends.

    ``thaw`` resumes what the freeze stopped; ``policy`` is where the current mode is kept
    (a fresh one is made if not given). Both are optional: without them this is the
    log-only loop. ``on_policy_domains`` receives each fetched policy's ``ai_tool_domains``
    (E133); ``None`` for replay. ``tui`` publishes local frames on its own cadence (E180).
    ``collector_source`` supplies the selected backend when ``settings.source`` is ``auto``.
    """
    if policy is None:
        policy = PolicyState()
    if settings.dry_run:
        agent_id = DRY_RUN_AGENT_ID
        policy_version = DEFAULT_POLICY_VERSION
    else:
        reg = _register_with_backoff(client, stop, collector_source=collector_source or settings.source)
        if reg is None:
            return 0
        agent_id = reg.agent_id
        policy_version = reg.policy_version

    pipeline = pipeline_factory(agent_id)
    need_policy = thaw is not None or on_policy_domains is not None
    if not settings.dry_run and need_policy:
        # E131: the mode decides whether the freeze may act, so learn it before any event.
        # E133: the same fetch gives the policy domains.
        _fetch_policy(client, policy, on_policy_domains)
    src_stats = getattr(source, "stats", None)
    if not isinstance(src_stats, SourceStats):
        src_stats = SourceStats()

    last_tick = clock()
    last_frame = last_tick
    tui_payloads: list[dict[str, Any]] | None = [] if tui is not None else None
    last_heartbeat = last_tick
    last_health = last_tick
    last_health_events = 0
    total_sent = 0
    source_ended = False

    source_iter = iter(source)
    while not stop():
        try:
            item = next(source_iter)
        except StopIteration:
            source_ended = True
            break

        if item is not None:
            _emit_payloads(
                pipeline.feed(item),
                policy_version=policy_version,
                dry_run=settings.dry_run,
                queue=queue,
                tui_payloads=tui_payloads,
            )

        now = clock()
        if now - last_tick >= settings.tick_s:
            last_tick = now
            _emit_payloads(
                pipeline.tick(int(now * NS_PER_S)),
                policy_version=policy_version,
                dry_run=settings.dry_run,
                queue=queue,
                tui_payloads=tui_payloads,
            )
            if not settings.dry_run:
                total_sent += _flush_quietly(queue, client)

        if tui is not None and now >= last_frame + FRAME_S:
            now_ns = int(now * NS_PER_S)
            tui.publish(now_ns, partial(pipeline.snapshot, now_ns), tui_payloads or [])
            # Keep only this interval's payloads here. The server owns any client backlog.
            tui_payloads = []
            last_frame = now

        if not settings.dry_run and now - last_heartbeat >= settings.heartbeat_s:
            last_heartbeat = now
            old_mode = policy.mode
            policy_version, policy.mode = _poll_heartbeat(
                client, queue, src_stats, policy_version, policy.mode, on_policy_domains
            )
            if not policy.read and need_policy:
                # B26/T54: a fresh `compose up` can start the sensor before the server, so the
                # fetch after register fails and the mode stays "monitor"; the server's version
                # does not change, so without this retry a later `block` would never apply.
                _fetch_policy(client, policy, on_policy_domains)
            if thaw is not None and old_mode == "block" and policy.mode != "block":
                # E106 (e): the dashboard switched block off, so resume what we stopped.
                _thaw_quietly(thaw, f"policy mode {old_mode} -> {policy.mode}")

        if now - last_health >= HEALTH_LOG_INTERVAL_S:
            elapsed = now - last_health
            events_per_s = (
                (pipeline.stats.events - last_health_events) / elapsed if elapsed > 0 else 0.0
            )
            log.info(
                "health: events/s=%.1f late=%d bad_lines=%d dropped=%d queue=%d enrolled_roots=%d",
                events_per_s,
                src_stats.late,
                src_stats.bad_lines,
                queue.dropped,
                len(queue),
                pipeline.stats.live_roots,
            )
            last_health = now
            last_health_events = pipeline.stats.events

    if thaw is not None:
        # T75 / E169 (b) / E106 (e): thaw BEFORE the drain wait, so a SIGKILL during the
        # drain never leaves an agent stopped.
        _thaw_quietly(thaw, "clean shutdown")

    exit_code = 0
    if not settings.dry_run:
        if source_ended:
            total_sent += _drain_at_eof(queue, client, clock, settings.eof_drain_s)
            if queue:
                log.warning("source ended with undelivered=%d", len(queue))
                exit_code = 3
        else:
            total_sent += _flush_quietly(queue, client)

    log.info(
        "totals: events=%d payloads=%d sent=%d dropped=%d "
        "source(lines=%d bad_lines=%d late=%d forced=%d dropped_own=%d)",
        pipeline.stats.events,
        pipeline.stats.payloads,
        total_sent,
        queue.dropped,
        src_stats.lines,
        src_stats.bad_lines,
        src_stats.late,
        src_stats.forced,
        src_stats.dropped_own,
    )
    return exit_code
