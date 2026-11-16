"""Single-threaded main loop wiring a source, Pipeline, EventQueue, and ServerClient (T22).

What: ``run`` registers with the server (unless ``dry_run``), builds the ``Pipeline``,
feeds events, runs periodic ``tick``/``flush``/``heartbeat``/health-log steps, updates
``policy_version`` when the server bumps it, and performs a final flush on stop or EOF.

Why it is built this way:
- **Never blocks (E53).** One thread drives everything in sequence: source read (bounded
  by ``poll_s``), pipeline, flush, and heartbeat. ``ClientError`` and ``OSError`` around
  flush, heartbeat, and policy calls are logged and ignored so a server outage never
  stalls Tracee reading (E85).
- **Register first.** Before reading events, live mode waits for registration with
  exponential backoff (1 s -> 60 s via ``time.sleep``, E85) so payloads carry a real
  ``agent_id`` and initial ``policy_version``, while still honouring ``stop()``.
- **Runner stamps ``policy_version`` (E85).** Each emitted payload gets the runner's
  current ``policy_version`` before ``queue.put`` so policy updates apply immediately
  even if ``pipeline_factory`` binds a fixed version callback.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from typing import Any

from sentinel_edr.client import (
    BACKOFF_MAX_S,
    BACKOFF_START_S,
    ClientError,
    EventQueue,
    Registration,
    ServerClient,
    registration_info,
)
from sentinel_edr.pipeline import Pipeline
from sentinel_edr.settings import Settings
from sentinel_edr.sources import NS_PER_S, Source, SourceStats

log = logging.getLogger(__name__)

# T22 card rule 5: emit one health summary line every 60 s.
HEALTH_LOG_INTERVAL_S = 60.0

# T20/T22 dry-run placeholder UUID (matches report.UUID_PATTERN) and initial policy version.
DRY_RUN_AGENT_ID = "00000000-0000-4000-8000-000000000000"
DEFAULT_POLICY_VERSION = 1


def _register_with_backoff(
    client: ServerClient,
    stop: Callable[[], bool],
) -> Registration | None:
    """Register with exponential backoff (1 -> 60 s) until success or ``stop()``."""
    delay = BACKOFF_START_S
    info = registration_info()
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
) -> None:
    """Stamp ``policy_version`` (E85) and either print JSON lines or enqueue payloads."""
    for payload in payloads:
        payload["policy_version"] = policy_version
        if dry_run:
            print(json.dumps(payload), flush=True)
        else:
            queue.put(payload)


def _flush_quietly(queue: EventQueue, client: ServerClient) -> int:
    """Flush queued batches, logging and swallowing network/client errors (E53, E85)."""
    try:
        return queue.flush(client)
    except (ClientError, OSError) as exc:
        log.warning("queue flush failed: %s", exc)
        return 0


def _poll_heartbeat(
    client: ServerClient,
    queue_depth: int,
    current_version: int,
) -> int:
    """Send one heartbeat; if policy_version changed, fetch policy once (E85)."""
    try:
        reported_version = client.heartbeat(queue_depth)
        if reported_version != current_version:
            policy_body = client.policy()
            fetched = policy_body.get("policy_version", reported_version)
            if isinstance(fetched, int) and not isinstance(fetched, bool) and fetched >= 1:
                return fetched
            return reported_version
    except (ClientError, OSError) as exc:
        log.warning("heartbeat/policy check failed: %s", exc)
    return current_version


def run(
    settings: Settings,
    source: Source,
    pipeline_factory: Callable[[str], Pipeline],
    client: ServerClient,
    queue: EventQueue,
    *,
    clock: Callable[[], float],
    stop: Callable[[], bool],
) -> int:
    """Run the sensor event loop until ``stop()`` is True or ``source`` ends."""
    if settings.dry_run:
        agent_id = DRY_RUN_AGENT_ID
        policy_version = DEFAULT_POLICY_VERSION
    else:
        reg = _register_with_backoff(client, stop)
        if reg is None:
            return 0
        agent_id = reg.agent_id
        policy_version = reg.policy_version

    pipeline = pipeline_factory(agent_id)
    src_stats = getattr(source, "stats", None)
    if not isinstance(src_stats, SourceStats):
        src_stats = SourceStats()

    last_tick = clock()
    last_heartbeat = last_tick
    last_health = last_tick
    last_health_events = 0
    total_sent = 0

    source_iter = iter(source)
    while not stop():
        try:
            item = next(source_iter)
        except StopIteration:
            break

        if item is not None:
            _emit_payloads(
                pipeline.feed(item),
                policy_version=policy_version,
                dry_run=settings.dry_run,
                queue=queue,
            )

        now = clock()
        if now - last_tick >= settings.tick_s:
            last_tick = now
            _emit_payloads(
                pipeline.tick(int(now * NS_PER_S)),
                policy_version=policy_version,
                dry_run=settings.dry_run,
                queue=queue,
            )
            if not settings.dry_run:
                total_sent += _flush_quietly(queue, client)

        if not settings.dry_run and now - last_heartbeat >= settings.heartbeat_s:
            last_heartbeat = now
            policy_version = _poll_heartbeat(client, len(queue), policy_version)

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

    if not settings.dry_run:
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
    return 0
