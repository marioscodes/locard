"""Single-threaded main loop wiring a source, Pipeline, stdout NDJSON, and optional live TUI."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from functools import partial
from typing import Any

from locard.pipeline import Pipeline
from locard.report import (
    MIN_POLICY_VERSION as DEFAULT_POLICY_VERSION,
    PLACEHOLDER_AGENT_ID as LOCAL_AGENT_ID,
)
from locard.settings import Settings
from locard.sources import NS_PER_S, Source, SourceStats
from locard.tui_socket import FRAME_S, TuiServer

log = logging.getLogger(__name__)

HEALTH_LOG_INTERVAL_S = 60.0


def _emit_payloads(
    payloads: list[dict[str, Any]],
    *,
    tui_payloads: list[dict[str, Any]] | None = None,
) -> None:
    """Print each emitted detection as a single JSON line and forward to the local TUI."""
    for payload in payloads:
        payload["policy_version"] = DEFAULT_POLICY_VERSION
        print(json.dumps(payload), flush=True)
    if tui_payloads is not None:
        tui_payloads.extend(payloads)


def _thaw_quietly(thaw: Callable[[], object], why: str) -> None:
    """Call ``thaw()``; a failure is logged and never stops clean shutdown."""
    log.info("thawing frozen processes (%s)", why)
    try:
        thaw()
    except OSError as exc:
        log.error("thaw failed (%s); run `python -m locard thaw` by hand", exc)


def run(
    settings: Settings,
    source: Source,
    pipeline_factory: Callable[[str], Pipeline],
    *,
    clock: Callable[[], float],
    stop: Callable[[], bool],
    thaw: Callable[[], object] | None = None,
    tui: TuiServer | None = None,
) -> int:
    """Run the standalone sensor event loop until ``stop()`` is True or ``source`` ends."""
    pipeline = pipeline_factory(LOCAL_AGENT_ID)
    src_stats = getattr(source, "stats", None)
    if not isinstance(src_stats, SourceStats):
        src_stats = SourceStats()

    last_tick = clock()
    last_frame = last_tick
    tui_payloads: list[dict[str, Any]] | None = [] if tui is not None else None
    last_health = last_tick
    last_health_events = 0

    source_iter = iter(source)
    while not stop():
        try:
            item = next(source_iter)
        except StopIteration:
            break

        if item is not None:
            _emit_payloads(pipeline.feed(item), tui_payloads=tui_payloads)

        now = clock()
        if now - last_tick >= settings.tick_s:
            last_tick = now
            _emit_payloads(
                pipeline.tick(int(now * NS_PER_S)),
                tui_payloads=tui_payloads,
            )

        if tui is not None and now >= last_frame + FRAME_S:
            now_ns = int(now * NS_PER_S)
            tui.publish(now_ns, partial(pipeline.snapshot, now_ns), tui_payloads or [])
            tui_payloads = []
            last_frame = now

        if now - last_health >= HEALTH_LOG_INTERVAL_S:
            elapsed = now - last_health
            events_per_s = (
                (pipeline.stats.events - last_health_events) / elapsed if elapsed > 0 else 0.0
            )
            log.info(
                "health: events/s=%.1f late=%d bad_lines=%d enrolled_roots=%d",
                events_per_s,
                src_stats.late,
                src_stats.bad_lines,
                pipeline.stats.live_roots,
            )
            last_health = now
            last_health_events = pipeline.stats.events

    if thaw is not None:
        _thaw_quietly(thaw, "clean shutdown")

    log.info(
        "totals: events=%d payloads=%d "
        "source(lines=%d bad_lines=%d late=%d forced=%d dropped_own=%d)",
        pipeline.stats.events,
        pipeline.stats.payloads,
        src_stats.lines,
        src_stats.bad_lines,
        src_stats.late,
        src_stats.forced,
        src_stats.dropped_own,
    )
    return 0
