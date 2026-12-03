"""Share offline replay setup and event order between the replay CLI and the TUI.

Pipeline's ``detectors=()`` default disables detection. Both callers use the
configured detectors and advance their windows on the same recording clock.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from locard.events import AnyEvent, ProcKey
from locard.pipeline import Pipeline

# T20 card: fixed placeholder identity and policy version for offline replay.
REPLAY_AGENT_ID = "00000000-0000-4000-8000-000000000000"
REPLAY_POLICY_VERSION = 1

# T20 card: advance detector and prune windows every 1 s of event time.
TICK_INTERVAL_NS = 1_000_000_000


def replay_pipeline(
    config_dir: Path | None = None,
    wire_name: Callable[[str], str] | None = None,
    *,
    responder: Callable[[ProcKey], bool] | None = None,
    freeze_enabled: Callable[[], bool] = lambda: False,
) -> Pipeline:
    """Build the configured pipeline so offline callers can reproduce the live wire names."""
    return Pipeline(
        agent_id=REPLAY_AGENT_ID,
        policy_version=lambda: REPLAY_POLICY_VERSION,
        config_dir=config_dir,
        detectors=None,
        wire_name=wire_name,
        responder=responder,
        freeze_enabled=freeze_enabled,
    )


def iter_replay(
    events: Iterable[AnyEvent],
    pipeline: Pipeline,
    tick_ns: int = TICK_INTERVAL_NS,
) -> Iterator[tuple[int, AnyEvent | None, list[dict]]]:
    """Drive events in timestamp order, yielding each feed and tick with its payloads."""
    if tick_ns <= 0:
        raise ValueError("tick_ns must be positive")

    next_tick_ns: int | None = None
    last_ts_ns: int | None = None
    for event in events:
        last_ts_ns = event.ts_ns
        if next_tick_ns is None:
            next_tick_ns = last_ts_ns + tick_ns
        while last_ts_ns >= next_tick_ns:
            yield next_tick_ns, None, pipeline.tick(next_tick_ns)
            next_tick_ns += tick_ns
        yield last_ts_ns, event, pipeline.feed(event)

    if last_ts_ns is not None:
        yield last_ts_ns, None, pipeline.tick(last_ts_ns)
