"""Pace the shared replay on Textual's thread so pause and snapshots share its clock."""

from __future__ import annotations

import asyncio
import math
from collections import deque
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import monotonic

# Import Textual first so a core-only install reports the missing extra.
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.timer import Timer
from textual.widgets import RichLog, Static
from rich.text import Text

from locard import replaying
from locard.events import AnyEvent, ProcKey
from locard.pipeline import FREEZE_TRIGGERS, Pipeline
from locard.reader import replay
from locard.response import Freezer, load_response_config
from locard.snapshot import Snapshot
from locard.sources import NS_PER_S
from locard.tui.views import Palette, agents_text, ease, evidence_text, freeze_text, sent_text

# T1 asks for about 10 snapshots per wall-clock second. Check for due events
# more often, and give the terminal time to handle input during dense bursts.
FRAME_S = 0.1
POLL_S = 0.02
SLICE_S = 0.008
TRACE_POINTS = 32
# P9 gives the moving bars a faster redraw without taking more snapshots.
ANIM_FRAME_S = 1 / 30
SPARK_GROW_S = 0.25


class Sent(RichLog):
    """Keep earlier payloads available by scrolling."""

    COMPONENT_CLASSES = Palette.COMPONENT_CLASSES


class LocardApp(App[None]):
    """Watch evidence accumulate during an offline recording."""

    TITLE = "Locard replay"
    CSS_PATH = "tui.tcss"
    BINDINGS = [
        Binding("space", "pause_replay", "Pause", show=False, priority=True),
        Binding("plus", "change_speed(2)", "Faster", show=False),
        Binding("minus", "change_speed(0.5)", "Slower", show=False),
        Binding("up", "select_root(-1)", "Previous agent", show=False, priority=True),
        Binding("down", "select_root(1)", "Next agent", show=False, priority=True),
        Binding("r", "restart_replay", "Restart", show=False),
        Binding("question_mark", "toggle_keys", "Keys", show=False),
        Binding("q", "quit", "Quit", show=False, priority=True),
    ]

    def __init__(
        self,
        recording: Path,
        speed: float | None = 1.0,
        config_dir: Path | None = None,
        *,
        freeze: bool = False,
    ) -> None:
        if speed is not None and (not math.isfinite(speed) or speed <= 0):
            raise ValueError("speed must be finite and positive")
        super().__init__(ansi_color=True)
        self.replay_clock_ns: int | None = None
        self.snapshot: Snapshot | None = None
        self.snapshot_ns: int | None = None
        self.payloads: list[dict] = []
        self.finished = False

        self._recording = recording
        self._config_dir = config_dir
        self._speed = speed
        self._freeze = freeze
        self._frozen: set[ProcKey] = set()
        self._freeze_notes: deque[tuple[str, bool] | None] = deque()
        self._paused = False
        self._timer: Timer | None = None
        self._animation_timer: Timer | None = None
        self._playhead_s = 0.0
        self._wall_time = 0.0
        self._next_snapshot = 0.0
        self._last_render = monotonic()
        self._snapshot_dirty = False
        self._recorded_events: list[AnyEvent] | None = None
        self._event_index = 0
        self._first_ns = 0
        self._next_tick_ns = 0
        self._pipeline: Pipeline
        self._steps: Iterator[tuple[int, AnyEvent | None, list[dict]]]
        self._selected_key: ProcKey | None = None
        self._selection_locked = False
        self._shown_bits: dict[ProcKey, float] = {}
        self._traces: dict[ProcKey, deque[tuple[float, bool]]] = {}
        self._trace_appended_at: dict[ProcKey, float] = {}
        self._alarms: dict[ProcKey, int] = {}

    @property
    def selected_key(self) -> ProcKey | None:
        return self._selected_key

    @selected_key.setter
    def selected_key(self, key: ProcKey | None) -> None:
        self._selected_key = key
        self._selection_locked = key is not None
        if self.is_mounted:
            self._render_views()

    def compose(self) -> ComposeResult:
        with Horizontal(id="main"):
            with VerticalScroll(id="agent-column"):
                yield Palette(id="agents")
            with VerticalScroll(id="evidence-column"):
                yield Palette(id="evidence")
        yield Static("Sent", id="sent-title")
        yield Sent(id="events", min_width=1, wrap=True)
        yield Palette(id="status")
        yield Static(
            Text(
                "space pause/resume  + faster  - slower  ↑↓ agent  r restart  ? keys  q quit",
                no_wrap=True,
            ),
            id="keys",
        )

    def on_mount(self) -> None:
        self.set_focus(None)
        self._render_views()
        self._load_recording()

    @work
    async def _load_recording(self) -> None:
        # Sorting a recording can take a while. Let quit close the UI during loading.
        executor = ThreadPoolExecutor(max_workers=1)
        try:
            self._recorded_events = await asyncio.get_running_loop().run_in_executor(
                executor, replay, self._recording
            )
        except (OSError, ValueError) as exc:
            self.exit(return_code=2, message=str(exc))
            return
        finally:
            executor.shutdown(wait=False)
        self.action_restart_replay()

    def _build_pipeline(self) -> Pipeline:
        if not self._freeze:
            return replaying.replay_pipeline(self._config_dir)

        path = self._config_dir / "response.toml" if self._config_dir is not None else None
        config = load_response_config(path)

        def unexpected_signal(pid: int, signum: int) -> None:
            raise AssertionError(f"replay tried to send signal {signum} to {pid}")

        # Target selection leaves this path untouched.
        freezer = Freezer(config, Path("/tmp/locard-tui/frozen.json"), send_signal=unexpected_signal)
        return replaying.replay_pipeline(
            self._config_dir,
            responder=lambda trigger: self._simulate_freeze(trigger, freezer, config.protect),
            freeze_enabled=lambda: True,
        )

    def _simulate_freeze(self, trigger: ProcKey, freezer: Freezer, protect: frozenset[str]) -> bool:
        # Keep a slot for every call so each note follows the matching payload.
        self._freeze_notes.append(None)
        tree = self._pipeline.tree
        target = freezer.target(trigger, tree, self._pipeline.enrollment)
        if target is None:
            return False
        node = tree.get(target)
        assert node is not None  # The target came from this tree.
        if node.identity in protect:
            self._freeze_notes[-1] = (node.identity, True)
            return False
        if target not in self._frozen:
            self._frozen.add(target)
            self._freeze_notes[-1] = (node.identity, False)
        return True

    def action_restart_replay(self) -> None:
        recording = self._recorded_events
        if recording is None or not self.is_running:
            return
        try:
            self._pipeline = self._build_pipeline()
        except (OSError, ValueError) as exc:
            self.exit(return_code=2, message=str(exc))
            return
        if self._timer is not None:
            self._timer.stop()
            self._timer = None
        self.payloads.clear()
        self.query_one("#events", Sent).clear()
        self.replay_clock_ns = self.snapshot_ns = None
        self.snapshot = None
        self._snapshot_dirty = False
        self._selected_key = None
        self._selection_locked = False
        self._shown_bits.clear()
        self._traces.clear()
        self._trace_appended_at.clear()
        self._alarms.clear()
        self._frozen.clear()
        self._freeze_notes.clear()
        self._event_index = 0
        self._playhead_s = self._next_snapshot = 0.0
        self._first_ns = recording[0].ts_ns if recording else 0
        self._next_tick_ns = self._first_ns + replaying.TICK_INTERVAL_NS
        self.finished = not recording
        if recording:
            self._steps = replaying.iter_replay(recording, self._pipeline)
            self._wall_time = monotonic()
            self._timer = self.set_interval(POLL_S, self._advance, pause=self._paused)
        self._render_views()

    def _advance(self) -> None:
        if not self.is_running:
            return
        recording = self._recorded_events
        assert recording is not None
        now = monotonic()
        if self._speed is not None:
            self._playhead_s += (now - self._wall_time) * self._speed
        self._wall_time = now

        while monotonic() - now < SLICE_S:
            if self._event_index < len(recording) and self._speed is not None:
                # The driver yields after mutating the pipeline. Gate next()
                # on the earlier deadline so nothing runs ahead during pause.
                due_ns = min(recording[self._event_index].ts_ns, self._next_tick_ns)
                if (due_ns - self._first_ns) / NS_PER_S > self._playhead_s:
                    break
            self._freeze_notes.clear()
            step = next(self._steps, None)
            if step is None:
                self.finished = True
                assert self._timer is not None
                self._timer.stop()
                self._timer = None
                break
            ts_ns, event, payloads = step
            self.replay_clock_ns = ts_ns
            self._snapshot_dirty = True
            if event is None:
                self._next_tick_ns = ts_ns + replaying.TICK_INTERVAL_NS
            else:
                self._event_index += 1
            if payloads:
                self.payloads.extend(payloads)
                log = self.query_one("#events", Sent)
                elapsed = (ts_ns - self._first_ns) / NS_PER_S
                for payload in payloads:
                    log.write(sent_text(log, elapsed, payload), animate=False)
                    if self._freeze_notes and payload["event_type"] in FREEZE_TRIGGERS:
                        note = self._freeze_notes.popleft()
                        if note is not None:
                            log.write(freeze_text(log, elapsed, *note), animate=False)
            if event is None or payloads:
                # Sample the trace on recording ticks, even when S stays flat or replay
                # takes less than a frame. Payloads can mark a between-tick alarm.
                self._take_snapshot(trace_tick=event is None)

        if self.finished or now >= self._next_snapshot:
            self._take_snapshot()
            if self.finished or self._animation_timer is None:
                self._render_views()
            self._next_snapshot = now + FRAME_S

    def _take_snapshot(self, trace_tick: bool = False) -> None:
        if self.replay_clock_ns is None or not self._snapshot_dirty:
            return
        self._snapshot_dirty = False
        self.snapshot_ns = self.replay_clock_ns
        self.snapshot = self._pipeline.snapshot(self.snapshot_ns)
        roots = self.snapshot.roots
        keys = {root.key for root in roots}
        if self._selected_key not in keys:
            self._selection_locked = False
        if not self._selection_locked:
            strongest = max(roots, key=lambda root: root.total_bits, default=None)
            self._selected_key = strongest.key if strongest is not None else None

        self._shown_bits = {key: bits for key, bits in self._shown_bits.items() if key in keys}
        self._traces = {key: trace for key, trace in self._traces.items() if key in keys}
        self._trace_appended_at = {
            key: at for key, at in self._trace_appended_at.items() if key in keys
        }
        self._alarms = {key: alarm for key, alarm in self._alarms.items() if key in keys}
        for root in roots:
            loop = root.loop
            if loop is None:
                continue
            trace = self._traces.setdefault(root.key, deque(maxlen=TRACE_POINTS))
            if (
                loop.last_alarm_ns is not None
                and loop.last_alarm_s is not None
                and loop.last_alarm_ns != self._alarms.get(root.key)
            ):
                self._alarms[root.key] = loop.last_alarm_ns
                trace.append((loop.last_alarm_s, True))
                self._trace_appended_at[root.key] = monotonic()
            if trace_tick:
                trace.append((loop.s, False))
                self._trace_appended_at[root.key] = monotonic()

    def on_resize(self) -> None:
        if self.is_mounted:
            self.call_after_refresh(self._render_views)

    def _render_views(self) -> None:
        # A queued redraw can run while Textual is removing the widgets.
        if not self.is_running:
            return
        now = monotonic()
        dt_s = now - self._last_render
        self._last_render = now
        roots = self.snapshot.roots if self.snapshot is not None else ()
        animating = False
        for root in roots:
            shown = self._shown_bits.get(root.key)
            shown = 0.0 if shown is None else ease(shown, root.total_bits, dt_s)
            self._shown_bits[root.key] = shown
            animating = animating or shown != root.total_bits

        selected = next((root for root in roots if root.key == self._selected_key), None)
        agents = self.query_one("#agents", Palette)
        evidence = self.query_one("#evidence", Palette)
        agents.update(agents_text(agents, roots, self._selected_key, self._frozen))
        key = self._selected_key
        history = self._traces.get(key, ()) if key is not None else ()
        shown_bits = self._shown_bits.get(key) if key is not None else None
        appended_at = self._trace_appended_at.get(key) if key is not None else None
        progress = 1.0 if appended_at is None else min(1.0, (now - appended_at) / SPARK_GROW_S)
        evidence.update(
            evidence_text(
                evidence, selected, history, self._first_ns,
                shown_bits=shown_bits, newest_progress=progress,
            )
        )

        # Keep drawing while the replay timer is paused or has stopped.
        if animating or progress < 1.0:
            if self._animation_timer is None:
                self._animation_timer = self.set_interval(ANIM_FRAME_S, self._render_views)
        elif self._animation_timer is not None:
            self._animation_timer.stop()
            self._animation_timer = None

        status = self.query_one("#status", Palette)
        elapsed = 0.0
        if self.replay_clock_ns is not None:
            elapsed = (self.replay_clock_ns - self._first_ns) / NS_PER_S
        speed = f"×{self._speed:g}" if self._speed is not None else "max speed"
        count = self.snapshot.events if self.snapshot is not None else 0
        rate = count / elapsed if elapsed > 0 else 0
        state = "replay finished" if self.finished else "paused" if self._paused else "running"
        left = f"{elapsed:.1f} s  {speed}  {rate:.0f} events/s  {state}"
        if self._recorded_events is None:
            left = f"loading {self._recording.name}…"
        if self._freeze:
            left += "  freeze on (simulated)"
        width = self.size.width - 2
        right = "? keys  q quit"
        pause = "space resume  " if self._paused else "space pause  "
        if not self.finished and len(left) + len(pause) + len(right) + 2 <= width:
            right = pause + right
        gap = max(2, width - len(left) - len(right))
        status.update(Text(left + " " * gap + right, no_wrap=True))

    def action_toggle_keys(self) -> None:
        keys = self.query_one("#keys", Static)
        keys.display = not keys.display

    def action_pause_replay(self) -> None:
        if self.finished:
            return
        self._paused = not self._paused
        if self._timer is not None:
            if self._paused:
                self._timer.pause()
                self._take_snapshot()
            else:
                self._wall_time = monotonic()
                self._timer.resume()
        self._render_views()

    def action_change_speed(self, factor: float) -> None:
        if self._speed is not None and not self.finished:
            speed = self._speed * factor
            if math.isfinite(speed) and speed > 0:
                self._speed = speed
                self._render_views()

    def action_select_root(self, direction: int) -> None:
        if self.snapshot is None or not self.snapshot.roots:
            return
        keys = [root.key for root in self.snapshot.roots]
        index = keys.index(self._selected_key) if self._selected_key in keys else 0
        row = (index + direction) % len(keys)
        self.selected_key = keys[row]
        column = self.query_one("#agent-column", VerticalScroll)
        column.scroll_to(y=max(0, row - column.size.height + 1), animate=False)
