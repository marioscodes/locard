"""Share one terminal display for replay and live frames while keeping socket I/O off the UI thread."""

from __future__ import annotations

import asyncio
import json
import math
import socket
from collections import deque
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from itertools import pairwise
from pathlib import Path
from threading import Event, Thread
from time import monotonic

# Import Textual first so a core-only install reports the missing extra.
from textual import events, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.geometry import Size
from textual.screen import Screen
from textual.timer import Timer
from textual.widgets import Input, Static
from rich.text import Text

from locard import replaying
from locard.events import AnyEvent, ProcKey
from locard.pipeline import FREEZE_TRIGGERS, Pipeline
from locard.reader import replay
from locard.report import EPOCH, NS_PER_MILLISECOND
from locard.response import Freezer, load_response_config
from locard.snapshot import ActivityItem, RootSnapshot, Snapshot
from locard.sources import NS_PER_S
from locard.tui import views
from locard.tui.views import (
    APP_FLASH_S, LARGE_FROM_COLUMNS, LEGACY_MAX_COLUMNS, TRACE_MAX_POINTS,
    Palette, RowAnimations, Sent, agents_text, ease_segments, evidence_segments,
    evidence_text, sensor_text, sensor_width, sent_title_text, tree_width,
)
from locard.tui.views import TRACE_POINTS as TRACE_POINTS
from locard.tui_frame import MAX_LINE_BYTES, Frame, FrameError, decode_frame

# T1 asks for about 10 snapshots per wall-clock second. Check for due events
# more often, and give the terminal time to handle input during dense bursts.
FRAME_S = 0.1
POLL_S = 0.02
SLICE_S = 0.008
RATE_POINTS = 60  # L4 keeps one events/s point per second for the last minute.
# P9 gives the moving bars a faster redraw without taking more snapshots.
ANIM_FRAME_S = 1 / 30
# A short socket timeout lets the reader notice quit while the sensor is idle.
LIVE_SOCKET_TIMEOUT_S = 0.25
LIVE_READ_BYTES = 64 * 1024  # Avoid reserving the full line cap for each small read.
# L3 keeps the aggregate visible for five seconds and checks it every second.
DROP_VISIBLE_S = 5.0
DROP_REFRESH_S = 1.0
SEEK_NS = 10 * NS_PER_S  # L7's arrow-key replay step.
WHAT_IF_STEP = 0.5  # L7 uses half-bit steps and floors the display threshold at one step.
AUTO_SWITCH_HYSTERESIS_BITS = 1.0  # Prevent ping-ponging between closely scored roots.


@dataclass
class _EvidenceHistory:
    totals: deque[float] = field(default_factory=lambda: deque(maxlen=TRACE_MAX_POINTS))
    crossed_ns: int | None = None
    replay_points: list[tuple[int, float]] = field(default_factory=list)
    would_detect_ns: int | None = None


class _SearchInput(Input):
    def _validate_value(self, value: str) -> str:
        return views.display_safe(value)


class _EventRates:
    """Use snapshot time for the rolling event rate and the one-second samples."""

    def __init__(self) -> None:
        self.rate = 0.0
        self.history: deque[float] = deque(maxlen=RATE_POINTS)
        self._counts: deque[tuple[int, int]] = deque()
        self._next_sample_ns = 0

    def add(self, ts_ns: int, events: int) -> None:
        counts = self._counts
        if counts and (ts_ns < counts[-1][0] or events < counts[-1][1]):
            counts.clear()
            self.history.clear()
        if not counts:
            self._next_sample_ns = ts_ns + NS_PER_S
        elif counts[-1][0] == ts_ns:
            # A replay tick and an event can share a timestamp.
            counts.pop()
        counts.append((ts_ns, events))
        self.rate = self._rate_at(ts_ns)
        if self.history and ts_ns == self._next_sample_ns - NS_PER_S:
            self.history[-1] = self.rate

        # Skip any elapsed seconds that would immediately fall out of the sparkline.
        due = (ts_ns - self._next_sample_ns) // NS_PER_S + 1
        self._next_sample_ns += max(0, due - RATE_POINTS) * NS_PER_S
        while self._next_sample_ns <= ts_ns:
            self.history.append(self._rate_at(self._next_sample_ns))
            self._next_sample_ns += NS_PER_S
        cutoff = ts_ns - NS_PER_S
        while len(counts) > 1 and counts[1][0] <= cutoff:
            counts.popleft()

    def _rate_at(self, ts_ns: int) -> float:
        start_ns = max(self._counts[0][0], ts_ns - NS_PER_S)
        if start_ns == ts_ns:
            return 0.0
        return (self._count_at(ts_ns) - self._count_at(start_ns)) * NS_PER_S / (ts_ns - start_ns)

    def _count_at(self, ts_ns: int) -> float:
        # Estimate the count when the window boundary falls between snapshots.
        for (start, count), (end, next_count) in pairwise(self._counts):
            if ts_ns <= end:
                return count + (next_count - count) * (ts_ns - start) / (end - start)
        return self._counts[-1][1]


def _live_lines(conn: socket.socket, stop: Event) -> Iterator[bytes]:
    """Keep partial lines across socket timeouts and bound the read buffer."""
    pending = bytearray()
    while not stop.is_set():
        try:
            chunk = conn.recv(min(LIVE_READ_BYTES, MAX_LINE_BYTES + 1 - len(pending)))
        except TimeoutError:
            continue
        if not chunk:
            if pending:
                raise FrameError("missing frame newline")
            return
        start = len(pending)
        pending.extend(chunk)
        while (end := pending.find(b"\n", start)) != -1:
            yield bytes(pending[:end + 1])
            del pending[:end + 1]
            start = 0
        if len(pending) >= MAX_LINE_BYTES:
            raise FrameError("frame exceeds the line limit")


def _payload_ns(payload: dict, frame_ns: int) -> int:
    occurred_at = payload.get("occurred_at")
    if occurred_at is None:
        return frame_ns
    # The wire timestamp has millisecond precision. Keep the subtraction in
    # integer nanoseconds until formatting the elapsed time.
    millis = (datetime.fromisoformat(occurred_at) - EPOCH) // timedelta(milliseconds=1)
    return millis * NS_PER_MILLISECOND


class LocardApp(App[None]):
    """Watch detector evidence and emitted events from a recording or a live sensor."""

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
        Binding("enter", "open_pane('details')", show=False),
        Binding("w", "open_pane('why')", show=False),
        Binding("escape", "close_pane", show=False),
        Binding("left", "seek_time(-1)", show=False),
        Binding("right", "seek_time(1)", show=False),
        Binding("n", "seek_finding(1)", show=False),
        Binding("p", "seek_finding(-1)", show=False),
        Binding("left_square_bracket", "what_if(-1)", show=False),
        Binding("right_square_bracket", "what_if(1)", show=False),
        Binding("0", "what_if(0)", show=False),
        Binding("slash", "open_search", show=False),
        Binding("ctrl+n", "next_match", show=False),
        Binding("e", "cycle_filter", show=False),
        Binding("c", "collapse_node", show=False),
        Binding("y", "copy_payload", show=False),
        Binding("f", "toggle_freeze", show=False),
    ]

    def __init__(
        self,
        recording: Path | None = None,
        speed: float | None = 1.0,
        config_dir: Path | None = None,
        *,
        freeze: bool = False,
        attach: Path | None = None,
        animate: bool = True,
    ) -> None:
        if (recording is None) == (attach is None):
            raise ValueError("specify one of recording and attach")
        if speed is not None and (not math.isfinite(speed) or speed <= 0):
            raise ValueError("speed must be finite and positive")
        super().__init__(ansi_color=True)
        self.replay_clock_ns: int | None = None
        self.snapshot: Snapshot | None = None
        self.snapshot_ns: int | None = None
        self.payloads: list[dict] = []
        self.finished = False
        self.animate = animate
        self.last_message: str | None = None
        self.what_if_bits: float | None = None
        self.event_filter = "all"
        self.selected_node: ProcKey | None = None
        self.collapsed: frozenset[ProcKey] = frozenset()
        self.freeze_simulated = freeze
        self._agent_rows: dict[int, tuple[ProcKey, ProcKey | None]] = {}
        self._open_pane: str | None = None
        self._search_open = False
        self._search_query = ""
        self._search_tree: tuple[tuple[ProcKey, str, tuple[str, ...]], ...] = ()
        self._matches: list[ProcKey] = []
        self._activity_cache: dict[
            str, tuple[tuple[ProcKey, str, tuple[ActivityItem, ...], int, int], Text]
        ] = {}

        self._recording = recording
        self._attach = attach
        if attach is not None:
            self.title = "Locard live"
        self._config_dir = config_dir
        self._speed = speed
        self._initial_freeze = freeze
        self._freeze_changes: dict[int, bool] = {}
        self._freezer: Freezer | None = None
        self._freeze_protect: frozenset[str] = frozenset()
        self._frozen: set[ProcKey] = set()
        self._freeze_notes: deque[tuple[str, bool, ProcKey | None] | None] = deque()
        self._paused = False
        self._timer: Timer | None = None
        self._animation_timer: Timer | None = None
        self._row_animations = RowAnimations(animate, flash_s=APP_FLASH_S, fade_first_only=True)
        self._sized_width: int | None = None
        self._layout: tuple[Size, Size, Size, int, int, int] | None = None
        self._playhead_s = 0.0
        self._wall_time = 0.0
        self._next_snapshot = 0.0
        self._last_render = monotonic()
        self._snapshot_dirty = False
        self._recorded_events: list[AnyEvent] | None = None
        self._finding_times: list[int] | None = None
        self._seeking = False
        self._step_index = 0
        self._event_index = 0
        self._first_ns = 0
        self._next_tick_ns = 0
        self._pipeline: Pipeline
        self._steps: Iterator[tuple[int, AnyEvent | None, list[dict]]]
        self._selected_key: ProcKey | None = None
        self._selection_locked = False
        self._shown_segments: dict[ProcKey, dict[str, float]] = {}
        self._target_segments: dict[ProcKey, dict[str, float]] = {}
        self._traces: dict[ProcKey, deque[tuple[float, bool]]] = {}
        self._alarms: dict[ProcKey, int] = {}
        self._evidence_history: dict[ProcKey, _EvidenceHistory] = {}
        self._event_rates = _EventRates()

        self._live_thread: Thread | None = None
        self._stop_live = Event()
        self._live_state = "connecting…"
        self._live_baseline: tuple[int, int] | None = None
        self._latest_frame: Frame | None = None
        self._pending_payloads: list[tuple[int, dict]] = []
        self._held_traces: dict[ProcKey, deque[tuple[float, bool]]] | None = None
        self._held_evidence: dict[ProcKey, _EvidenceHistory] | None = None
        self._held_event_rates: tuple[float, tuple[float, ...]] | None = None
        self._frame_arrivals: deque[float] = deque()
        self._frames_s = 0
        self._payload_drops: tuple[int, float] | None = None
        self._shown_payload_drops: tuple[int, float] | None = None

    @property
    def selected_key(self) -> ProcKey | None:
        return self._selected_key

    @selected_key.setter
    def selected_key(self, key: ProcKey | None) -> None:
        self._select(key)

    def _select(self, key: ProcKey | None, node: ProcKey | None = None) -> None:
        self._selected_key = key
        self.selected_node = node
        self._selection_locked = key is not None
        if self.is_mounted:
            self._render_views()

    def compose(self) -> ComposeResult:
        live = self._attach is not None
        with Horizontal(id="main"):
            with VerticalScroll(id="agent-column"):
                yield Palette(id="agents")
                if live:
                    yield Static(id="root-drops")
            with VerticalScroll(id="evidence-column"):
                yield Palette(id="evidence")
                yield Palette(id="feed")
        with VerticalScroll(id="inspection"):
            yield Palette(id="details")
            yield Palette(id="why")
        yield _SearchInput(placeholder="Search identities", id="search")
        with Horizontal(id="activity"):
            with Vertical(id="sent"):
                yield Palette("Sent", id="sent-title")
                yield Sent()
            yield Palette(id="sensor")
        yield Palette(id="status")
        keys = [
            "space pause/resume  ↑↓ agent  r reconnect  ? keys  q quit"
            if live
            else "space pause/resume  + faster  - slower  ↑↓ agent  r restart  ? keys  q quit",
            "enter details  w why  esc close  / search  ctrl+n next match",
            "e filter  c collapse  y copy",
        ]
        if not live:
            keys.append("←→ seek  n/p finding  [/] what-if  0 reset  f freeze")
        yield Static(Text("\n".join(keys)), id="keys")

    def on_mount(self) -> None:
        self.set_focus(None)
        self._size_columns(self.size.width)
        self.screen.screen_layout_refresh_signal.subscribe(self, self._layout_changed)
        self._render_views()
        if self._attach is None:
            self._load_recording()
        else:
            self.set_interval(DROP_REFRESH_S, self._refresh_live_indicators)
            self._connect_live(self._attach)

    async def on_unmount(self) -> None:
        thread = self._live_thread
        if thread is None:
            return
        self._stop_live.set()
        # A blocking join could deadlock if the reader is in call_from_thread.
        while thread.is_alive():
            await asyncio.sleep(LIVE_SOCKET_TIMEOUT_S)

    def _connect_live(self, path: Path) -> None:
        self._live_state = "connecting…"
        self._live_baseline = None
        self._event_rates = _EventRates()
        self._frame_arrivals.clear()
        self._live_thread = Thread(target=self._read_live, args=(path,), daemon=True)
        self._live_thread.start()
        self._render_views()

    def _read_live(self, path: Path) -> None:
        dropped = 0
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(LIVE_SOCKET_TIMEOUT_S)
                conn.connect(str(path))
                for line in _live_lines(conn, self._stop_live):
                    if self._stop_live.is_set():
                        return
                    frame = decode_frame(line)
                    dropped = frame.dropped_payloads
                    self.call_from_thread(self._receive_frame, frame)
        except FrameError as exc:
            reason = "bad frame"
            detail = str(exc)
            if detail.startswith("unsupported frame version "):
                reason += ": sensor speaks " + detail.removeprefix("unsupported ")
        except OSError as exc:
            reason = exc.strerror or str(exc)
        else:
            reason = "too slow" if dropped else "sensor stopped"
        if not self._stop_live.is_set():
            self.call_from_thread(self._disconnect_live, reason)

    def _disconnect_live(self, reason: str) -> None:
        self._live_state = f"disconnected: {reason}"
        self._render_views()

    def _receive_frame(self, frame: Frame) -> None:
        if not self.is_running:
            return
        now = monotonic()
        connecting = self._live_baseline is None
        if connecting:
            self._live_baseline = (frame.ts_ns, frame.snapshot.events)
            self._live_state = "live"
        if self._latest_frame is None:
            self._first_ns = frame.ts_ns
        self._latest_frame = frame
        self._frame_arrivals.append(now)
        self._trim_frame_arrivals(now)
        self._update_history(frame.snapshot, frame.ts_ns, trace_tick=True)
        self._pending_payloads.extend((frame.ts_ns, payload) for payload in frame.payloads)
        if frame.dropped_payloads:
            total = self._payload_drops[0] if self._payload_drops is not None else 0
            self._payload_drops = (total + frame.dropped_payloads, now)
        if not self._paused:
            self._show_live_frame()
        elif connecting:
            self._render_views()

    def _show_live_frame(self) -> None:
        frame = self._latest_frame
        if frame is not None:
            self.snapshot = frame.snapshot
            self.snapshot_ns = frame.ts_ns
            self._select_snapshot(frame.snapshot, monotonic())
            roots = f"+{frame.dropped_roots} not shown" if frame.dropped_roots else ""
            self.query_one("#root-drops", Static).update(
                Text(roots, no_wrap=True, overflow="ellipsis")
            )
            self._shown_payload_drops = self._payload_drops

            log = self.query_one("#events", Sent)
            for frame_ns, payload in self._pending_payloads:
                elapsed = (_payload_ns(payload, frame_ns) - self._first_ns) / NS_PER_S
                self._append_payload(log, elapsed, payload)
                if payload.get("action_taken") in ("blocked", "blocked_partial"):
                    # The event schema names the process but carries no PID or ProcKey.
                    log.add_freeze(
                        elapsed, payload["process"], False, live=True,
                        trigger=payload["event_type"],
                        before_detection=not self._is_detected(None, payload["process"]),
                    )
            self._pending_payloads.clear()
        if self._animation_timer is None:
            self._render_views()

    def _refresh_live_indicators(self) -> None:
        if not self.is_running:
            return
        if self._shown_payload_drops is not None:
            self._render_sent_title()
        if not self._paused and self._animation_timer is None:
            self._render_sensor(monotonic())

    def _render_sent_title(self) -> None:
        dropped = 0
        if self._shown_payload_drops is not None:
            total, last_drop = self._shown_payload_drops
            if monotonic() - last_drop < DROP_VISIBLE_S:
                dropped = total
        sent = self.query_one("#sent", Vertical)
        log = self.query_one("#events", Sent)
        story = self._is_story()
        # Leave space for the log's scrollbar so a full story row stays visible.
        width = max(1, sent.size.width - log.styles.scrollbar_size_vertical) if story else 0
        log.set_format(story, width, self.event_filter)
        title = self.query_one("#sent-title", Palette)
        title.update(sent_title_text(title, dropped, self.event_filter))

    def _append_payload(self, log: Sent, elapsed: float, payload: dict) -> None:
        self.payloads.append(payload)
        log.add((elapsed, payload))

    @work
    async def _load_recording(self) -> None:
        # Sorting a recording can take a while. Let quit close the UI during loading.
        assert self._recording is not None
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

    def _prepare_freeze(self) -> None:
        path = self._config_dir / "response.toml" if self._config_dir is not None else None
        config = load_response_config(path)

        def unexpected_signal(pid: int, signum: int) -> None:
            raise AssertionError(f"replay tried to send signal {signum} to {pid}")

        # Target selection leaves this path untouched.
        self._freezer = Freezer(
            config, Path("/tmp/locard-tui/frozen.json"), send_signal=unexpected_signal,
        )
        self._freeze_protect = config.protect

    def _build_pipeline(self) -> Pipeline:
        if self._initial_freeze and self._freezer is None:
            self._prepare_freeze()
        return replaying.replay_pipeline(
            self._config_dir,
            responder=self._simulate_freeze,
            freeze_enabled=lambda: self.freeze_simulated,
        )

    def _simulate_freeze(self, trigger: ProcKey) -> str:
        # Keep a slot for every call so each note follows the matching payload.
        self._freeze_notes.append(None)
        tree = self._pipeline.tree
        assert self._freezer is not None
        target = self._freezer.target(trigger, tree, self._pipeline.enrollment)
        if target is None:
            return "block_failed"
        node = tree.get(target)
        assert node is not None  # The target came from this tree.
        root_key = self._pipeline.enrollment.root_of(trigger)
        if node.identity in self._freeze_protect:
            self._freeze_notes[-1] = (node.identity, True, root_key)
            return "block_refused"
        if target not in self._frozen:
            self._frozen.add(target)
            self._freeze_notes[-1] = (node.identity, False, root_key)
        return "blocked"

    def _is_detected(self, root_key: ProcKey | None, identity: str) -> bool:
        if root_key is not None:
            history = self._evidence_history.get(root_key)
            if history is not None and history.crossed_ns is not None:
                return True
            if self.snapshot is not None:
                for root in self.snapshot.roots:
                    if root.key == root_key and root.total_bits >= root.threshold_bits:
                        return True
        elif self.snapshot is not None:
            for root in self.snapshot.roots:
                if root.identity != identity:
                    continue
                history = self._evidence_history.get(root.key)
                if root.total_bits >= root.threshold_bits or (
                    history is not None and history.crossed_ns is not None
                ):
                    return True
        return any(
            p["event_type"] == "agent_detected" and p.get("process") == identity
            for p in self.payloads
        )

    def action_restart_replay(self) -> None:
        if self._attach is not None:
            if self._live_state.startswith("disconnected:"):
                self._connect_live(self._attach)
            return
        if self._recorded_events is None or not self.is_running or self._seeking:
            return
        self.what_if_bits = None
        self._initial_freeze = self.freeze_simulated
        self._freeze_changes.clear()
        self._freezer = None
        self.collapsed = frozenset()
        if self._reset_replay():
            self._start_replay_timer()
            self._render_views()

    def _reset_replay(self) -> bool:
        recording = self._recorded_events
        assert recording is not None
        try:
            self._pipeline = self._build_pipeline()
        except (OSError, ValueError) as exc:
            self.exit(return_code=2, message=str(exc))
            return False
        if self._timer is not None:
            self._timer.stop()
            self._timer = None
        self.payloads.clear()
        self.query_one("#events", Sent).clear()
        self.replay_clock_ns = self.snapshot_ns = None
        self.snapshot = None
        self._snapshot_dirty = False
        self._selected_key = None
        self.selected_node = None
        self._selection_locked = False
        self._shown_segments.clear()
        self._target_segments.clear()
        self._row_animations.reset()
        self._traces.clear()
        self._alarms.clear()
        self._evidence_history.clear()
        self._event_rates = _EventRates()
        self._frozen.clear()
        self._freeze_notes.clear()
        self.freeze_simulated = self._initial_freeze
        self._event_index = self._step_index = 0
        self._playhead_s = self._next_snapshot = 0.0
        self._first_ns = recording[0].ts_ns if recording else 0
        self._next_tick_ns = self._first_ns + replaying.TICK_INTERVAL_NS
        self.finished = not recording
        self._steps = replaying.iter_replay(recording, self._pipeline)
        return True

    def _start_replay_timer(self) -> None:
        if not self.finished:
            self._wall_time = monotonic()
            self._timer = self.set_interval(POLL_S, self._advance, pause=self._paused)

    def _advance(self) -> None:
        if not self.is_running or self._seeking or self.finished:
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
            if not self._replay_step():
                self.finished = True
                if self._timer is not None:
                    self._timer.stop()
                    self._timer = None
                break
        if self.finished or now >= self._next_snapshot:
            self._take_snapshot()
            if self.finished or self._animation_timer is None:
                self._render_views()
            self._next_snapshot = now + FRAME_S

    def _replay_step(self) -> bool:
        self.freeze_simulated = self._freeze_changes.get(self._step_index, self.freeze_simulated)
        self._freeze_notes.clear()
        step = next(self._steps, None)
        if step is None:
            return False
        self._step_index += 1
        ts_ns, event, payloads = step
        self.replay_clock_ns = ts_ns
        self._snapshot_dirty = True
        if event is None:
            self._next_tick_ns = ts_ns + replaying.TICK_INTERVAL_NS
        else:
            self._event_index += 1
        if payloads:
            log = self.query_one("#events", Sent)
            elapsed = (ts_ns - self._first_ns) / NS_PER_S
            for payload in payloads:
                self._append_payload(log, elapsed, payload)
                if (
                    self._freeze_notes
                    and payload["event_type"] in FREEZE_TRIGGERS
                    and payload.get("action_taken") != "logged"
                ):
                    note = self._freeze_notes.popleft()
                    if note is not None:
                        identity, protected, root_key = note
                        log.add_freeze(
                            elapsed, identity, protected,
                            trigger=payload["event_type"],
                            before_detection=not self._is_detected(root_key, identity),
                        )
        if event is None or payloads:
            # Ticks sample the trace. Payloads can mark a between-tick alarm.
            self._take_snapshot(trace_tick=event is None)
        return True

    def _index_findings(self, recording: list[AnyEvent]) -> list[int]:
        # Simulation changes action_taken, so the unarmed pipeline finds the same timestamps.
        pipeline = replaying.replay_pipeline(self._config_dir)
        return [ts for ts, _, payloads in replaying.iter_replay(recording, pipeline) if payloads]

    @work
    async def _seek(self, target_ns: int, finding: int = 0) -> None:
        recording = self._recorded_events
        clock = self.replay_clock_ns
        if not recording or clock is None or self._seeking:
            return
        self._seeking = True
        if self._timer is not None:
            self._timer.pause()
        try:
            if finding:
                if self._finding_times is None:
                    self._finding_times = await asyncio.to_thread(self._index_findings, recording)
                if finding > 0:
                    target = next((ts for ts in self._finding_times if ts > clock), None)
                else:
                    target = next((ts for ts in reversed(self._finding_times) if ts < clock), None)
                if target is None:
                    return
                target_ns = target
            target_ns = max(self._first_ns, min(recording[-1].ts_ns, target_ns))
            if target_ns == clock and (self.finished or target_ns < recording[-1].ts_ns):
                return

            key = self._selected_key if self._selection_locked else None
            node, collapsed = self.selected_node, self.collapsed
            if not self._reset_replay():
                return
            # iter_replay mutates before yielding. Check the same deadlines used for playback.
            self._playhead_s = (target_ns - self._first_ns) / NS_PER_S
            deadline = monotonic() + SLICE_S
            while (
                target_ns == recording[-1].ts_ns
                or min(recording[self._event_index].ts_ns, self._next_tick_ns) <= target_ns
            ):
                if not self._replay_step():
                    self.finished = True
                    break
                if monotonic() >= deadline:
                    await asyncio.sleep(0)
                    deadline = monotonic() + SLICE_S

            self._take_snapshot()
            self.collapsed = collapsed
            if self.snapshot is not None:
                if any(root.key == key for root in self.snapshot.roots):
                    self._selected_key, self.selected_node = key, node
                    self._selection_locked = True
                self._prune_tree(self.snapshot.roots)
        finally:
            self._seeking = False
            if not self.finished and self.is_running:
                if self._timer is None:
                    self._start_replay_timer()
                elif not self._paused:
                    self._wall_time = monotonic()
                    self._timer.resume()
            self._render_views()

    def _take_snapshot(self, trace_tick: bool = False) -> None:
        if self.replay_clock_ns is None or not self._snapshot_dirty:
            return
        self._snapshot_dirty = False
        self.snapshot_ns = self.replay_clock_ns
        snapshot = self.snapshot = self._pipeline.snapshot(self.snapshot_ns)
        now = monotonic()
        self._select_snapshot(snapshot, now)
        self._update_history(snapshot, self.snapshot_ns, trace_tick)

    def _select_snapshot(self, snapshot: Snapshot, now: float) -> None:
        roots = snapshot.roots
        keys = {root.key for root in roots}
        if self._selected_key not in keys:
            self._selection_locked = False
        if not self._selection_locked:
            current = next((root for root in roots if root.key == self._selected_key), None)
            strongest = max(roots, key=lambda root: root.total_bits, default=None)
            if strongest is None:
                self._selected_key = None
            elif current is None:
                self._selected_key = strongest.key
            else:
                current_crossed = current.total_bits >= current.threshold_bits
                strongest_crossed = strongest.total_bits >= strongest.threshold_bits
                if (
                    (strongest_crossed and not current_crossed)
                    or strongest.total_bits >= current.total_bits + AUTO_SWITCH_HYSTERESIS_BITS
                ):
                    self._selected_key = strongest.key
        self._prune_tree(roots)
        if self._search_open:
            self._update_matches(roots, self._search_query)

        self._row_animations.observe(
            roots, now, self._frozen, selected_key=self._selected_key, defer_unselected=True,
        )
        if self.animate:
            target_segments = {root.key: evidence_segments(root) for root in roots}
            if self._animation_timer is None and target_segments != self._target_segments:
                # The time spent idle predates this target.
                self._last_render = now
            self._target_segments = target_segments
            self._shown_segments = {
                key: bits for key, bits in self._shown_segments.items() if key in keys
            }

    def _prune_tree(self, roots: tuple[RootSnapshot, ...]) -> None:
        if self.collapsed:
            self.collapsed = self.collapsed.intersection(
                node.key for root in roots for node in root.nodes
            )
        if self.selected_node is not None and not any(
            root.key == self._selected_key and any(node.key == self.selected_node for node in root.nodes)
            for root in roots
        ):
            self.selected_node = None

    def _update_history(self, snapshot: Snapshot, ts_ns: int, trace_tick: bool) -> None:
        self._event_rates.add(ts_ns, snapshot.events)
        keys = {root.key for root in snapshot.roots}
        self._traces = {key: trace for key, trace in self._traces.items() if key in keys}
        self._alarms = {key: alarm for key, alarm in self._alarms.items() if key in keys}
        self._evidence_history = {
            key: history for key, history in self._evidence_history.items() if key in keys
        }
        for root in snapshot.roots:
            history = self._evidence_history.get(root.key)
            if history is None:
                history = self._evidence_history[root.key] = _EvidenceHistory()
            history.totals.append(root.total_bits)
            if history.crossed_ns is None and root.total_bits >= root.threshold_bits:
                history.crossed_ns = ts_ns
            if self._attach is None:
                history.replay_points.append((ts_ns, root.total_bits))
                if (
                    self.what_if_bits is not None and history.would_detect_ns is None
                    and root.total_bits >= self.what_if_bits
                ):
                    history.would_detect_ns = ts_ns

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
                if self._attach is not None:
                    # The alarm represents this live frame's one trace point.
                    continue
            if trace_tick:
                trace.append((loop.s, False))

    def _is_story(self, columns: int | None = None) -> bool:
        width = self.size.width if columns is None else columns
        return width > LEGACY_MAX_COLUMNS

    def _sensor_in_footer(self, columns: int | None = None) -> bool:
        width = self.size.width if columns is None else columns
        return LEGACY_MAX_COLUMNS < width < LARGE_FROM_COLUMNS

    def _size_columns(self, columns: int) -> None:
        if columns <= 0 or columns == self._sized_width:
            return
        self._sized_width = columns
        self.query_one("#agent-column", VerticalScroll).styles.width = tree_width(columns)
        sensor = self.query_one("#sensor", Palette)
        sensor.display = not self._sensor_in_footer(columns)
        sensor.styles.width = sensor_width(columns)
        sensor.set_class(columns >= LARGE_FROM_COLUMNS, "expanded")

    def on_resize(self, event: events.Resize) -> None:
        if self.is_mounted:
            self._size_columns(event.size.width)

    def _layout_changed(self, screen: Screen) -> None:
        # Textual applies the new widget sizes in a separate layout pass.
        self._size_columns(screen.size.width)
        layout = (
            screen.size,
            self.query_one("#agent-column", VerticalScroll).size,
            self.query_one("#evidence-column", VerticalScroll).size,
            self.query_one("#evidence", Palette).size.width,
            self.query_one("#sent", Vertical).size.width,
            self.query_one("#sensor", Palette).size.width,
        )
        if layout != self._layout:
            self._layout = layout
            self._render_views()

    def _render_views(self) -> None:
        # A queued redraw can run while Textual is removing the widgets.
        if not self.is_running or self._seeking:
            return
        now = monotonic()
        dt_s = now - self._last_render
        self._last_render = now
        roots = self.snapshot.roots if self.snapshot is not None else ()
        key = self._selected_key
        shown_segments = None
        for root_key, target in self._target_segments.items():
            shown = self._shown_segments.get(root_key, {})
            if shown != target:
                shown = self._shown_segments[root_key] = ease_segments(shown, target, dt_s)
            if root_key == key and shown != target:
                shown_segments = shown

        story = self._is_story()
        selected = next((root for root in roots if root.key == key), None)
        self._row_animations.mark_selected(selected, now)
        agents = self.query_one("#agents", Palette)
        evidence = self.query_one("#evidence", Palette)
        # L6b measures the evidence pane after the meter and its two spacer rows.
        pane_rows = self.query_one("#evidence-column", VerticalScroll).size.height - 4
        column = self.query_one("#agent-column", VerticalScroll)
        height = column.size.height - int(self._attach is not None)  # Live docks its drop row.
        agents.update(agents_text(
            agents, roots, key, self._frozen, height=height, anim=self._row_animations, now_s=now,
            collapse_siblings=story, demote_unselected=story,
            collapsed=self.collapsed, selected_node=self.selected_node, row_keys=self._agent_rows,
        ))
        traces = self._held_traces if self._held_traces is not None else self._traces
        totals = self._held_evidence if self._held_evidence is not None else self._evidence_history
        history = traces.get(key, ()) if key is not None else ()
        evidence_history = totals.get(key) if key is not None else None
        flash = self._row_animations.flash(key, now) if key is not None else "none"
        flash_intensity = self._row_animations.flash_intensity(key, now) if key is not None else 0.0
        evidence_fade = self._row_animations.fade(key, now) if key is not None else 1.0
        detector_fades = (
            self._row_animations.detector_fades(key, now) if key is not None else None
        )
        what_if = selected is not None and self.what_if_bits is not None
        meter_root = replace(selected, threshold_bits=self.what_if_bits) if what_if else selected
        if self._held_event_rates is None:
            events_s, event_rates = self._event_rates.rate, self._event_rates.history
        else:
            events_s, event_rates = self._held_event_rates
        events_count = self.snapshot.events if self.snapshot is not None else 0
        raw_totals = evidence_history.totals if evidence_history is not None else ()
        if self.animate and shown_segments is not None and raw_totals and not what_if:
            display_totals: tuple[float, ...] | deque[float] = (
                *list(raw_totals)[:-1],
                math.fsum(shown_segments.values()),
            )
        else:
            display_totals = raw_totals
        evidence_view = evidence_text(
            evidence, meter_root, history, self._first_ns,
            shown_segments=shown_segments, scroll=1.0,
            flash="none" if what_if else flash,
            flash_intensity=0.0 if what_if else flash_intensity,
            evidence_fade=evidence_fade,
            detector_fades=detector_fades,
            totals=display_totals,
            crossed_ns=evidence_history.crossed_ns if evidence_history is not None and not what_if else None,
            snapshot_ns=self.snapshot_ns, pane_rows=pane_rows,
            story=story, terminal_rows=self.size.height,
            events=events_count, events_s=events_s, event_rates=event_rates,
        )
        if what_if:
            evidence_view.append("\nwhat-if", evidence.get_component_rich_style("signal"))
            if evidence_history is not None and evidence_history.would_detect_ns is not None:
                elapsed = (evidence_history.would_detect_ns - self._first_ns) / NS_PER_S
                evidence_view.append(f"\nwould detect at {elapsed:+.1f} s")
        evidence.update(evidence_view)
        self._render_panels(selected, evidence.size.width, story)
        self._render_sensor(now)

        # Keep drawing while the replay timer is paused or has stopped.
        if self.animate and (shown_segments is not None or self._row_animations.active(now)):
            if self._animation_timer is None:
                self._animation_timer = self.set_interval(ANIM_FRAME_S, self._render_views)
        elif self._animation_timer is not None:
            self._animation_timer.stop()
            self._animation_timer = None

        self._render_sent_title()
        include_roots = self._sensor_in_footer()
        if self._attach is not None:
            left = self._live_status(include_roots=include_roots)
        else:
            left = self._replay_status(include_roots=include_roots)
        if self.last_message is not None:
            left = f"{self.last_message}  {left}"
        left = views.display_safe(left)
        width = self.size.width - 2
        right = "? keys  q quit"
        pause = "space resume  " if self._paused else "space pause  "
        if not self.finished and len(left) + len(pause) + len(right) + 2 <= width:
            right = pause + right
        status = Text(left, no_wrap=True, overflow="ellipsis")
        status.truncate(max(0, width - len(right) - 2))
        status.append(" " * max(2, width - status.cell_len - len(right)) + right)
        self.query_one("#status", Palette).update(status)

    def _activity_text(self, widget: Palette, root: RootSnapshot, width: int) -> Text:
        assert widget.id is not None
        cache_key = (root.key, root.identity, root.activity, self._first_ns, width)
        cached = self._activity_cache.get(widget.id)
        if cached is not None and cached[0] == cache_key:
            return cached[1]
        text = Text(f"Activity ({views.display_safe(root.identity)})", no_wrap=True, overflow="ellipsis")
        text.truncate(width)
        signal = widget.get_component_rich_style("signal")
        for item in sorted(root.activity, key=lambda item: item.ts_ns):
            text.append("\n")
            text.append(views.feed_row(item, self._first_ns, width, signal))
        self._activity_cache[widget.id] = (cache_key, text)
        return text

    def _render_panels(self, root: RootSnapshot | None, width: int, story: bool) -> None:
        feed = self.query_one("#feed", Palette)
        feed.display = story and root is not None
        if feed.display and root is not None and width > 0:
            feed.update(self._activity_text(feed, root, width))
        if self._open_pane is not None:
            pane = self.query_one(f"#{self._open_pane}", Palette)
            why = self._open_pane == "why"
            text = views.breakdown_text(root, why=why, node=self.selected_node, frozen=self._frozen)
            if not why and root is not None and root.activity:
                # The inspection panel reserves one cell for its scrollbar.
                width = self.query_one("#inspection", VerticalScroll).size.width or self.size.width - 2
                text.append("\n\n")
                text.append(self._activity_text(pane, root, max(1, width - 1)))
            pane.update(text)

    def _trim_frame_arrivals(self, now: float) -> None:
        while self._frame_arrivals and self._frame_arrivals[0] <= now - 1.0:
            self._frame_arrivals.popleft()

    def _render_sensor(self, now: float) -> None:
        if self._sensor_in_footer():
            return
        if self._held_event_rates is None:
            events_s, history = self._event_rates.rate, self._event_rates.history
        else:
            events_s, history = self._held_event_rates
        frames_s = None
        if self._attach is not None:
            if not self._paused:
                self._trim_frame_arrivals(now)
                self._frames_s = len(self._frame_arrivals)
            frames_s = self._frames_s
        dropped = self._shown_payload_drops[0] if self._shown_payload_drops is not None else 0
        sensor = self.query_one("#sensor", Palette)
        sensor.update(sensor_text(
            sensor, self.snapshot, events_s, history,
            speed=self._speed, frames_s=frames_s, dropped=dropped, scroll=1.0,
        ))

    def _roots_status(self) -> str:
        enrolled = self.snapshot.enrolled_roots if self.snapshot is not None else 0
        live = self.snapshot.live_roots if self.snapshot is not None else 0
        noun = "root" if enrolled == 1 else "roots"
        return f"{enrolled} {noun}" if live == enrolled else f"{enrolled} {noun} ({live} live)"

    def _live_status(self, *, include_roots: bool = False) -> str:
        if self._live_state != "live":
            return self._live_state
        if self._paused:
            return "paused (live)"
        assert self._attach is not None and self._live_baseline is not None
        assert self.snapshot is not None and self.snapshot_ns is not None
        start_ns, start_events = self._live_baseline
        elapsed = (self.snapshot_ns - start_ns) / NS_PER_S
        count = max(0, self.snapshot.events - start_events)
        rate = count / elapsed if elapsed > 0 else 0
        if include_roots:
            return f"live  {rate:.0f} events/s  {self._roots_status()}  {self._attach.name}"
        return f"live  {rate:.0f} events/s  {self._attach.name}"

    def _replay_status(self, *, include_roots: bool = False) -> str:
        elapsed = 0.0
        if self.replay_clock_ns is not None:
            elapsed = (self.replay_clock_ns - self._first_ns) / NS_PER_S
        speed = f"×{self._speed:g}" if self._speed is not None else "max speed"
        count = self.snapshot.events if self.snapshot is not None else 0
        rate = count / elapsed if elapsed > 0 else 0
        state = "replay finished" if self.finished else "paused" if self._paused else "running"
        if include_roots:
            left = f"{elapsed:.1f} s  {speed}  {rate:.0f} events/s  {self._roots_status()}  {state}"
        else:
            left = f"{elapsed:.1f} s  {speed}  {rate:.0f} events/s  {state}"
        if self._recorded_events is None:
            assert self._recording is not None
            left = f"loading {self._recording.name}…"
        if self.freeze_simulated:
            left += "  freeze on (simulated)"
        return left

    def action_toggle_keys(self) -> None:
        keys = self.query_one("#keys", Static)
        keys.display = not keys.display

    async def on_event(self, event: events.Event) -> None:
        if isinstance(event, events.Key) and not event.is_forwarded:
            if self.last_message is not None:
                self.last_message = None
                self._render_views()
            if self._search_open:
                self.set_focus(self.query_one("#search", Input))
        await super().on_event(event)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if self._search_open:
            return action in ("close_pane", "next_match")
        if action == "next_match":
            return False
        if self._seeking:
            return action == "quit"
        return super().check_action(action, parameters)

    def on_click(self, event: events.Click) -> None:
        if self._search_open or self._seeking or event.button != 1:
            return
        offset = event.get_content_offset(self.query_one("#agents", Palette))
        if offset is not None and offset.y in self._agent_rows:
            self._select(*self._agent_rows[offset.y])

    def action_open_pane(self, name: str) -> None:
        self._open_pane = name
        self.query_one("#inspection", VerticalScroll).display = True
        self.query_one("#details", Palette).display = name == "details"
        self.query_one("#why", Palette).display = name == "why"
        self.query_one("#inspection", VerticalScroll).scroll_home(animate=False)
        self._render_views()

    def action_close_pane(self) -> None:
        if self._search_open:
            self._search_open = False
            self.query_one("#search", Input).display = False
            self.set_focus(None)
        elif self._open_pane is not None:
            self.query_one(f"#{self._open_pane}", Palette).display = False
            self.query_one("#inspection", VerticalScroll).display = False
            self._open_pane = None
        elif self.query_one("#keys", Static).display:
            self.action_toggle_keys()

    def action_open_search(self) -> None:
        search = self.query_one("#search", Input)
        self._search_open = True
        self._search_query = ""
        self._matches.clear()
        search.value = ""
        search.display = True
        search.focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.action_close_pane()

    def on_input_changed(self, event: Input.Changed) -> None:
        if self._search_open:
            roots = self.snapshot.roots if self.snapshot is not None else ()
            self._update_matches(roots, event.input.value)
            self._render_views()

    def _update_matches(self, roots: tuple[RootSnapshot, ...], query: str) -> None:
        changed = query != self._search_query
        self._search_query = query
        if not query:
            self._matches.clear()
            return
        tree = tuple(
            (root.key, root.identity, tuple(node.identity for node in root.nodes))
            for root in roots
        )
        if not changed and tree == self._search_tree:
            return
        self._search_tree = tree
        self._matches = views.search_matches(roots, query)
        if not self._matches:
            self.last_message = "no match"
        elif changed or self._selected_key not in self._matches:
            self._selected_key = self._matches[0]
            self.selected_node = None
            self._selection_locked = True
            self.last_message = None

    def action_next_match(self) -> None:
        if self._matches:
            index = self._matches.index(self._selected_key) if self._selected_key in self._matches else -1
            self.selected_key = self._matches[(index + 1) % len(self._matches)]

    def action_collapse_node(self) -> None:
        if self.selected_node is not None:
            self.collapsed = self.collapsed ^ {self.selected_node}
            self._render_views()

    def action_cycle_filter(self) -> None:
        filters = views.EVENT_FILTERS
        self.event_filter = filters[(filters.index(self.event_filter) + 1) % len(filters)]
        self._render_sent_title()

    def action_copy_payload(self) -> None:
        payload = next((
            payload for payload in reversed(self.payloads)
            if self.event_filter in ("all", payload["event_type"])
        ), None)
        if payload is None:
            self.last_message = "nothing to copy"
        else:
            try:
                self.copy_to_clipboard(json.dumps(payload, ensure_ascii=True))
            except Exception:
                self.last_message = "copy not supported"
            else:
                self.last_message = "copied"
        self._render_views()

    def action_seek_time(self, direction: int) -> None:
        if self.replay_clock_ns is not None:
            self._seek(self.replay_clock_ns + direction * SEEK_NS)

    def action_seek_finding(self, direction: int) -> None:
        if self.replay_clock_ns is not None:
            self._seek(self.replay_clock_ns, finding=direction)

    def action_what_if(self, direction: int) -> None:
        if self._attach is not None or self.snapshot is None or not self.snapshot.roots:
            return
        selected = next((root for root in self.snapshot.roots if root.key == self._selected_key), None)
        configured = (selected or self.snapshot.roots[0]).threshold_bits
        threshold = self.what_if_bits if self.what_if_bits is not None else configured
        threshold = max(WHAT_IF_STEP, threshold + direction * WHAT_IF_STEP)
        self.what_if_bits = threshold if direction and not math.isclose(threshold, configured) else None
        if self.replay_clock_ns is not None:
            for history in self._evidence_history.values():
                history.would_detect_ns = (
                    views.would_detect_at(history.replay_points, threshold, self.replay_clock_ns)
                    if self.what_if_bits is not None else None
                )
        self._render_views()

    def action_toggle_freeze(self) -> None:
        if self._attach is not None:
            return
        if not self.freeze_simulated and self._freezer is None:
            try:
                self._prepare_freeze()
            except (OSError, ValueError):
                self.last_message = "could not load freeze configuration"
                self._render_views()
                return
        self.freeze_simulated = not self.freeze_simulated
        # A toggle applies from the next replay item, even if it shares a timestamp.
        self._freeze_changes = {i: state for i, state in self._freeze_changes.items() if i < self._step_index}
        self._freeze_changes[self._step_index] = self.freeze_simulated
        self._render_views()

    def action_pause_replay(self) -> None:
        if self.finished:
            return
        self._paused = not self._paused
        if self._attach is not None:
            if self._paused:
                # The reader keeps adding points while the display holds this history.
                self._held_traces = {key: trace.copy() for key, trace in self._traces.items()}
                self._held_evidence = {
                    key: replace(history, totals=history.totals.copy())
                    for key, history in self._evidence_history.items()
                }
                self._held_event_rates = (
                    self._event_rates.rate, tuple(self._event_rates.history),
                )
                self._render_views()
            else:
                self._held_traces = None
                self._held_evidence = None
                self._held_event_rates = None
                self._show_live_frame()
            return
        if self._timer is not None:
            if self._paused:
                self._timer.pause()
                self._take_snapshot()
            else:
                self._wall_time = monotonic()
                self._timer.resume()
        self._render_views()

    def action_change_speed(self, factor: float) -> None:
        if self._attach is None and self._speed is not None and not self.finished:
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
        target_key = keys[row]
        self.selected_key = target_key
        column = self.query_one("#agent-column", VerticalScroll)
        first_y = next(
            (y for y, (rk, nk) in self._agent_rows.items() if rk == target_key and nk is None),
            row,
        )
        last_y = max((y for y, (rk, _) in self._agent_rows.items() if rk == target_key), default=first_y)
        view_h = column.size.height
        scroll_y = column.scroll_offset.y
        if first_y < scroll_y:
            column.scroll_to(y=first_y, animate=False)
        elif view_h > 0 and last_y >= scroll_y + view_h:
            column.scroll_to(y=min(first_y, last_y - view_h + 2), animate=False)
