"""Share one terminal display for replay and live frames while keeping socket I/O off the UI thread."""

from __future__ import annotations

import asyncio
import math
import socket
from collections import Counter, deque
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
from textual.widgets import Static
from rich.text import Text

from locard import replaying
from locard.events import AnyEvent, ProcKey
from locard.pipeline import FREEZE_TRIGGERS, Pipeline
from locard.reader import replay
from locard.report import EPOCH, NS_PER_MILLISECOND
from locard.response import Freezer, load_response_config
from locard.snapshot import Snapshot
from locard.sources import NS_PER_S
from locard.tui.views import (
    APP_FLASH_S, LARGE_FROM_COLUMNS, LEGACY_MAX_COLUMNS, TRACE_MAX_POINTS,
    Palette, RowAnimations, Sent, agents_text, ease_segments, evidence_segments,
    evidence_text, sensor_text, sensor_width, sent_is_table, sent_title_text, tree_width,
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


@dataclass
class _EvidenceHistory:
    totals: deque[float] = field(default_factory=lambda: deque(maxlen=TRACE_MAX_POINTS))
    crossed_ns: int | None = None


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
        self._finding_counts: Counter[str] = Counter()
        self.finished = False
        self.animate = animate

        self._recording = recording
        self._attach = attach
        if attach is not None:
            self.title = "Locard live"
        self._config_dir = config_dir
        self._speed = speed
        self._freeze = freeze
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
        self._attached_at: float | None = None
        self._live_baseline: tuple[int, int] | None = None
        self._latest_frame: Frame | None = None
        self._pending_payloads: list[tuple[int, dict]] = []
        self._held_traces: dict[ProcKey, deque[tuple[float, bool]]] | None = None
        self._held_evidence: dict[ProcKey, _EvidenceHistory] | None = None
        self._held_event_rates: tuple[float, tuple[float, ...], float] | None = None
        self._frame_arrivals: deque[float] = deque()
        self._frames_s = 0
        self._payload_drops: tuple[int, float] | None = None
        self._shown_payload_drops: tuple[int, float] | None = None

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
        live = self._attach is not None
        with Horizontal(id="main"):
            with VerticalScroll(id="agent-column"):
                yield Palette(id="agents")
                if live:
                    yield Static(id="root-drops")
            with VerticalScroll(id="evidence-column"):
                yield Palette(id="evidence")
        with Horizontal(id="activity"):
            with Vertical(id="sent"):
                yield Palette("Sent", id="sent-title")
                yield Sent()
            yield Palette(id="sensor")
        yield Palette(id="status")
        keys = (
            "space pause/resume  ↑↓ agent  r reconnect  ? keys  q quit"
            if live
            else "space pause/resume  + faster  - slower  ↑↓ agent  r restart  ? keys  q quit"
        )
        yield Static(Text(keys, no_wrap=True), id="keys")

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
        self._attached_at = None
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
            self._attached_at = now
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
        mode = self._layout_mode()
        if mode == "story":
            sent_mode = "story"
            width = max(1, sent.size.width - log.styles.scrollbar_size_vertical)
            header_width = 0
        elif mode == "wide" and sent_is_table(sent.size.width):
            sent_mode = "table"
            # Leave space for the log's scrollbar so a full table row stays visible.
            width = max(1, sent.size.width - log.styles.scrollbar_size_vertical)
            header_width = width
        else:
            sent_mode = "legacy"
            width = 0
            header_width = 0
        sent.set_class(sent_mode == "table", "table")
        log.set_format(sent_mode, width)
        title = self.query_one("#sent-title", Palette)
        title.update(sent_title_text(title, dropped, header_width))

    def _append_payload(self, log: Sent, elapsed: float, payload: dict) -> None:
        self.payloads.append(payload)
        self._finding_counts[payload["event_type"]] += 1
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

    def _simulate_freeze(self, trigger: ProcKey, freezer: Freezer, protect: frozenset[str]) -> str:
        # Keep a slot for every call so each note follows the matching payload.
        self._freeze_notes.append(None)
        tree = self._pipeline.tree
        target = freezer.target(trigger, tree, self._pipeline.enrollment)
        if target is None:
            return "block_failed"
        node = tree.get(target)
        assert node is not None  # The target came from this tree.
        root_key = self._pipeline.enrollment.root_of(trigger)
        if node.identity in protect:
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
        self._finding_counts.clear()
        self.query_one("#events", Sent).clear()
        self.replay_clock_ns = self.snapshot_ns = None
        self.snapshot = None
        self._snapshot_dirty = False
        self._selected_key = None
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
                log = self.query_one("#events", Sent)
                elapsed = (ts_ns - self._first_ns) / NS_PER_S
                for payload in payloads:
                    self._append_payload(log, elapsed, payload)
                    if self._freeze_notes and payload["event_type"] in FREEZE_TRIGGERS:
                        note = self._freeze_notes.popleft()
                        if note is not None:
                            identity, protected, root_key = note
                            log.add_freeze(
                                elapsed, identity, protected,
                                trigger=payload["event_type"],
                                before_detection=not self._is_detected(root_key, identity),
                            )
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
            strongest = max(roots, key=lambda root: root.total_bits, default=None)
            self._selected_key = strongest.key if strongest is not None else None

        self._row_animations.observe(roots, now, self._frozen)
        if self.animate:
            target_segments = {root.key: evidence_segments(root) for root in roots}
            if self._animation_timer is None and target_segments != self._target_segments:
                # The time spent idle predates this target.
                self._last_render = now
            self._target_segments = target_segments
            self._shown_segments = {
                key: bits for key, bits in self._shown_segments.items() if key in keys
            }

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

            loop = root.loop
            if loop is None:
                continue
            trace = self._traces.setdefault(
                root.key, deque(maxlen=max(TRACE_MAX_POINTS, TRACE_POINTS))
            )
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

    def _layout_mode(self, columns: int | None = None) -> str:
        width = self.size.width if columns is None else columns
        if width <= LEGACY_MAX_COLUMNS:
            return "legacy"
        if width < LARGE_FROM_COLUMNS:
            return "story"
        return "wide"

    def _size_columns(self, columns: int) -> None:
        if columns <= 0 or columns == self._sized_width:
            return
        self._sized_width = columns
        mode = self._layout_mode(columns)
        self.query_one("#agent-column", VerticalScroll).styles.width = tree_width(columns)
        sensor = self.query_one("#sensor", Palette)
        sensor.display = mode != "story"
        sensor.styles.width = sensor_width(columns)
        sensor.set_class(mode == "wide", "expanded")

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
        if not self.is_running:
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

        mode = self._layout_mode()
        selected = next((root for root in roots if root.key == key), None)
        agents = self.query_one("#agents", Palette)
        evidence = self.query_one("#evidence", Palette)
        # L6b measures the evidence pane after the meter and its two spacer rows.
        pane_rows = self.query_one("#evidence-column", VerticalScroll).size.height - 4
        column = self.query_one("#agent-column", VerticalScroll)
        height = column.size.height - int(self._attach is not None)  # Live docks its drop row.
        agents.update(agents_text(
            agents, roots, key, self._frozen, height=height, anim=self._row_animations, now_s=now,
            collapse_siblings=mode != "legacy", demote_unselected=mode != "legacy",
        ))
        traces = self._held_traces if self._held_traces is not None else self._traces
        totals = self._held_evidence if self._held_evidence is not None else self._evidence_history
        history = traces.get(key, ()) if key is not None else ()
        evidence_history = totals.get(key) if key is not None else None
        flash = self._row_animations.flash(key, now) if key is not None else "none"
        evidence.update(
            evidence_text(
                evidence, selected, history, self._first_ns,
                shown_segments=shown_segments, scroll=1.0, flash=flash,
                totals=evidence_history.totals if evidence_history is not None else (),
                crossed_ns=evidence_history.crossed_ns if evidence_history is not None else None,
                snapshot_ns=self.snapshot_ns, pane_rows=pane_rows,
                layout_mode=mode, terminal_rows=self.size.height,
            )
        )
        self._render_sensor(now)

        # Keep drawing while the replay timer is paused or has stopped.
        if self.animate and (shown_segments is not None or self._row_animations.active(now)):
            if self._animation_timer is None:
                self._animation_timer = self.set_interval(ANIM_FRAME_S, self._render_views)
        elif self._animation_timer is not None:
            self._animation_timer.stop()
            self._animation_timer = None

        self._render_sent_title()
        include_roots = mode == "story"
        if self._attach is not None:
            left = self._live_status(include_roots=include_roots)
        else:
            left = self._replay_status(include_roots=include_roots)
        width = self.size.width - 2
        right = "? keys  q quit"
        pause = "space resume  " if self._paused else "space pause  "
        if not self.finished and len(left) + len(pause) + len(right) + 2 <= width:
            right = pause + right
        gap = max(2, width - len(left) - len(right))
        self.query_one("#status", Palette).update(Text(left + " " * gap + right, no_wrap=True))

    def _trim_frame_arrivals(self, now: float) -> None:
        while self._frame_arrivals and self._frame_arrivals[0] <= now - 1.0:
            self._frame_arrivals.popleft()

    def _render_sensor(self, now: float) -> None:
        if self._layout_mode() == "story":
            return
        uptime_now = now
        if self._held_event_rates is None:
            events_s, history = self._event_rates.rate, self._event_rates.history
        else:
            events_s, history, uptime_now = self._held_event_rates
        frames_s = None
        if self._attach is not None:
            if not self._paused:
                self._trim_frame_arrivals(now)
                self._frames_s = len(self._frame_arrivals)
            frames_s = self._frames_s
        dropped = self._shown_payload_drops[0] if self._shown_payload_drops is not None else 0
        sensor = self.query_one("#sensor", Palette)
        expanded = sensor.has_class("expanded")
        uptime = None
        if expanded:
            if self._attach is None:
                replay_ns = self.replay_clock_ns if self.replay_clock_ns is not None else self._first_ns
                uptime = (replay_ns - self._first_ns) / NS_PER_S
            else:
                uptime = max(0.0, uptime_now - self._attached_at) if self._attached_at is not None else 0.0
        sensor.update(sensor_text(
            sensor, self.snapshot, events_s, history,
            speed=self._speed, frames_s=frames_s, dropped=dropped, scroll=1.0,
            payload_count=len(self.payloads) if expanded else None,
            finding_counts=self._finding_counts if expanded else None,
            uptime_s=uptime, full_width_rate=expanded,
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
        if self._freeze:
            left += "  freeze on (simulated)"
        return left

    def action_toggle_keys(self) -> None:
        keys = self.query_one("#keys", Static)
        keys.display = not keys.display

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
                    self._event_rates.rate, tuple(self._event_rates.history), monotonic(),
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
        self.selected_key = keys[row]
        column = self.query_one("#agent-column", VerticalScroll)
        column.scroll_to(y=max(0, row - column.size.height + 1), animate=False)
