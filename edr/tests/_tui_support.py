"""Shared TUI test helpers, fixtures, and snapshot builders."""

from __future__ import annotations

import asyncio
import json
import queue
import re
import socket
import tempfile
import threading
import time
import atexit
import functools
import shutil
import tempfile
from pathlib import Path

import pytest

from locard.detectors.agent_loop import LoopState
from locard.events import ProcKey
from locard.reader import replay
from locard.replaying import iter_replay, replay_pipeline
from locard.report import Evidence
from locard.snapshot import ActivityItem, NodeSnapshot, RootSnapshot, Snapshot
from locard.tui_frame import encode_frame
from tests._support import EDR_ROOT, GIF_SAMPLE

SIZE = (100, 30)  # the GIF size: what is cut off here is cut off in the README
STORY = (120, 32)
WIDE = (200, 55)
OVER_TIME_ROWS = {STORY: 3, WIDE: 4}

TIMEOUT_S = 40.0
SCENARIO_TIMEOUT_S = 60.0
WAIT_S = 10.0

T0 = 1_794_999_099_033_048_604
NS = 1_000_000_000
FROZEN = 1e-6  # replay speed that leaves the clock where the last key put it

SPARK = "▁▂▃▄▅▆▇█"
SPARK_ROW = re.compile(rf"^Evidence\s+([{SPARK}]+)", re.MULTILINE)
RAW_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\ud800-\udfff]")  # "\n" separates rows
GOLDEN = EDR_ROOT / "tests" / "golden" / "tui_claude_sample_100x30.txt"


# ---------------------------------------------------------------- app & view helpers


def _app_class():
    """The app class, or skip when Textual (or the implementation's Textual import) is missing."""
    pytest.importorskip("textual")
    from locard.tui.app import LocardApp

    return LocardApp


def _live_app(path: Path, **kwargs):
    return _app_class()(attach=path, **kwargs)


def _views():
    pytest.importorskip("textual")
    from locard.tui import views

    return views


def _cell_len(text: str) -> int:
    pytest.importorskip("textual")
    from rich.cells import cell_len

    return cell_len(text)


def _widget_text(widget) -> str:
    """The text a widget currently renders (what a user sees), without styling."""
    from textual.geometry import Region

    size = widget.size
    if not size.width or not size.height:
        return ""
    strips = widget.render_lines(Region(0, 0, size.width, size.height))
    return "\n".join(strip.text.rstrip() for strip in strips)


def _view(app, selector: str) -> str:
    return _widget_text(app.query_one(selector))


def _screen_text(app) -> str:
    """Everything every widget on screen renders."""
    parts = [_widget_text(app.screen)]
    parts += [_widget_text(w) for w in app.screen.walk_children()]
    return "\n".join(parts)


def _shown(app, selector: str) -> bool:
    return any(w.display and w.region.width > 0 and w.region.height > 0 for w in app.query(selector))


def _meter_line(text: str) -> str:
    return next(ln for ln in text.splitlines() if "│" in ln or "┿" in ln)


def _agents_row(app, needle: str) -> int:
    return next(i for i, line in enumerate(_view(app, "#agents").splitlines()) if needle in line)


# ---------------------------------------------------------------- async & polling helpers


async def _wait_until(
    pilot,
    predicate,
    what: str,
    timeout_s: float = TIMEOUT_S,
    *,
    step: float = 0.02,
) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_s
    while not predicate():
        if loop.time() > deadline:
            raise AssertionError(f"timed out waiting for: {what}")
        await pilot.pause(step)


async def _wait_for(
    pilot,
    predicate,
    what: str = "rendered state",
    timeout_s: float = WAIT_S,
    *,
    step: float = 0.05,
) -> None:
    """Poll until ``predicate()`` holds, yielding ``step`` s between checks."""
    await _wait_until(pilot, predicate, what, timeout_s=timeout_s, step=step)


def _run(coro_fn, *, timeout: float | None = None) -> None:
    if timeout is None:
        asyncio.run(coro_fn())
    else:
        asyncio.run(asyncio.wait_for(coro_fn(), timeout))


def _run_live(coro_fn, *, timeout: float = SCENARIO_TIMEOUT_S) -> None:
    _run(coro_fn, timeout=timeout)


# ---------------------------------------------------------------- fake sensor & CLI doubles


class FakeSensor:
    """A Unix socket server in a thread that sends queued bytes to its newest client."""

    _CLOSE = object()

    def __init__(self, path: Path) -> None:
        self.path = path
        if path.exists():
            path.unlink()
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(str(path))
        self._listener.listen(4)
        self._listener.settimeout(0.02)
        self.connections = 0
        self._out: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._conn: socket.socket | None = None
        self._thread = threading.Thread(target=self._serve, name="fake-sensor", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except (TimeoutError, socket.timeout):
                pass
            except OSError:
                return
            else:
                self._drop_conn()
                conn.settimeout(2.0)
                self._conn = conn
                self.connections += 1
            if self._conn is None:
                time.sleep(0.01)
                continue
            try:
                item = self._out.get(timeout=0.02)
            except queue.Empty:
                continue
            if item is self._CLOSE:
                self._drop_conn()
                continue
            try:
                self._conn.sendall(item)
            except OSError:
                self._drop_conn()

    def _drop_conn(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None

    def send(self, line: bytes) -> None:
        self._out.put(line)

    def close_connection(self) -> None:
        """End of stream for the current client; the listener keeps running."""
        self._out.put(self._CLOSE)

    def shutdown(self) -> None:
        self._stop.set()
        self._thread.join(timeout=3.0)
        self._drop_conn()
        try:
            self._listener.close()
        except OSError:
            pass
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass


class Sensors:
    """Makes sensors on short paths (AF_UNIX allows 107 bytes) and stops them all in teardown."""

    def __init__(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="locard-l3-", dir="/tmp"))
        self.path = self.dir / "sensor.sock"
        self._made: list[FakeSensor] = []

    def start(self) -> FakeSensor:
        sensor = FakeSensor(self.path)
        self._made.append(sensor)
        return sensor

    def cleanup(self) -> None:
        for sensor in self._made:
            sensor.shutdown()
        for leftover in self.dir.iterdir():
            leftover.unlink()
        self.dir.rmdir()


@pytest.fixture
def sensors():
    made = Sensors()
    try:
        yield made
    finally:
        made.cleanup()


class _FakeApp:
    created: list[tuple[tuple, dict]] = []

    def __init__(self, *args, **kwargs) -> None:
        type(self).created.append((args, kwargs))
        self.return_code = None

    def run(self) -> None:
        return None


def _main_code(argv: list[str], monkeypatch) -> int:
    pytest.importorskip("textual")
    import locard.tui.app as tui_app
    from locard.__main__ import main

    _FakeApp.created = []
    monkeypatch.setattr(tui_app, "LocardApp", _FakeApp)
    try:
        return main(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 1


# ---------------------------------------------------------------- replay & P9/P10/golden helpers


def _reference_at(path: Path, now_ns: int):
    """Independent replay through ``locard.replaying``; its snapshot at ``now_ns``.

    ``iter_replay`` processes an item before yielding it, so first count the items with
    ``ts <= now_ns`` (throw-away pipeline), then replay exactly that many on a fresh one.
    """
    count = sum(1 for ts, _e, _p in iter_replay(replay(path), replay_pipeline()) if ts <= now_ns)
    pipeline = replay_pipeline()
    for index, _item in enumerate(iter_replay(replay(path), pipeline), start=1):
        if index == count:
            break
    return pipeline.snapshot(now_ns)


def _p9_root(total: float, threshold: float = 20.0, *, loop=None, evidence=None) -> RootSnapshot:
    if evidence is None:
        evidence = (Evidence("sensitive_files", total, "customer export"),) if total > 0 else ()
    return RootSnapshot(
        key=ProcKey(100, 1),
        identity="claude",
        chain=(),
        ai_tool="claude",
        total_bits=total,
        threshold_bits=threshold,
        evidence=tuple(evidence),
        loop=loop,
        nodes=(),
    )


def _p9_loop(s: float = 3.2, h: float = 8.0) -> LoopState:
    return LoopState(s=s, h=h, window_count=3, last_alarm_s=None, last_alarm_ns=None)


def _p9_render(fn) -> str:
    """Run ``fn(widget) -> Text`` on a mounted Palette (so TCSS colours resolve) at SIZE."""
    pytest.importorskip("textual")
    from textual.app import App

    from locard.tui.views import Palette

    out: list[str] = []

    class Harness(App[None]):
        CSS_PATH = str(EDR_ROOT / "locard" / "tui" / "tui.tcss")

        def compose(self):
            yield Palette(id="evidence")

    async def scenario():
        app = Harness()
        async with app.run_test(size=SIZE) as pilot:
            await pilot.pause(0.1)
            out.append(fn(app.query_one("#evidence")).plain)

    _run(scenario)
    return out[0]


@functools.cache
def _freeze_customer_export_config() -> Path:
    """Copy of shipped config with freeze = true on customer export for replay-freeze UI tests."""
    tmp = tempfile.TemporaryDirectory(prefix="locard-tui-freeze-cfg-")
    atexit.register(tmp.cleanup)
    cfg = Path(tmp.name) / "config"
    shutil.copytree(EDR_ROOT / "config", cfg)
    sens = cfg / "sensitive.toml"
    text = sens.read_text(encoding="utf-8")
    target = '[sensitive."customer export"]\npaths = ["**/customers*.csv"]\ntier = 2\nfreeze = false'
    assert target in text
    sens.write_text(
        text.replace(target, target.replace("freeze = false", "freeze = true"), 1),
        encoding="utf-8",
    )
    return cfg


def _p10_freeze_app(App, **kwargs):
    kwargs.setdefault("config_dir", _freeze_customer_export_config())
    return App(GIF_SAMPLE, speed=None, freeze=True, **kwargs)


def _normalised(parts: dict[str, str]) -> str:
    body = "\n".join(f"== {name}\n{text}" for name, text in parts.items()) + "\n"
    return re.sub(rf"(?m)^(Evidence +)[{SPARK}]+", r"\1<spark>", body)


# ---------------------------------------------------------------- interactive replay helpers


def _replay(**kwargs):
    if kwargs.get("freeze") and "config_dir" not in kwargs:
        kwargs["config_dir"] = _freeze_customer_export_config()
    return _app_class()(GIF_SAMPLE, speed=kwargs.pop("speed", FROZEN), **kwargs)


async def _started(pilot, app) -> None:
    await _wait_until(
        pilot,
        lambda: app.replay_clock_ns is not None and app.snapshot_ns == app.replay_clock_ns,
        "replay started",
    )


async def _moved(pilot, app, before: int, *, forward: bool) -> None:
    """Wait until a seek has landed: the clock moved and the snapshot caught up with it."""

    def landed() -> bool:
        clock = app.replay_clock_ns
        return (
            clock is not None
            and (clock > before if forward else clock < before)
            and app.snapshot_ns == clock
        )

    await _wait_until(pilot, landed, "seek to land")


async def _to_the_end(pilot, app) -> None:
    """Two ``right`` presses, waiting for the first to land, then the clamp at the end."""
    start = app.replay_clock_ns
    await pilot.press("right")
    await _moved(pilot, app, start, forward=True)
    await pilot.press("right")
    await _wait_until(pilot, lambda: app.finished and app.snapshot_ns == app.replay_clock_ns, "the end")


# ---------------------------------------------------------------- fill & live builders


def _tree(root_key: ProcKey, count: int) -> tuple[NodeSnapshot, ...]:
    """A root plus ``count - 1`` descendants; node i hangs under node (i - 1) // 3."""
    nodes = [NodeSnapshot(root_key, None, "claude")]
    keys = [root_key]
    for i in range(1, count):
        key = ProcKey(20_000 + i, root_key.start_ns + i * 1_000_000)
        keys.append(key)
        nodes.append(NodeSnapshot(key, keys[(i - 1) // 3], f"child{i}"))
    return tuple(nodes)


def _fill_root(
    total: float = 2.0,
    *,
    nodes: int = 5,
    chain: tuple[str, ...] = ("claude",),
    ai_tool: str | None = "Claude Code",
    started_before_s: float = 5.0,
    loop_s: float = 1.0,
) -> RootSnapshot:
    key = ProcKey(12616, T0 - int(started_before_s * NS))
    return RootSnapshot(
        key=key,
        identity="claude",
        chain=chain,
        ai_tool=ai_tool,
        total_bits=total,
        threshold_bits=10.0,
        evidence=(Evidence("sensitive_files", total, "customer export"),) if total else (),
        loop=LoopState(s=loop_s, h=4.0, window_count=3, last_alarm_s=None, last_alarm_ns=None),
        nodes=_tree(key, nodes),
    )


def _fill_frame(
    root: RootSnapshot,
    at_s: float = 0.0,
    *,
    events: int = 100,
    enrolled: int = 1,
    live: int = 1,
    dropped_payloads: int = 0,
) -> bytes:
    snap = Snapshot(roots=(root,), events=events, enrolled_roots=enrolled, live_roots=live)
    return encode_frame(
        T0 + int(at_s * NS), snap, [], dropped_roots=0, dropped_payloads=dropped_payloads
    )


def _spark_len(text: str, pattern: re.Pattern[str]) -> int:
    match = pattern.search(text)
    return len(match.group(1)) if match else 0


def _lroot(
    identity: str = "claude",
    pid: int = 12616,
    total: float = 5.0,
    threshold: float = 10.0,
    *,
    evidence=None,
    chain=None,
    ai_tool: str | None = "Claude Code",
    nodes=None,
    activity=(),
) -> RootSnapshot:
    key = ProcKey(pid, T0 - 5 * NS + pid)
    if evidence is None:
        evidence = (Evidence("sensitive_files", total, "customer export"),) if total else ()
    return RootSnapshot(
        key=key,
        identity=identity,
        chain=(identity,) if chain is None else tuple(chain),
        ai_tool=ai_tool,
        total_bits=total,
        threshold_bits=threshold,
        evidence=tuple(evidence),
        loop=None,
        nodes=(NodeSnapshot(key, None, identity),) if nodes is None else tuple(nodes),
        activity=tuple(activity),
    )


def _lframe(roots, at_s: float = 0.0, payloads=()) -> bytes:
    snap = Snapshot(roots=tuple(roots), events=100, enrolled_roots=len(roots), live_roots=len(roots))
    return encode_frame(T0 + int(at_s * NS), snap, list(payloads))


def _payload(
    kind: str,
    detail: str,
    process: str = "claude",
    *,
    action: str = "logged",
    domain: str = "api.example.com",
) -> dict:
    return {
        "event_type": kind,
        "process": process,
        "domain": domain,
        "action_taken": action,
        "evidence": [{"detector": "sensitive_files", "bits": 4.5, "detail": detail}],
    }


async def _show(pilot, app, sensor, roots, at_s: float, payloads=()) -> None:
    """Send one frame and wait until the app has taken it."""
    sensor.send(_lframe(roots, at_s, payloads))
    await _wait_until(pilot, lambda: app.snapshot_ns == T0 + int(at_s * NS), "frame", WAIT_S)
    await pilot.pause(0.1)


# ---------------------------------------------------------------- scale & chart helpers


def _levels(rows: list[str], column: int) -> int:
    """Height of one column of a chart, in 1/8 cells (blank column = 0)."""
    total = 0
    for row in reversed(rows):  # bottom first
        char = row[column]
        if char == "█":
            total += 8
        elif char in SPARK:
            return total + SPARK.index(char) + 1
        else:
            return total
    return total


def _over_time_label(text: str) -> tuple[int, str]:
    """(row index, text) of the ``Over time`` label row, which carries no plot."""
    lines = text.splitlines()
    index = next(i for i, ln in enumerate(lines) if ln.startswith("Over time"))
    return index, lines[index]


def _over_time_block(text: str) -> list[str]:
    """The plot rows (top first) of the one chart: the rows under the ``Over time`` label row."""
    lines = text.splitlines()
    top = _over_time_label(text)[0] + 1
    end = next((i for i in range(top, len(lines)) if lines[i].startswith("Launched")), len(lines))
    while end > top and not lines[end - 1].strip():
        end -= 1
    return lines[top:end]


def _plot_width(text: str) -> int:
    """The plot is exactly as wide as the meter."""
    return _cell_len(_meter_line(text))


def _threshold_row(block: list[str], width: int) -> int:
    """Index (top first) of the one plot row that carries the threshold label."""
    rows = [i for i, row in enumerate(block) if "┄" in row[width:]]
    assert len(rows) == 1, block
    return rows[0]


def _rendered_lines_fit(app) -> None:
    for selector in ("#agents", "#evidence", "#events", "#sensor", "#status"):
        widget = app.query_one(selector)
        for line in _view(app, selector).splitlines():
            assert _cell_len(line) <= widget.size.width, (selector, line)


# ---------------------------------------------------------------- codec snapshot builders


def codec_root(pid: int = 12616, activity=None, **over) -> RootSnapshot:
    key = ProcKey(pid, 1_794_999_099_023_958_655)
    fields: dict[str, object] = dict(
        key=key,
        identity="claude",
        chain=("bash", "claude"),
        ai_tool="Claude Code",
        total_bits=7.5,
        threshold_bits=10.0,
        evidence=(Evidence("sensitive_files", 4.5, "customer export"),),
        loop=LoopState(s=1.2, h=4.0, window_count=3, last_alarm_s=None, last_alarm_ns=None),
        nodes=(NodeSnapshot(key, None, "claude"),),
    )
    if activity is not None:
        fields["activity"] = tuple(activity)
    fields.update(over)
    return RootSnapshot(**fields)


def codec_snap(*roots: RootSnapshot, events: int = 1987) -> Snapshot:
    return Snapshot(roots=tuple(roots), events=events, enrolled_roots=len(roots), live_roots=len(roots))


def activity_item(i: int = 0, **over) -> ActivityItem:
    fields: dict[str, object] = dict(
        ts_ns=T0 + i,
        kind="exec",
        key=ProcKey(300 + i, T0 - 5),
        identity="git",
        text=f"git status {i}",
        label=None,
    )
    fields.update(over)
    return ActivityItem(**fields)


def activity_line(*roots: RootSnapshot) -> bytes:
    return encode_frame(
        T0,
        codec_snap(*(roots or (codec_root(activity=[activity_item(0), activity_item(1, label="AI")]),))),
        [],
    )


def edited_frame(edit, line: bytes | None = None) -> bytes:
    obj = json.loads(line or activity_line())
    edit(obj)
    return json.dumps(obj).encode()


def set_activity_item(index: int, field: str, value):
    def edit(obj: dict) -> None:
        obj["snapshot"]["roots"][0]["activity"][index][field] = value

    return edit
