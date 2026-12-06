"""Tests for the terminal UI (T1c, tests 15-22): ``locard tui <recording>``.

These tests are the spec. The implementer must not edit them.

Interface the tests assume
--------------------------
Module ``locard.tui.app`` (the only place, with the rest of ``locard/tui/``, that may
import Textual) provides::

    LocardApp(recording: Path, speed: float | None = 1.0, config_dir: Path | None = None)

a ``textual.app.App``. ``speed`` has the meaning of ``sources.replay_source``'s ``speed``:
``2.0`` replays at twice real time; ``None`` means "as fast as possible, never sleep" (the tests
use ``None`` for "maximum speed"). Events come from ``replaying.replay_pipeline`` and
``replaying.iter_replay`` (nothing else drives the pipeline); the clock is recording time, i.e.
the ``ts_ns`` that ``iter_replay`` yields, not rebased.

Widget ids the tests query (their type, layout, colours and styling are free; the tests read
only the text that is rendered, at a terminal size of 100 x 30, the GIF size):

- ``#agents``    the enrolled trees; each root is labelled with its identity (``claude``).
- ``#evidence``  for the selected root: its total bits and its threshold, each printed with one
                 decimal (``f"{x:.1f}"``), plus its evidence items (detector name and detail).
- ``#events``    one row per payload sent so far, oldest first. A row shows the event type and,
                 for ``taint_flow``, the evidence detail (the label, e.g. "customer export") and
                 the destination domain, on the same line as the type. Never a file path.
- ``#status``    contains the word "paused" while paused (and not while running), and the words
                 "replay finished" once the recording is exhausted (the app stays open).

Read-only attributes on the app (all updated on the Textual thread; values may lag a running
replay by one refresh, but when the replay is paused or finished they are consistent and stable
within ~0.3 s):

- ``replay_clock_ns: int | None``  ``ts_ns`` of the last ``iter_replay`` item processed;
                                   ``None`` before the first one.
- ``snapshot: Snapshot | None``    the latest ``Pipeline.snapshot`` (``locard.snapshot``).
- ``snapshot_ns: int | None``      the ``now_ns`` that ``snapshot`` was taken at.
- ``payloads: list[dict]``         every payload emitted so far, in order (same dicts the
                                   pipeline returned).
- ``finished: bool``               True once the recording is exhausted.

One settable attribute:

- ``selected_key: ProcKey | None`` the root shown in ``#evidence``. Assigning a root's key
                                   makes ``#evidence`` show that root within ~0.2 s. (The
                                   default selection is up to the implementer; arrow keys are
                                   not tested.)

Keys: ``space`` toggles pause (the replay clock stops, ``#status`` says "paused"); ``q`` quits
with return code 0 (or None).

CLI: ``python -m locard tui RECORDING [--speed X]``. Importing ``locard.__main__``
must not import Textual. If Textual is missing, ``tui`` prints ``pip install 'locard[tui]'``
to stderr and exits with code 2; ``replay`` is unaffected.

Packaging: ``locard.tui`` is in ``packages``, a ``tui`` extra lists ``textual``,
``tui.tcss`` is declared as package data of ``locard.tui``, and the wheel contains
``locard/tui/app.py`` and ``locard/tui/tui.tcss``.
"""

from __future__ import annotations

import asyncio
import os
import re
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

from locard.reader import replay
from locard.replaying import iter_replay, replay_pipeline
from tests.test_packaging import wheel_path  # noqa: F401  (P1 wheel fixture, reused by test 22)

EDR_ROOT = Path(__file__).resolve().parents[1]
GIF_SAMPLE = EDR_ROOT.parent / "eval" / "edr" / "samples" / "claude-gif-sample.ndjson"
SIZE = (100, 30)  # the GIF size: what is cut off here is cut off in the README
TIMEOUT_S = 40.0
HINT = "pip install 'locard[tui]'"


# ---------------------------------------------------------------- helpers


def _app_class():
    """The app class, or skip when Textual (or the implementation's Textual import) is missing."""
    pytest.importorskip("textual")
    from locard.tui.app import LocardApp

    return LocardApp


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


async def _wait_until(pilot, predicate, what: str, timeout_s: float = TIMEOUT_S) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_s
    while not predicate():
        if loop.time() > deadline:
            raise AssertionError(f"timed out waiting for: {what}")
        await pilot.pause(0.02)


def _run(coro_fn):
    asyncio.run(coro_fn())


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


def _all_payloads(path: Path) -> list[dict]:
    pipeline = replay_pipeline()
    out: list[dict] = []
    for _ts, _event, payloads in iter_replay(replay(path), pipeline):
        out.extend(payloads)
    return out


def _sensitive_path_strings() -> list[str]:
    """The sample's sensitive file path, its directory and its name: none may be shown."""
    text = GIF_SAMPLE.read_text(encoding="utf-8")
    found = set(re.findall(r"/home/agent/work\.\w+/customers\.csv", text))
    assert found, "the GIF sample no longer opens its sensitive file: update this test"
    forbidden: set[str] = set()
    for path in found:
        parent, _, name = path.rpartition("/")
        forbidden.update({path, parent, name, parent.rpartition("/")[2]})
    forbidden.add("/home/agent")
    return sorted(forbidden)


def _assert_no_leaks(text: str) -> None:
    lowered = text.lower()
    assert "severity" not in lowered
    for forbidden in _sensitive_path_strings():
        assert forbidden not in text, f"{forbidden!r} is on screen"


# ---------------------------------------------------------------- tests 15-22


def test_15_events_view_ends_with_taint_flow_then_agent_detected_without_path():
    App = _app_class()
    expected = [p["event_type"] for p in _all_payloads(GIF_SAMPLE)]
    assert expected == ["taint_flow", "agent_detected"]  # the sample's story, from the card

    async def scenario():
        app = App(GIF_SAMPLE, speed=None)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.3)
            assert [p["event_type"] for p in app.payloads] == expected
            text = _view(app, "#events")
            assert text.count("taint_flow") == 1
            assert text.count("agent_detected") == 1
            assert text.index("taint_flow") < text.index("agent_detected")
            assert "canary_touch" not in text and "local_model" not in text
            taint_line = next(line for line in text.splitlines() if "taint_flow" in line)
            assert "customer export" in taint_line  # the label
            assert "api.anthropic.com" in taint_line  # the domain
            _assert_no_leaks(text)

    _run(scenario)


def test_16_agents_view_lists_the_enrolled_root_by_identity():
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.3)
            assert app.snapshot is not None and app.snapshot_ns is not None
            reference = _reference_at(GIF_SAMPLE, app.snapshot_ns)
            identities = {root.identity for root in reference.roots}
            assert identities == {"claude"}  # the sample's agent, normalised identity
            assert {root.identity for root in app.snapshot.roots} == identities
            agents = _view(app, "#agents")
            for identity in identities:
                assert identity in agents
            assert len(app.snapshot.roots) == len(reference.roots)

    _run(scenario)


def test_17_evidence_view_shows_total_and_threshold_matching_the_snapshot():
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=4.0)
        async with app.run_test(size=SIZE) as pilot:
            # Wait until some root has evidence (taint at ~4 s of recording time), then pause.
            await _wait_until(
                pilot,
                lambda: app.snapshot is not None
                and any(r.total_bits > 0 for r in app.snapshot.roots),
                "a root with evidence",
            )
            await pilot.press("space")
            await pilot.pause(0.3)
            clock = app.replay_clock_ns
            await pilot.pause(0.3)
            assert app.replay_clock_ns == clock, "the replay must be paused and stable"
            assert not app.finished

            snapshot = app.snapshot
            assert snapshot is not None and app.snapshot_ns is not None
            target = max(snapshot.roots, key=lambda r: r.total_bits)
            assert target.total_bits > 0
            app.selected_key = target.key
            await pilot.pause(0.3)

            # Independently computed snapshot at the same clock, through replaying.py.
            reference = _reference_at(GIF_SAMPLE, app.snapshot_ns)
            ref_root = next(r for r in reference.roots if r.key == target.key)
            assert ref_root.total_bits == pytest.approx(target.total_bits)
            assert ref_root.threshold_bits == pytest.approx(target.threshold_bits)
            assert [(e.detector, e.detail) for e in ref_root.evidence] == [
                (e.detector, e.detail) for e in target.evidence
            ]

            text = _view(app, "#evidence")
            assert f"{ref_root.total_bits:.1f}" in text
            assert f"{ref_root.threshold_bits:.1f}" in text
            for item in ref_root.evidence:
                assert item.detector in text
                assert item.detail in text
            _assert_no_leaks(text)

    _run(scenario)


def test_18_space_pauses_and_resumes_the_replay_clock():
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=2.0)  # about 10 s in total: ample time to pause
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.replay_clock_ns is not None, "first event")
            await pilot.press("space")
            await pilot.pause(0.3)  # let anything already in flight land
            paused_at = app.replay_clock_ns
            await pilot.pause(0.6)  # at 2x the clock would move >= 1 s of recording time
            assert app.replay_clock_ns == paused_at
            assert not app.finished
            assert "paused" in _view(app, "#status").lower()

            await pilot.press("space")
            await _wait_until(
                pilot, lambda: app.replay_clock_ns > paused_at, "the clock to advance again"
            )
            await pilot.pause(0.1)
            assert "paused" not in _view(app, "#status").lower()

    _run(scenario)


def test_19_q_exits_cleanly_and_the_end_of_a_replay_keeps_the_app_open():
    App = _app_class()

    async def finished_stays_open():
        app = App(GIF_SAMPLE, speed=None)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.5)
            assert app.is_running
            assert "replay finished" in _view(app, "#status").lower()

    async def quits_on_q():
        app = App(GIF_SAMPLE, speed=1.0)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.replay_clock_ns is not None, "first event")
            assert app.is_running
            await pilot.press("q")
            await _wait_until(pilot, lambda: not app.is_running, "app to stop on q")
            assert not app.is_running
        assert app.return_code in (0, None)

    _run(finished_stays_open)
    _run(quits_on_q)


def _run_main_without_textual(*argv: str) -> subprocess.CompletedProcess[str]:
    """Run ``locard.__main__.main(argv)`` in a fresh interpreter where Textual is missing."""
    code = (
        "import sys\n"
        "sys.modules['textual'] = None  # any 'import textual...' now raises ImportError\n"
        "from locard.__main__ import main\n"
        "raise SystemExit(main(sys.argv[1:]))\n"
    )
    env = {**os.environ, "PYTHONPATH": str(EDR_ROOT)}
    return subprocess.run(
        [sys.executable, "-c", code, *argv],
        cwd=EDR_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_20_without_textual_tui_exits_2_with_hint_and_replay_still_works():
    # No Textual needed here: the import failure is simulated.
    tui = _run_main_without_textual("tui", str(GIF_SAMPLE), "--speed", "4")
    assert tui.returncode == 2, tui.stdout + tui.stderr
    assert HINT in tui.stderr
    assert "Traceback" not in tui.stderr

    simulated = _run_main_without_textual("replay", str(GIF_SAMPLE), "--json")
    assert simulated.returncode == 0, simulated.stderr
    normal = subprocess.run(
        [sys.executable, "-m", "locard", "replay", str(GIF_SAMPLE), "--json"],
        cwd=EDR_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert normal.returncode == 0, normal.stderr
    assert simulated.stdout == normal.stdout and simulated.stdout.strip()

    # Importing the CLI module must not import Textual (it is loaded lazily by `tui`).
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; import locard.__main__; "
            "raise SystemExit(1 if 'textual' in sys.modules else 0)",
        ],
        cwd=EDR_ROOT,
        env={**os.environ, "PYTHONPATH": str(EDR_ROOT)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, "locard.__main__ imports textual at import time"


def test_21_no_view_shows_severity_or_a_path_at_any_point_of_the_replay():
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=4.0)  # about 5 s: sample the screen along the way
        seen_texts: list[str] = []
        async with app.run_test(size=SIZE) as pilot:
            loop = asyncio.get_running_loop()
            deadline = loop.time() + TIMEOUT_S
            while not app.finished:
                assert loop.time() < deadline, "replay did not finish"
                seen_texts.append(_screen_text(app))
                await pilot.pause(0.25)
            await pilot.pause(0.3)
            seen_texts.append(_screen_text(app))
        for text in seen_texts:
            _assert_no_leaks(text)
        # The check is only meaningful if the interesting content was on screen at some point.
        assert any("taint_flow" in t for t in seen_texts)
        assert any("agent_detected" in t for t in seen_texts)
        assert len(seen_texts) >= 3

    _run(scenario)


def test_22_tui_package_is_declared_and_ships_in_the_wheel(wheel_path):  # noqa: F811
    pyproject = tomllib.loads((EDR_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    setuptools = pyproject["tool"]["setuptools"]
    assert "locard.tui" in setuptools["packages"]
    assert "tui.tcss" in setuptools["package-data"]["locard.tui"]
    tui_extra = pyproject["project"]["optional-dependencies"]["tui"]
    assert any(req.lower().startswith("textual") for req in tui_extra)
    assert pyproject["project"]["dependencies"] == []  # Textual stays optional

    with zipfile.ZipFile(wheel_path) as zf:
        members = set(zf.namelist())
    assert "locard/tui/app.py" in members
    assert "locard/tui/tui.tcss" in members


def test_22_only_the_tui_package_imports_textual():
    pattern = re.compile(r"^\s*(?:from\s+textual\b|import\s+textual\b)", re.MULTILINE)
    offenders = [
        str(path.relative_to(EDR_ROOT))
        for path in (EDR_ROOT / "locard").rglob("*.py")
        if "tui" not in path.relative_to(EDR_ROOT / "locard").parts[:1]
        and pattern.search(path.read_text(encoding="utf-8"))
    ]
    assert offenders == []


# ---------------------------------------------------------------- P9: TUI polish (items 1-10)
# Card: planning/P9-tui-polish.md. New names are imported inside the tests so that a missing
# implementation fails these tests only, not the collection of the older ones.


def _p9_root(total: float, threshold: float = 20.0, *, loop=None, evidence=None):
    from locard.events import ProcKey
    from locard.report import Evidence
    from locard.snapshot import RootSnapshot

    if evidence is None:
        evidence = (Evidence("taint", total, "customer export"),) if total > 0 else ()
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


def _p9_loop(s: float = 3.2, h: float = 8.0):
    from locard.detectors.agent_loop import LoopState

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


def _p9_bar_line(plain: str) -> str:
    return next(line for line in plain.splitlines() if "│" in line)


def _p9_filled(plain: str) -> int:
    return sum(1 for ch in _p9_bar_line(plain) if ch not in "─│ ")


def _p9_spark(plain: str) -> str:
    from locard.tui.views import SPARK

    line = next(line for line in plain.splitlines() if line.startswith("Loop"))
    rest = re.sub(r"^Loop\s+", "", line)  # L4 renamed the label from "Loop CUSUM"
    return "".join(ch for ch in rest[: len(rest) - len(rest.lstrip(SPARK))])


def test_p9_item_1_ease_moves_toward_target_never_overshoots():
    """P9 item 1."""
    from locard.tui.views import ease

    for shown, target in [(0.0, 10.0), (3.0, 10.0), (10.0, 0.0), (25.0, 12.0), (2.0, 2.5)]:
        low, high = min(shown, target), max(shown, target)
        value = shown
        for dt in (0.01, 0.05, 0.1, 0.3, 1.0):
            new = ease(value, target, dt)
            assert low <= new <= high
            assert abs(new - target) <= abs(value - target)
            if abs(value - target) > 0.1:
                assert abs(new - target) < abs(value - target)  # strictly closer
            value = new
        assert low <= ease(shown, target, 0.016) <= high


def test_p9_item_2_ease_zero_dt_large_dt_and_snap():
    """P9 item 2."""
    from locard.tui.views import EASE_SNAP, ease

    assert ease(3.0, 10.0, 0.0) == 3.0
    assert ease(7.5, 2.0, 0.0) == 7.5
    assert ease(3.0, 10.0, 10.0) == 10.0
    assert ease(30.0, 1.0, 10.0) == 1.0
    assert EASE_SNAP == pytest.approx(0.01)
    assert ease(10.0 - EASE_SNAP / 2, 10.0, 0.001) == 10.0
    assert ease(10.0 + EASE_SNAP / 2, 10.0, 0.001) == 10.0


def test_p9_item_3_ease_time_constant_is_about_point_12_seconds():
    """P9 item 3."""
    from locard.tui.views import EASE_TAU_S, ease

    assert EASE_TAU_S == pytest.approx(0.12)
    assert 8.5 < ease(0.0, 10.0, 0.28) < 9.5


def test_p9_item_4_shown_bits_shortens_bar_but_label_keeps_real_total():
    """P9 item 4."""
    from locard.tui.views import evidence_text

    def render(total, **kw):
        root = _p9_root(total)
        return _p9_render(lambda w: evidence_text(w, root, [], 0, **kw))

    full = render(10.0)
    eased = render(10.0, shown_bits=4.0)
    reference = render(4.0)
    assert "10.0 of 20.0 bits" in eased
    assert "4.0 of 20.0 bits" not in eased
    assert _p9_filled(eased) < _p9_filled(full)
    assert _p9_filled(eased) == _p9_filled(reference) > 0
    # The ratio mark and the evidence rows use the real total, whatever the bar shows.
    over = _p9_root(100.0)
    text = _p9_render(lambda w: evidence_text(w, over, [], 0, shown_bits=5.0))
    assert "100.0 of 20.0 bits" in text and "▸ 5.0×" in text
    assert "100.0 bits" in text  # the evidence row


def test_p9_item_5_default_equals_shown_bits_equal_to_total():
    """P9 item 5."""
    from locard.tui.views import evidence_text

    loop = _p9_loop()
    history = [(1.0, False), (2.0, False), (3.2, False)]
    for total in (0.0, 10.0, 35.0, 60.0):
        root = _p9_root(total, loop=loop)
        default = _p9_render(lambda w: evidence_text(w, root, history, 0))
        explicit = _p9_render(lambda w: evidence_text(w, root, history, 0, shown_bits=total))
        assert default == explicit


def test_p9_item_6_sparkline_label_and_suffix():
    """P9 item 6."""
    from locard.report import Evidence
    from locard.tui.views import evidence_text

    loop = _p9_loop(s=3.2, h=8.0)
    root = _p9_root(
        10.0, loop=loop, evidence=(Evidence("agent_loop", 10.0, "turns per window"),)
    )
    text = _p9_render(lambda w: evidence_text(w, root, [(1.0, False), (3.2, False)], 0))
    line = next(line for line in text.splitlines() if line.startswith("Loop"))
    assert "CUSUM" not in text  # L4 renamed the label from "Loop CUSUM" to "Loop"
    assert "S 3.2 / h 8.0" in line
    assert "Agent loop" not in text
    assert "agent loop" in text  # the detector's own evidence row keeps its name

    empty_loop = _p9_render(lambda w: evidence_text(w, _p9_root(0.0), [], 0))
    assert re.search(r"^Loop\s+no turns yet", empty_loop, re.MULTILINE)
    assert "Agent loop" not in empty_loop
    no_root = _p9_render(lambda w: evidence_text(w, None, [], 0))
    assert "Watching — no AI agent yet" in no_root  # L9 replaced the empty-root Loop line with the idle view
    assert "Agent loop" not in no_root


def test_p9_item_7_newest_progress_grows_only_the_newest_bar():
    """P9 item 7."""
    from locard.tui.views import SPARK, evidence_text

    root = _p9_root(10.0, loop=_p9_loop(s=8.0, h=8.0))
    history = [(2.0, False), (4.0, False), (8.0, False)]

    def spark(progress):
        text = _p9_render(
            lambda w: evidence_text(w, root, history, 0, newest_progress=progress)
        )
        return _p9_spark(text)

    zero, half, one = spark(0.0), spark(0.5), spark(1.0)
    assert len(zero) == len(half) == len(one) == 3
    assert zero[:2] == half[:2] == one[:2]
    level = SPARK.index
    assert level(zero[2]) == level(one[1])  # starts at the previous point's level
    assert level(one[2]) == len(SPARK) - 1  # ends at its own level
    assert level(zero[2]) < level(half[2]) < level(one[2])
    assert spark(1.0) == _p9_spark(_p9_render(lambda w: evidence_text(w, root, history, 0)))

    # With only one point the previous level is 0.
    single = _p9_render(
        lambda w: evidence_text(w, root, [(8.0, False)], 0, newest_progress=0.0)
    )
    assert _p9_spark(single) == SPARK[0]


def _p9_meter_lines(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.splitlines() if "│" in line)


def test_p9_item_8_meter_settles_on_the_exact_value_after_the_replay():
    """P9 item 8."""
    App = _app_class()
    from locard.tui.views import evidence_text

    async def scenario():
        app = App(GIF_SAMPLE, speed=None)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            selected = lambda: next(  # noqa: E731
                r for r in app.snapshot.roots if r.key == app.selected_key
            )

            def settled() -> bool:
                widget = app.query_one("#evidence")
                history = app._traces.get(app.selected_key, ())
                exact = evidence_text(widget, selected(), history, app._first_ns).plain
                return _p9_meter_lines(_view(app, "#evidence")) == _p9_meter_lines(exact)

            assert selected().total_bits > 0
            await _wait_until(pilot, settled, "the meter to show the exact value", 1.0)

    _run(scenario)


def test_p9_item_9_trace_has_only_tick_and_alarm_points():
    """P9 item 9."""
    App = _app_class()
    import locard.tui.app as tui_app

    ticks = sum(
        1 for _ts, event, _p in iter_replay(replay(GIF_SAMPLE), replay_pipeline()) if event is None
    )
    assert ticks > 0

    async def scenario():
        original = tui_app.TRACE_POINTS
        tui_app.TRACE_POINTS = 100_000  # the default cap (32) would hide extra points
        try:
            app = App(GIF_SAMPLE, speed=None)
            async with app.run_test(size=SIZE) as pilot:
                await _wait_until(pilot, lambda: app.finished, "replay to finish")
                await pilot.pause(0.3)
                trace = list(app._traces[app.selected_key])
                alarms = sum(1 for _s, is_alarm in trace if is_alarm)
                assert alarms >= 1, "the sample's alarm point is missing"
                assert len(trace) <= ticks + alarms
        finally:
            tui_app.TRACE_POINTS = original

    _run(scenario)


def test_p9_item_10_redraw_rate_is_fast_while_easing_and_slow_once_settled():
    """P9 item 10."""
    App = _app_class()
    from locard.tui.app import ANIM_FRAME_S, FRAME_S

    assert ANIM_FRAME_S == pytest.approx(1 / 30)
    assert FRAME_S == pytest.approx(0.1)

    async def scenario():
        app = App(GIF_SAMPLE, speed=4.0)
        async with app.run_test(size=SIZE) as pilot:
            calls: list[float] = []
            original = app._render_views

            def counting() -> None:
                calls.append(asyncio.get_running_loop().time())
                original()

            app._render_views = counting  # type: ignore[method-assign]
            await _wait_until(
                pilot,
                lambda: app.snapshot is not None
                and any(r.total_bits > 0 for r in app.snapshot.roots),
                "a root with evidence",
            )
            start = len(calls)
            await pilot.pause(0.2)
            assert len(calls) - start >= 4, "the app must redraw faster than FRAME_S while easing"

            await pilot.press("space")
            await pilot.pause(2.0)  # long enough for easing and the newest bar to settle
            start = len(calls)
            await pilot.pause(0.2)
            assert len(calls) - start <= 3, "the redraw rate must drop back once settled"

    _run(scenario)


# ---------------------------------------------------------------- P10: freeze line and small fixes


def _p10_freeze_app(App, **kwargs):
    return App(GIF_SAMPLE, speed=None, freeze=True, **kwargs)


def _p10_freeze_lines(app) -> list[str]:
    return [line for line in _view(app, "#events").splitlines() if "⏸" in line]


def _p10_config_with_protect(tmp_path: Path, name: str) -> Path:
    """A copy of the package config whose [protect] list also holds ``name``."""
    import shutil

    config = tmp_path / "config"
    shutil.copytree(EDR_ROOT / "config", config)
    path = config / "response.toml"
    text = path.read_text(encoding="utf-8")
    marker = "[protect]\nvalue = [\n"
    assert marker in text
    path.write_text(text.replace(marker, marker + f'    "{name}",\n', 1), encoding="utf-8")
    return config


def test_p10_item_3_freeze_line_follows_the_taint_flow_line_and_payload_is_blocked():
    """P10 item 3"""
    App = _app_class()

    async def scenario():
        app = _p10_freeze_app(App)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.3)
            lines = _view(app, "#events").splitlines()
            taint = next(i for i, line in enumerate(lines) if "taint_flow" in line)
            assert "⏸" in lines[taint + 1] and "freeze" in lines[taint + 1]
            assert "claude" in lines[taint + 1]
            assert "simulated" in lines[taint + 1]
            actions = {p["event_type"]: p["action_taken"] for p in app.payloads}
            assert actions["taint_flow"] == "blocked"
            assert actions["agent_detected"] == "logged"

    _run(scenario)


def test_p10_item_4_agents_view_marks_the_frozen_target_and_status_says_simulated():
    """P10 item 4"""
    App = _app_class()

    async def scenario():
        app = _p10_freeze_app(App)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.3)
            assert "claude ⏸" in _view(app, "#agents")
            assert "freeze on (simulated)" in _view(app, "#status")

    _run(scenario)


def test_p10_item_5_without_freeze_nothing_shows_it():
    """P10 item 5"""
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.3)
            assert "⏸" not in _screen_text(app)
            assert "freeze" not in _view(app, "#status")
            assert {p["action_taken"] for p in app.payloads} == {"logged"}

    _run(scenario)


def test_p10_item_6_simulated_freeze_sends_no_signal_and_writes_no_state(tmp_path, monkeypatch):
    """P10 item 6"""
    App = _app_class()

    def fail(*args, **kwargs):
        pytest.fail(f"os.kill called: {args}")

    monkeypatch.setattr(os, "kill", fail)
    monkeypatch.setattr(os, "killpg", fail, raising=False)
    import locard.response as response

    monkeypatch.setattr(response.os, "kill", fail)
    monkeypatch.chdir(tmp_path)

    async def scenario():
        app = _p10_freeze_app(App)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.3)
            assert _p10_freeze_lines(app)  # the freeze really was simulated

    _run(scenario)
    assert not list(tmp_path.rglob("frozen.json"))
    from locard.settings import DEFAULT_STATE_DIR

    assert not (DEFAULT_STATE_DIR / "frozen.json").exists()


def test_p10_item_7_protected_target_is_refused_and_stays_logged(tmp_path):
    """P10 item 7"""
    App = _app_class()
    config = _p10_config_with_protect(tmp_path, "claude")

    async def scenario():
        app = _p10_freeze_app(App, config_dir=config)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.3)
            lines = _p10_freeze_lines(app)
            assert len(lines) == 1
            assert "freeze refused" in lines[0] and "claude" in lines[0]
            assert "protected" in lines[0]
            # Freeze triggers report the refusal; agent_detected never freezes (E106 (b)).
            triggers = {"taint_flow", "canary_touch"}
            assert {p["action_taken"] for p in app.payloads if p["event_type"] in triggers} == {"block_refused"}
            assert {p["action_taken"] for p in app.payloads if p["event_type"] not in triggers} <= {"logged"}
            assert "claude ⏸" not in _view(app, "#agents")

    _run(scenario)


def test_p10_item_8_a_second_trigger_under_the_same_target_writes_one_line():
    """P10 item 8"""
    App = _app_class()

    async def scenario():
        app = _p10_freeze_app(App)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.3)
            # The app's responder is the one handed to the pipeline: call it again with the
            # trigger the pipeline already used.
            responder = app._pipeline._responder
            assert responder is not None
            root = next(r for r in app.snapshot.roots if r.identity == "claude")
            # Two triggers under the one target: the root itself and one of its descendants.
            triggers = [root.key] + [n.key for n in root.nodes[1:2]]
            assert len(_p10_freeze_lines(app)) == 1  # the pipeline's own call already wrote one
            for key in triggers:
                assert responder(key) == "blocked"
            await pilot.pause(0.3)
            assert len(_p10_freeze_lines(app)) == 1

    _run(scenario)


def test_p10_item_9_cli_lists_freeze_and_passes_it_to_the_app(monkeypatch, capsys):
    """P10 item 9"""
    pytest.importorskip("textual")
    from locard.__main__ import main

    with pytest.raises(SystemExit) as exit_info:
        main(["tui", "--help"])
    assert exit_info.value.code == 0
    assert "--freeze" in capsys.readouterr().out

    import locard.tui.app as app_module

    seen: dict = {}

    class FakeApp:
        return_code = 0

        def __init__(self, recording, **kwargs):
            seen["recording"] = recording
            seen["kwargs"] = kwargs

        def run(self):
            seen["ran"] = True

    monkeypatch.setattr(app_module, "LocardApp", FakeApp)
    assert main(["tui", str(GIF_SAMPLE), "--freeze"]) == 0
    assert seen["ran"] and seen["kwargs"]["freeze"] is True
    seen.clear()
    assert main(["tui", str(GIF_SAMPLE)]) == 0
    assert not seen["kwargs"].get("freeze", False)


def test_p10_item_10_question_mark_toggles_the_key_line():
    """P10 item 10"""
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.3)
            assert "r restart" not in _screen_text(app)
            await pilot.press("question_mark")
            await pilot.pause(0.3)
            text = _screen_text(app)
            assert "r restart" in text and "q quit" in text
            await pilot.press("question_mark")
            await pilot.pause(0.3)
            assert "r restart" not in _screen_text(app)

    _run(scenario)


def test_p10_item_11_restart_after_finish_replays_once_and_keeps_one_freeze_line():
    """P10 item 11"""
    App = _app_class()

    import locard.replaying as replaying_mod

    # At max speed the second replay can finish before a poll sees finished == False,
    # so count replay runs instead (advisor edit: avoids a timing race).
    runs = []
    original_iter = replaying_mod.iter_replay

    def counting_iter(*args, **kwargs):
        runs.append(1)
        return original_iter(*args, **kwargs)

    async def scenario():
        app = _p10_freeze_app(App)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.3)
            first = [p["event_type"] for p in app.payloads]
            assert len(runs) == 1
            await pilot.press("r")
            await _wait_until(
                pilot, lambda: len(runs) == 2 and app.finished, "the second replay to finish"
            )
            await pilot.pause(0.3)
            assert [p["event_type"] for p in app.payloads] == first
            text = _view(app, "#events")
            assert text.count("taint_flow") == 1 and text.count("agent_detected") == 1
            assert len(_p10_freeze_lines(app)) == 1
            assert "freeze on (simulated)" in _view(app, "#status")

    replaying_mod.iter_replay = counting_iter
    try:
        _run(scenario)
    finally:
        replaying_mod.iter_replay = original_iter


def test_p10_item_12_restart_while_paused_goes_back_to_the_recording_start():
    """P10 item 12"""
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=2.0)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.replay_clock_ns is not None, "first event")
            await _wait_until(
                pilot,
                lambda: app.replay_clock_ns - app.snapshot_ns >= 0
                and app.replay_clock_ns > min(e.ts_ns for e in replay(GIF_SAMPLE)) + 1_500_000_000,
                "the clock to move past the start",
            )
            await pilot.press("space")
            await pilot.pause(0.3)
            assert "paused" in _view(app, "#status").lower()
            paused_at = app.replay_clock_ns
            first_ns = replay(GIF_SAMPLE)[0].ts_ns
            await pilot.press("r")
            await pilot.pause(0.5)
            # Paused-consistent: the clock sits at (or before) the start and does not run.
            assert app.replay_clock_ns is None or app.replay_clock_ns < paused_at
            assert app.replay_clock_ns is None or app.replay_clock_ns - first_ns < 1_000_000_000
            held = app.replay_clock_ns
            await pilot.pause(0.6)
            assert app.replay_clock_ns == held
            assert not app.finished

    _run(scenario)


def test_p10_item_13_status_says_loading_with_the_file_name_until_the_load_ends(monkeypatch):
    """P10 item 13"""
    import threading

    App = _app_class()
    import locard.tui.app as app_module

    release = threading.Event()
    real_replay = app_module.replay

    def slow_replay(path):
        assert release.wait(30), "test never released the load"
        return real_replay(path)

    monkeypatch.setattr(app_module, "replay", slow_replay)

    async def scenario():
        app = App(GIF_SAMPLE, speed=None)
        try:
            async with app.run_test(size=SIZE) as pilot:
                await pilot.pause(0.5)
                status = _view(app, "#status")
                assert "loading" in status and GIF_SAMPLE.name in status
                release.set()
                await _wait_until(pilot, lambda: app.finished, "replay to finish")
                await pilot.pause(0.3)
                assert "loading" not in _view(app, "#status")
        finally:
            release.set()

    _run(scenario)


def test_p10_item_14_sent_text_shows_canary_detail_but_agent_detected_keeps_bits():
    """P10 item 14"""
    pytest.importorskip("textual")
    from textual.widgets import Static

    from locard.tui.views import sent_text

    class Widget(Static):
        COMPONENT_CLASSES = {"quiet", "rule", "trace", "signal"}

    from textual.app import App as TextualApp

    canary = {
        "event_type": "canary_touch",
        "process": "claude",
        "evidence": [{"detector": "canary", "bits": 12.0,
                      "detail": "canary ssh_key_backup opened by claude"}],
    }
    detected = {
        "event_type": "agent_detected",
        "process": "claude",
        "evidence": [{"detector": "agent_loop", "bits": 7.5, "detail": "loop"}],
    }

    class Host(TextualApp[None]):
        def compose(self):
            yield Widget(id="w")

    async def scenario():
        host = Host()
        async with host.run_test(size=SIZE):
            widget = host.query_one("#w", Widget)
            canary_row = sent_text(widget, 4.2, canary).plain
            assert "canary ssh_key_backup opened by claude" in canary_row
            assert "bits" not in canary_row
            detected_row = sent_text(widget, 4.2, detected).plain
            assert "claude" in detected_row and "7.5 bits" in detected_row

    _run(scenario)
