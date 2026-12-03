"""Tests for the terminal UI (T1c, tests 15-22): ``sentinel_edr tui <recording>``.

These tests are the spec. The implementer must not edit them.

Interface the tests assume
--------------------------
Module ``sentinel_edr.tui.app`` (the only place, with the rest of ``sentinel_edr/tui/``, that may
import Textual) provides::

    SentinelApp(recording: Path, speed: float | None = 1.0, config_dir: Path | None = None)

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
- ``snapshot: Snapshot | None``    the latest ``Pipeline.snapshot`` (``sentinel_edr.snapshot``).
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

CLI: ``python -m sentinel_edr tui RECORDING [--speed X]``. Importing ``sentinel_edr.__main__``
must not import Textual. If Textual is missing, ``tui`` prints ``pip install 'sentinel-edr[tui]'``
to stderr and exits with code 2; ``replay`` is unaffected.

Packaging: ``sentinel_edr.tui`` is in ``packages``, a ``tui`` extra lists ``textual``,
``tui.tcss`` is declared as package data of ``sentinel_edr.tui``, and the wheel contains
``sentinel_edr/tui/app.py`` and ``sentinel_edr/tui/tui.tcss``.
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

from sentinel_edr.reader import replay
from sentinel_edr.replaying import iter_replay, replay_pipeline
from tests.test_packaging import wheel_path  # noqa: F401  (P1 wheel fixture, reused by test 22)

EDR_ROOT = Path(__file__).resolve().parents[1]
GIF_SAMPLE = EDR_ROOT.parent / "eval" / "edr" / "samples" / "claude-gif-sample.ndjson"
SIZE = (100, 30)  # the GIF size: what is cut off here is cut off in the README
TIMEOUT_S = 40.0
HINT = "pip install 'sentinel-edr[tui]'"


# ---------------------------------------------------------------- helpers


def _app_class():
    """The app class, or skip when Textual (or the implementation's Textual import) is missing."""
    pytest.importorskip("textual")
    from sentinel_edr.tui.app import SentinelApp

    return SentinelApp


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
    """Independent replay through ``sentinel_edr.replaying``; its snapshot at ``now_ns``.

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
            await pilot.press("q")
            await pilot.pause(0.3)
        assert not app.is_running
        assert app.return_code in (0, None)

    _run(finished_stays_open)
    _run(quits_on_q)


def _run_main_without_textual(*argv: str) -> subprocess.CompletedProcess[str]:
    """Run ``sentinel_edr.__main__.main(argv)`` in a fresh interpreter where Textual is missing."""
    code = (
        "import sys\n"
        "sys.modules['textual'] = None  # any 'import textual...' now raises ImportError\n"
        "from sentinel_edr.__main__ import main\n"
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
        [sys.executable, "-m", "sentinel_edr", "replay", str(GIF_SAMPLE), "--json"],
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
            "import sys; import sentinel_edr.__main__; "
            "raise SystemExit(1 if 'textual' in sys.modules else 0)",
        ],
        cwd=EDR_ROOT,
        env={**os.environ, "PYTHONPATH": str(EDR_ROOT)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, "sentinel_edr.__main__ imports textual at import time"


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
    assert "sentinel_edr.tui" in setuptools["packages"]
    assert "tui.tcss" in setuptools["package-data"]["sentinel_edr.tui"]
    tui_extra = pyproject["project"]["optional-dependencies"]["tui"]
    assert any(req.lower().startswith("textual") for req in tui_extra)
    assert pyproject["project"]["dependencies"] == []  # Textual stays optional

    with zipfile.ZipFile(wheel_path) as zf:
        members = set(zf.namelist())
    assert "sentinel_edr/tui/app.py" in members
    assert "sentinel_edr/tui/tui.tcss" in members


def test_22_only_the_tui_package_imports_textual():
    pattern = re.compile(r"^\s*(?:from\s+textual\b|import\s+textual\b)", re.MULTILINE)
    offenders = [
        str(path.relative_to(EDR_ROOT))
        for path in (EDR_ROOT / "sentinel_edr").rglob("*.py")
        if "tui" not in path.relative_to(EDR_ROOT / "sentinel_edr").parts[:1]
        and pattern.search(path.read_text(encoding="utf-8"))
    ]
    assert offenders == []
