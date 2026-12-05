"""Tests for the live-TUI frame codec (card L1, items 1-9; list approved by Marios, Sat 5 Dec).

Interface these tests assume (from planning/L1-snapshot-codec.md):

- ``locard/tui_frame.py`` exports ``Frame`` (frozen dataclass: ts_ns, snapshot, payloads (a tuple),
  dropped_roots, dropped_payloads), ``FrameError(ValueError)``, ``encode_frame``, ``decode_frame``
  and the constants ``MAX_LINE_BYTES`` (1 MiB), ``MAX_ROOTS`` (64) and ``MAX_PAYLOADS`` (256).
- The frame JSON keys are v, ts_ns, dropped_roots, dropped_payloads, snapshot, payloads; the
  snapshot keys are events, enrolled_roots, live_roots, roots; a root's keys are key, identity,
  chain, ai_tool, total_bits, threshold_bits, evidence, loop, nodes (as in the card's example).
"""

from __future__ import annotations

import copy
import dataclasses
import json
import random
import time
from pathlib import Path

import pytest

from locard.detectors.agent_loop import LoopState
from locard.events import ProcKey
from locard.reader import replay
from locard.replaying import iter_replay, replay_pipeline
from locard.report import Evidence
from locard.snapshot import NodeSnapshot, RootSnapshot, Snapshot
from locard.tui_frame import (
    FRAME_VERSION,
    MAX_LINE_BYTES,
    MAX_PAYLOADS,
    MAX_ROOTS,
    Frame,
    FrameError,
    decode_frame,
    encode_frame,
)

EDR_ROOT = Path(__file__).resolve().parents[1]
GIF_SAMPLE = EDR_ROOT.parent / "eval" / "edr" / "samples" / "claude-gif-sample.ndjson"

T = 1_794_999_099_033_048_604


def _root(pid: int = 12616, **over) -> RootSnapshot:
    key = ProcKey(pid, 1_794_999_099_023_958_655)
    fields = dict(
        key=key,
        identity="claude",
        chain=("bash", "claude"),
        ai_tool="Claude Code",
        total_bits=7.5,
        threshold_bits=10.0,
        evidence=(Evidence("taint", 4.5, "customer export"),),
        loop=LoopState(s=1.2, h=4.0, window_count=3, last_alarm_s=None, last_alarm_ns=None),
        nodes=(NodeSnapshot(key, None, "claude"),),
    )
    fields.update(over)
    return RootSnapshot(**fields)


def _snap(*roots: RootSnapshot, events: int = 1987) -> Snapshot:
    return Snapshot(roots=tuple(roots), events=events, enrolled_roots=len(roots), live_roots=len(roots))


def _line(snapshot: Snapshot | None = None, payloads=(), **kw) -> bytes:
    return encode_frame(T, snapshot if snapshot is not None else _snap(_root()), payloads, **kw)


def _edited(edit) -> bytes:
    """A valid frame line with ``edit(obj)`` applied to its decoded JSON, re-encoded."""
    obj = json.loads(_line(payloads=[{"a": 1}]))
    edit(obj)
    return json.dumps(obj).encode()


def _roundtrip(snapshot: Snapshot, payloads=(), **kw) -> None:
    frame = decode_frame(encode_frame(T, snapshot, payloads, **kw))
    assert frame == Frame(
        T, snapshot, tuple(payloads), kw.get("dropped_roots", 0), kw.get("dropped_payloads", 0)
    )


def test_constants_match_the_card() -> None:
    assert MAX_LINE_BYTES == 1_048_576
    assert MAX_ROOTS == 64
    assert MAX_PAYLOADS == 256


# 1
def test_empty_snapshot_round_trips() -> None:
    """Card item 1."""
    _roundtrip(Snapshot(roots=(), events=0, enrolled_roots=0, live_roots=0))


# 2
@pytest.mark.skipif(not GIF_SAMPLE.exists(), reason=f"sample recording missing: {GIF_SAMPLE}")
def test_real_snapshots_round_trip() -> None:
    """Card item 2: the end and three points along the replay."""
    events = replay(GIF_SAMPLE)
    pipeline = replay_pipeline()
    items = list(iter_replay(events, pipeline))
    # iter_replay is lazy and drives the pipeline, so rerun to take snapshots at chosen indexes.
    pipeline = replay_pipeline()
    n = len(items)
    marks = {n // 4, n // 2, (3 * n) // 4, n - 1}
    taken = []
    for i, (ts, _ev, _out) in enumerate(iter_replay(events, pipeline)):
        if i in marks:
            taken.append((ts, pipeline.snapshot(ts)))
    assert len(taken) == 4
    assert any(s.roots for _, s in taken)
    for ts, snap in taken:
        assert decode_frame(encode_frame(ts, snap, [])).snapshot == snap


# 3
def test_floats_round_trip_exactly() -> None:
    """Card item 3."""
    root = _root(total_bits=0.1 + 0.2, threshold_bits=1 / 3, evidence=(Evidence("lineage", 2 / 3, "x"),))
    assert root.total_bits != 0.3
    _roundtrip(_snap(root))


# 4
def test_dropped_counters_round_trip_and_default_to_zero() -> None:
    """Card item 4a."""
    _roundtrip(_snap(_root()), dropped_roots=3, dropped_payloads=17)
    frame = decode_frame(_line())
    assert (frame.dropped_roots, frame.dropped_payloads) == (0, 0)


def test_none_fields_round_trip() -> None:
    """Card item 4b: loop, ai_tool, node parent None; last_alarm_* None and set."""
    key = ProcKey(1, 2)
    child = NodeSnapshot(ProcKey(3, 4), key, "bash")
    bare = _root(loop=None, ai_tool=None, nodes=(NodeSnapshot(key, None, "claude"), child))
    alarmed = _root(
        pid=99, loop=LoopState(s=0.0, h=4.0, window_count=0, last_alarm_s=5.25, last_alarm_ns=T)
    )
    _roundtrip(_snap(bare, alarmed))


# 5
def test_encoded_frame_is_one_line() -> None:
    """Card item 5: newlines in identities and payload strings are escaped."""
    root = _root(identity="a\nb", chain=("x\ny",), evidence=(Evidence("taint", 1.0, "l1\nl2"),))
    line = encode_frame(T, _snap(root), [{"msg": "p\nq\r\n"}])
    assert line.endswith(b"\n")
    assert line.count(b"\n") == 1
    assert decode_frame(line).payloads == ({"msg": "p\nq\r\n"},)


# 6
def _setitem(path: tuple, value) -> object:
    def edit(obj) -> None:
        for p in path[:-1]:
            obj = obj[p]
        obj[path[-1]] = value

    return edit


def _delitem(path: tuple) -> object:
    def edit(obj) -> None:
        for p in path[:-1]:
            obj = obj[p]
        del obj[path[-1]]

    return edit


R = ("snapshot", "roots", 0)
BAD_EDITS = {
    "v missing": _delitem(("v",)),
    "v is next": _setitem(("v",), FRAME_VERSION + 1),
    "root key length 1": _setitem(R + ("key",), [1]),
    "root key length 3": _setitem(R + ("key",), [1, 2, 3]),
    "root key has string": _setitem(R + ("key",), [1, "2"]),
    "node key has string": _setitem(R + ("nodes", 0, "key"), ["1", 2]),
    "negative events": _setitem(("snapshot", "events"), -1),
    "negative dropped_roots": _setitem(("dropped_roots",), -1),
    "negative dropped_payloads": _setitem(("dropped_payloads",), -1),
    "dropped_roots true": _setitem(("dropped_roots",), True),
    "dropped_payloads true": _setitem(("dropped_payloads",), True),
    "dropped_roots 1.0": _setitem(("dropped_roots",), 1.0),
    "dropped_payloads 1.0": _setitem(("dropped_payloads",), 1.0),
    "dropped_roots missing": _delitem(("dropped_roots",)),
    "dropped_payloads missing": _delitem(("dropped_payloads",)),
    "unknown detector": _setitem(R + ("evidence", 0, "detector"), "nope"),
    "extra top-level key": _setitem(("extra",), 1),
    "extra snapshot key": _setitem(("snapshot", "extra"), 1),
    "extra root key": _setitem(R + ("extra",), 1),
    "payload not an object": _setitem(("payloads", 0), [1]),
}


@pytest.mark.parametrize("name", BAD_EDITS)
def test_decoder_rejects_one_broken_thing(name: str) -> None:
    """Card item 6 (each bad line differs from a valid frame in exactly one place)."""
    with pytest.raises(FrameError):
        decode_frame(_edited(BAD_EDITS[name]))


@pytest.mark.parametrize("line", [b"\xff\xfe{}\n", b"not json\n", b"[1, 2]\n", b'"s"\n', b"1\n", b"null\n"])
def test_decoder_rejects_non_object_input(line: bytes) -> None:
    """Card item 6: invalid UTF-8, not JSON, JSON that is not an object."""
    with pytest.raises(FrameError):
        decode_frame(line)


def test_unedited_line_is_accepted() -> None:
    """Control for item 6: the helper's unedited line decodes."""
    assert decode_frame(_edited(lambda obj: None)).ts_ns == T


# 7
@pytest.mark.parametrize("bad", [float("inf"), float("-inf"), float("nan")])
def test_encoder_rejects_non_finite_floats(bad: float) -> None:
    """Card item 7a."""
    with pytest.raises(FrameError):
        _line(_snap(_root(total_bits=bad)))


def test_decoder_rejects_nan_literal() -> None:
    """Card item 7b: a line containing NaN."""
    obj = json.loads(_line())
    obj["snapshot"]["roots"][0]["total_bits"] = float("nan")
    line = json.dumps(obj).encode() + b"\n"  # json.dumps writes NaN by default
    assert b"NaN" in line
    with pytest.raises(FrameError):
        decode_frame(line)


# 8
def _padded(total: int) -> bytes:
    """A valid frame line padded with JSON whitespace to ``total`` bytes, newline included."""
    valid = _line().rstrip(b"\n")
    return valid + b" " * (total - len(valid) - 1) + b"\n"


def test_oversize_line_is_refused() -> None:
    """Card item 8a: a valid frame padded to MAX_LINE_BYTES + 1 bytes is refused (only the size
    check can refuse it: the JSON itself is valid); exactly MAX_LINE_BYTES is accepted."""
    over = _padded(MAX_LINE_BYTES + 1)
    assert len(over) == MAX_LINE_BYTES + 1
    with pytest.raises(FrameError):
        decode_frame(over)
    at_limit = _padded(MAX_LINE_BYTES)
    assert decode_frame(at_limit) == decode_frame(_line())


def test_too_many_roots_refused_by_encoder_and_decoder() -> None:
    """Card item 8b: 65 roots."""
    roots = [_root(pid=i + 1) for i in range(MAX_ROOTS + 1)]
    with pytest.raises(FrameError):
        _line(_snap(*roots))
    _roundtrip(_snap(*roots[:MAX_ROOTS]))  # the limit itself is fine

    def add_root(obj) -> None:
        base = obj["snapshot"]["roots"][0]
        obj["snapshot"]["roots"] = [{**copy.deepcopy(base), "key": [i + 1, 5]} for i in range(MAX_ROOTS + 1)]

    with pytest.raises(FrameError):
        decode_frame(_edited(add_root))


def test_too_many_payloads_refused_by_encoder_and_decoder() -> None:
    """Card item 8c: 257 payloads."""
    payloads = [{"i": i} for i in range(MAX_PAYLOADS + 1)]
    with pytest.raises(FrameError):
        _line(payloads=payloads)
    _roundtrip(_snap(_root()), payloads[:MAX_PAYLOADS])
    with pytest.raises(FrameError):
        decode_frame(_edited(_setitem(("payloads",), payloads)))


# 9
def test_random_mutations_only_raise_frame_error() -> None:
    """Card item 9: 200 seeded mutations (byte flips, truncations); fast."""
    rng = random.Random(0)
    valid = _line(payloads=[{"a": 1, "b": "x"}], dropped_roots=1)
    start = time.perf_counter()
    for _ in range(200):
        data = bytearray(valid)
        if rng.random() < 0.5:
            for _ in range(rng.randint(1, 4)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            mutated = bytes(data)
        else:
            mutated = bytes(data[: rng.randrange(len(data))])
        try:
            decode_frame(mutated)
        except FrameError:
            pass
    assert time.perf_counter() - start < 2.0
