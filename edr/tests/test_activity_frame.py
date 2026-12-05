"""Tests for L5 item 10: the frame codec carries the activity feed.

Card: planning/L5-activity-feed.md, "Revised test list", item 10 (decisions D1, D3).

Interface these tests pin (the implementer builds against it and never edits the tests):

- ``FRAME_VERSION`` in ``locard/tui_frame.py`` is bumped (today 1). Tests never write the number
  down: they use ``FRAME_VERSION`` and neighbours of it, so whichever of L5 and L8 merges second
  takes the next number.
- JSON: a root object gains the key ``"activity"``, an array (oldest first) of objects with exactly
  the keys ``ts_ns`` (int), ``kind`` (one of ``ACTIVITY_KINDS``), ``key`` ([pid, start_ns]),
  ``identity`` (str), ``text`` (str, at most ``MAX_ACTIVITY_CHARS`` characters) and ``label``
  (str of at most ``MAX_ACTIVITY_CHARS`` characters, or null). At most ``MAX_ACTIVITY_ITEMS`` items.
- ``decode_frame`` checks ``v`` BEFORE it checks any key set, so a frame of another version, even
  one with an extra top-level key (L8's ``freeze``) or without ``activity``, raises
  ``FrameError("unsupported frame version N")``.
- ``encode_frame`` and ``decode_frame`` apply the same limits; both raise only ``FrameError``.
- Defence in depth: the pipeline already sanitises item text, but the codec checks again. Both
  ``encode_frame`` and ``decode_frame`` refuse (``FrameError``) an item whose ``text``, ``label`` or
  ``identity`` holds a C0 control character, DEL, a C1 control character or a lone surrogate.
- A frame that would exceed ``MAX_LINE_BYTES`` is refused by the encoder with ``FrameError`` ("frame
  bytes exceeds the limit of N", the existing cap behaviour); the encoder never returns a longer line.
- Realistic worst case must FIT: 64 roots x 20 items with a 120-character multibyte ``text`` and a
  short label ("AI") stay under ``MAX_LINE_BYTES``. Escaping every non-ASCII character as ``\\uXXXX``
  (``ensure_ascii=True``) makes that frame about 1.1 MB, so the encoder has to write BMP and astral
  characters as UTF-8 and escape only what must be escaped. Lone surrogates elsewhere in a frame
  (a process identity from a surrogate-escaped name) must keep round-tripping as they do today.
- No error message may contain item text (the logs of the TUI socket print ``str(exc)``).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from locard.detectors.agent_loop import LoopState
from locard.events import ProcKey
from locard.reader import replay
from locard.detectors.agent_loop import AgentLoopDetector, load_agent_loop_config
from locard.pipeline import Pipeline
from locard.replaying import REPLAY_AGENT_ID, REPLAY_POLICY_VERSION, iter_replay
from locard.report import Evidence
from locard.snapshot import (
    ACTIVITY_KINDS,
    MAX_ACTIVITY_CHARS,
    MAX_ACTIVITY_ITEMS,
    ActivityItem,
    NodeSnapshot,
    RootSnapshot,
    Snapshot,
)
from locard.tui_frame import (
    FRAME_VERSION,
    MAX_LINE_BYTES,
    MAX_ROOTS,
    Frame,
    FrameError,
    decode_frame,
    encode_frame,
)

EDR_ROOT = Path(__file__).resolve().parents[1]
GIF_SAMPLE = EDR_ROOT.parent / "eval" / "edr" / "samples" / "claude-gif-sample.ndjson"

T = 1_794_999_099_033_048_604
KEY = ProcKey(12616, 1_794_999_099_023_958_655)


def _item(i: int = 0, **over) -> ActivityItem:
    fields = dict(
        ts_ns=T + i, kind="exec", key=ProcKey(300 + i, T - 5), identity="git",
        text=f"git status {i}", label=None,
    )
    fields.update(over)
    return ActivityItem(**fields)


def _root(pid: int = 12616, activity=None, **over) -> RootSnapshot:
    key = ProcKey(pid, 1_794_999_099_023_958_655)
    fields = dict(
        key=key, identity="claude", chain=("bash", "claude"), ai_tool="Claude Code",
        total_bits=7.5, threshold_bits=10.0, evidence=(Evidence("taint", 4.5, "customer export"),),
        loop=LoopState(s=1.2, h=4.0, window_count=3, last_alarm_s=None, last_alarm_ns=None),
        nodes=(NodeSnapshot(key, None, "claude"),),
    )
    if activity is not None:
        fields["activity"] = tuple(activity)
    fields.update(over)
    return RootSnapshot(**fields)


def _snap(*roots: RootSnapshot) -> Snapshot:
    return Snapshot(roots=tuple(roots), events=1987, enrolled_roots=len(roots), live_roots=len(roots))


def _line(*roots: RootSnapshot) -> bytes:
    return encode_frame(T, _snap(*(roots or (_root(activity=[_item(0), _item(1, label="AI")]),))), [])


def _edited(edit, line: bytes | None = None) -> bytes:
    obj = json.loads(line or _line())
    edit(obj)
    return json.dumps(obj).encode()


def _first_root(obj: dict) -> dict:
    return obj["snapshot"]["roots"][0]


# --- version -------------------------------------------------------------------------------------


def test_frame_version_was_bumped_past_the_activity_less_format() -> None:
    assert isinstance(FRAME_VERSION, int) and not isinstance(FRAME_VERSION, bool)
    assert FRAME_VERSION > 1  # version 1 had no activity key


def test_encoder_writes_the_current_version_and_the_activity_key() -> None:
    obj = json.loads(_line())
    assert obj["v"] == FRAME_VERSION
    items = _first_root(obj)["activity"]
    assert isinstance(items, list) and len(items) == 2
    assert set(items[0]) == {"ts_ns", "kind", "key", "identity", "text", "label"}
    assert items[0]["key"] == [300, T - 5]
    assert items[1]["label"] == "AI" and items[0]["label"] is None


@pytest.mark.parametrize("version_delta", [-1, 1, 5])
def test_other_versions_are_refused_with_the_version_message(version_delta: int) -> None:
    other = FRAME_VERSION + version_delta
    with pytest.raises(FrameError, match=rf"^unsupported frame version {other}$"):
        decode_frame(_edited(lambda obj: obj.__setitem__("v", other)))


def test_older_frame_without_activity_says_version_not_missing_keys() -> None:
    def old_format(obj: dict) -> None:
        obj["v"] = FRAME_VERSION - 1
        del _first_root(obj)["activity"]

    with pytest.raises(FrameError, match=rf"^unsupported frame version {FRAME_VERSION - 1}$"):
        decode_frame(_edited(old_format))


def test_newer_frame_with_an_extra_top_level_key_says_version_not_extra_keys() -> None:
    def newer(obj: dict) -> None:
        obj["v"] = FRAME_VERSION + 1
        obj["freeze"] = {"frozen": []}  # what L8 adds

    with pytest.raises(FrameError, match=rf"^unsupported frame version {FRAME_VERSION + 1}$") as err:
        decode_frame(_edited(newer))
    assert "missing or extra" not in str(err.value)


def test_current_version_with_an_extra_top_level_key_is_still_refused() -> None:
    with pytest.raises(FrameError):
        decode_frame(_edited(lambda obj: obj.__setitem__("freeze", {})))


# --- round trips ---------------------------------------------------------------------------------


def _roundtrip(snapshot: Snapshot) -> Frame:
    frame = decode_frame(encode_frame(T, snapshot, []))
    assert frame.snapshot == snapshot
    return frame


def test_root_without_activity_round_trips_as_an_empty_tuple() -> None:
    frame = _roundtrip(_snap(_root()))
    assert frame.snapshot.roots[0].activity == ()


def test_populated_activity_round_trips_with_labels_set_and_none() -> None:
    items = [
        _item(0, kind="exec", label=None),
        _item(1, kind="connect", text="api.anthropic.com:443", label="AI"),
        _item(2, kind="open", text="/home/dev/data/customers.csv", label="customer export"),
    ]
    frame = _roundtrip(_snap(_root(activity=items)))
    got = frame.snapshot.roots[0].activity
    assert isinstance(got, tuple) and got == tuple(items)
    assert all(isinstance(i, ActivityItem) and isinstance(i.key, ProcKey) for i in got)


def test_multibyte_and_escaped_text_round_trips() -> None:
    items = [_item(0, text="échappé → 日本 😀"), _item(1, text="\\x1b[2J shown, not sent raw")]
    _roundtrip(_snap(_root(activity=items)))


def test_every_kind_round_trips() -> None:
    _roundtrip(_snap(_root(activity=[_item(i, kind=k) for i, k in enumerate(ACTIVITY_KINDS)])))


def test_a_real_snapshot_with_activity_round_trips() -> None:
    assert GIF_SAMPLE.exists(), f"committed sample recording is missing: {GIF_SAMPLE}"
    events = replay(GIF_SAMPLE)
    cfg = EDR_ROOT / "config"  # explicit: LOCARD_CONFIG and a local lineage model cannot interfere
    pipeline = Pipeline(
        agent_id=REPLAY_AGENT_ID,
        policy_version=lambda: REPLAY_POLICY_VERSION,
        config_dir=cfg,
        detectors=(AgentLoopDetector(load_agent_loop_config(cfg / "agent_loop.toml")),),
    )
    for _ in iter_replay(events, pipeline):
        pass
    snap = pipeline.snapshot(events[-1].ts_ns)
    assert any(r.activity for r in snap.roots)
    assert decode_frame(encode_frame(events[-1].ts_ns, snap, [])).snapshot == snap


# --- limits: accepted at the cap, refused above it -----------------------------------------------


def test_twenty_items_and_120_character_text_and_label_are_accepted_by_both_sides() -> None:
    assert MAX_ACTIVITY_ITEMS == 20 and MAX_ACTIVITY_CHARS == 120
    full = [_item(i, text="é" * 120, label="l" * 120) for i in range(20)]
    _roundtrip(_snap(_root(activity=full)))


def _activity(obj: dict) -> list:
    return _first_root(obj)["activity"]


def _grow_to(n: int):
    def edit(obj: dict) -> None:
        items = _activity(obj)
        while len(items) < n:
            items.append(copy.deepcopy(items[0]))

    return edit


def _set_item(index: int, field: str, value):
    def edit(obj: dict) -> None:
        _activity(obj)[index][field] = value

    return edit


def _del_item(index: int, field: str):
    def edit(obj: dict) -> None:
        del _activity(obj)[index][field]

    return edit


BAD_DECODES = {
    "21 items": _grow_to(MAX_ACTIVITY_ITEMS + 1),
    "text of 121 characters": _set_item(0, "text", "x" * (MAX_ACTIVITY_CHARS + 1)),
    "label of 121 characters": _set_item(0, "label", "x" * (MAX_ACTIVITY_CHARS + 1)),
    "unknown kind": _set_item(0, "kind", "nope"),
    "kind not a string": _set_item(0, "kind", 5),
    "kind null": _set_item(0, "kind", None),
    "ts_ns a string": _set_item(0, "ts_ns", "1"),
    "ts_ns a float": _set_item(0, "ts_ns", 1.5),
    "ts_ns true": _set_item(0, "ts_ns", True),
    "ts_ns null": _set_item(0, "ts_ns", None),
    "key of one number": _set_item(0, "key", [1]),
    "key with a string": _set_item(0, "key", [1, "2"]),
    "key not an array": _set_item(0, "key", "1:2"),
    "identity not a string": _set_item(0, "identity", 5),
    "text not a string": _set_item(0, "text", 5),
    "text null": _set_item(0, "text", None),
    "label a number": _set_item(0, "label", 5),
    "label a list": _set_item(0, "label", ["AI"]),
    "item missing label": _del_item(0, "label"),
    "item missing text": _del_item(0, "text"),
    "item missing key": _del_item(0, "key"),
    "item with an extra key": _set_item(0, "extra", 1),
    "item not an object": lambda obj: _activity(obj).__setitem__(0, [1, 2]),
    "activity not an array": lambda obj: _first_root(obj).__setitem__("activity", "x"),
    "activity null": lambda obj: _first_root(obj).__setitem__("activity", None),
    "activity missing": lambda obj: _first_root(obj).pop("activity"),
}


@pytest.mark.parametrize("name", BAD_DECODES)
def test_decoder_refuses_one_broken_thing_in_the_activity(name: str) -> None:
    with pytest.raises(FrameError):
        decode_frame(_edited(BAD_DECODES[name]))


def test_decoder_control_edit_is_accepted() -> None:
    assert decode_frame(_edited(lambda obj: None)).snapshot.roots[0].activity[0].text == "git status 0"


BAD_ITEMS = {
    "21 items": [_item(i) for i in range(MAX_ACTIVITY_ITEMS + 1)],
    "text of 121 characters": [_item(text="x" * (MAX_ACTIVITY_CHARS + 1))],
    "label of 121 characters": [_item(label="x" * (MAX_ACTIVITY_CHARS + 1))],
    "unknown kind": [_item(kind="nope")],
    "ts_ns a string": [_item(ts_ns="1")],
    "ts_ns a float": [_item(ts_ns=1.5)],
    "ts_ns true": [_item(ts_ns=True)],
    "key not a ProcKey": [_item(key=None)],
    "identity a number": [_item(identity=5)],
    "text a number": [_item(text=5)],
    "label a number": [_item(label=5)],
}


@pytest.mark.parametrize("name", BAD_ITEMS)
def test_encoder_refuses_what_the_decoder_would_refuse(name: str) -> None:
    with pytest.raises(FrameError):
        encode_frame(T, _snap(_root(activity=BAD_ITEMS[name])), [])


def test_encoder_wraps_nothing_else_for_a_non_item() -> None:
    with pytest.raises(FrameError):
        encode_frame(T, _snap(_root(activity=("not an item",))), [])


# --- raw control characters and lone surrogates (defence in depth) -------------------------------

RAW_BAD = ["\x1b", "\x07", "\x00", "\r", "\n", "\t", "\x7f", "\x80", "\x9b", "\x9f", "\udcff", "\ud800", "\udfff"]


@pytest.mark.parametrize("field", ["text", "label", "identity"])
@pytest.mark.parametrize("bad", RAW_BAD, ids=lambda c: f"U+{ord(c):04X}")
def test_encoder_refuses_raw_control_characters_and_lone_surrogates(field: str, bad: str) -> None:
    item = _item(**{field: f"a{bad}b"})
    with pytest.raises(FrameError):
        encode_frame(T, _snap(_root(activity=[item])), [])


@pytest.mark.parametrize("field", ["text", "label", "identity"])
@pytest.mark.parametrize("bad", RAW_BAD, ids=lambda c: f"U+{ord(c):04X}")
def test_decoder_refuses_raw_control_characters_and_lone_surrogates(field: str, bad: str) -> None:
    with pytest.raises(FrameError):
        decode_frame(_edited(_set_item(0, field, f"a{bad}b")))


def test_escaped_text_and_printable_unicode_are_still_accepted() -> None:
    item = _item(text="\\x1b[2J \\xff é 日 😀 \\\\", label="é", identity="日本")
    _roundtrip(_snap(_root(activity=[item])))


# --- errors never carry item text ----------------------------------------------------------------

LEAK = "zqerr7f3a"
LEAKY_ITEMS = {
    "text too long": _item(text=LEAK + "x" * (MAX_ACTIVITY_CHARS + 1)),
    "label too long": _item(label=LEAK + "x" * (MAX_ACTIVITY_CHARS + 1)),
    "unknown kind": _item(kind=LEAK),
    "ts_ns a string": _item(ts_ns=LEAK),
    "identity with ESC": _item(identity=LEAK + "\x1b"),
    "text with ESC": _item(text=LEAK + "\x1b"),
    "label with ESC": _item(label=LEAK + "\x1b"),
}


@pytest.mark.parametrize("name", LEAKY_ITEMS)
def test_encoder_errors_do_not_contain_the_item_text(name: str) -> None:
    with pytest.raises(FrameError) as err:
        encode_frame(T, _snap(_root(activity=[LEAKY_ITEMS[name]])), [])
    assert LEAK not in str(err.value) and LEAK not in repr(err.value)


LEAKY_EDITS = {
    "text too long": _set_item(0, "text", LEAK + "x" * (MAX_ACTIVITY_CHARS + 1)),
    "label too long": _set_item(0, "label", LEAK + "x" * (MAX_ACTIVITY_CHARS + 1)),
    "unknown kind": _set_item(0, "kind", LEAK),
    "ts_ns a string": _set_item(0, "ts_ns", LEAK),
    "key with a string": _set_item(0, "key", [LEAK, 1]),
    "identity with ESC": _set_item(0, "identity", LEAK + "\x1b"),
    "text with ESC": _set_item(0, "text", LEAK + "\x1b"),
    "extra key": _set_item(0, LEAK, 1),
}


@pytest.mark.parametrize("name", LEAKY_EDITS)
def test_decoder_errors_do_not_contain_the_item_text(name: str) -> None:
    with pytest.raises(FrameError) as err:
        decode_frame(_edited(LEAKY_EDITS[name]))
    assert LEAK not in str(err.value) and LEAK not in repr(err.value)


# --- worst case ----------------------------------------------------------------------------------


def _full_frame(text: str, label: str) -> Snapshot:
    roots = [
        _root(pid=i + 1, activity=[_item(n, text=text, label=label) for n in range(MAX_ACTIVITY_ITEMS)])
        for i in range(MAX_ROOTS)
    ]
    return _snap(*roots)


def test_worst_case_ascii_frame_fits_and_round_trips() -> None:
    snap = _full_frame("a" * MAX_ACTIVITY_CHARS, "a" * MAX_ACTIVITY_CHARS)
    line = encode_frame(T, snap, [])
    assert len(line) <= MAX_LINE_BYTES
    assert decode_frame(line).snapshot == snap


@pytest.mark.parametrize("char", ["é", "日", "😀"])
def test_realistic_worst_case_multibyte_frame_fits_under_the_cap(char: str) -> None:
    """64 roots x 20 items x a 120-character multibyte text and the label "AI" must fit: writing
    every non-ASCII character as a \\uXXXX escape would make this frame about 1.1 MB (CJK) or
    1.8 MB (emoji) and the TUI would silently stop receiving frames."""
    snap = _full_frame(char * MAX_ACTIVITY_CHARS, "AI")
    line = encode_frame(T, snap, [])
    assert len(line) <= MAX_LINE_BYTES, f"{len(line)} bytes"
    assert line.count(b"\n") == 1 and line.endswith(b"\n")
    assert decode_frame(line).snapshot == snap


@pytest.mark.parametrize("char", ["日", "😀"])
def test_frame_over_the_cap_is_refused_by_the_size_limit_not_by_another_error(char: str) -> None:
    """Text AND label of 120 multibyte characters in every item: more than 1 MiB even as UTF-8."""
    snap = _full_frame(char * MAX_ACTIVITY_CHARS, char * MAX_ACTIVITY_CHARS)
    try:
        line = encode_frame(T, snap, [])
    except FrameError as err:
        assert "frame bytes exceeds the limit" in str(err)  # the size cap, not an encoding failure
        return
    assert len(line) <= MAX_LINE_BYTES
    assert decode_frame(line).snapshot == snap


def test_lone_surrogates_outside_the_activity_still_round_trip() -> None:
    """Regression guard for the encoder change above: a surrogate-escaped process name (what
    ``os.fsdecode`` makes of a non-UTF-8 byte) in a root identity or chain was fine before."""
    root = _root(identity="bad\udcffname", chain=("bash", "bad\udcffname"), activity=[_item()])
    _roundtrip(_snap(root))


def test_decoder_refuses_a_line_over_the_cap_even_with_valid_activity() -> None:
    line = _line().rstrip(b"\n")
    padded = line + b" " * (MAX_LINE_BYTES + 1 - len(line) - 1) + b"\n"
    assert len(padded) == MAX_LINE_BYTES + 1
    with pytest.raises(FrameError):
        decode_frame(padded)
