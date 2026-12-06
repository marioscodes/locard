"""Encode and decode live TUI frames.

What: one JSON line carries the pipeline clock, a snapshot with local activity,
wire payloads and the sensor's drop counts.

Why: explicit field mappings keep the shared format independent of dataclass
layout. Size limits bound each tick, and FrameError lets the TUI handle bad input.
"""

from __future__ import annotations

import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import NoReturn

from locard.detectors.agent_loop import LoopState
from locard.events import ProcKey
from locard.report import Evidence
from locard.snapshot import (
    ACTIVITY_KINDS,
    MAX_ACTIVITY_CHARS,
    MAX_ACTIVITY_ITEMS,
    UNSAFE_ACTIVITY_CHARS,
    ActivityItem,
    NodeSnapshot,
    RootSnapshot,
    Snapshot,
)

# L1 bounds the bytes processed per frame, including the newline.
MAX_LINE_BYTES = 1_048_576
# L1 bounds the number of process trees sent per tick.
MAX_ROOTS = 64
# L1 bounds the number of new payloads sent per tick.
MAX_PAYLOADS = 256
# L5 adds the required activity field to each root.
FRAME_VERSION = 2


class FrameError(ValueError):
    """A frame could not be encoded or decoded."""


@dataclass(frozen=True)
class Frame:
    """The snapshot and new payloads received for one tick."""

    ts_ns: int
    snapshot: Snapshot
    payloads: tuple[dict, ...]
    dropped_roots: int
    dropped_payloads: int


def _check_limit(size: int, limit: int, field: str) -> None:
    if size > limit:
        raise FrameError(f"{field} exceeds the limit of {limit}")


def _integer(value: object, field: str) -> int:
    if type(value) is not int:
        raise FrameError(f"{field} must be an integer")
    return value


def _counter(value: object, field: str) -> int:
    count = _integer(value, field)
    if count < 0:
        raise FrameError(f"{field} must be non-negative")
    return count


def _number(value: object, field: str) -> float:
    # Keep integer JSON numbers as integers so large values retain their precision.
    if type(value) is int or type(value) is float:
        return value
    raise FrameError(f"{field} must be a number")


def _string(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise FrameError(f"{field} must be a string")
    return value


def _object(value: object, field: str, keys: set[str] | None = None) -> dict[str, object]:
    if not isinstance(value, dict):
        raise FrameError(f"{field} must be an object")
    if keys is None:
        if any(not isinstance(key, str) for key in value):
            raise FrameError(f"{field} keys must be strings")
    elif value.keys() != keys:
        raise FrameError(f"{field} has missing or extra keys")
    return value


def _array(value: object, field: str) -> list[object]:
    if not isinstance(value, list):
        raise FrameError(f"{field} must be an array")
    return value


def _reject_constant(token: str) -> NoReturn:
    raise FrameError(f"{token} is not a JSON number")


def _parse_float(token: str) -> float:
    value = float(token)
    # An ordinary JSON exponent can overflow even without an Infinity token.
    if not math.isfinite(value):
        raise FrameError("JSON number exceeds the finite float range")
    return value


def _encode_key(key: ProcKey) -> list[int]:
    return [_integer(key.pid, "pid"), _integer(key.start_ns, "start_ns")]


def _decode_key(value: object) -> ProcKey:
    pair = _array(value, "process key")
    if len(pair) != 2:
        raise FrameError("process key must contain a PID and start time")
    return ProcKey(_integer(pair[0], "pid"), _integer(pair[1], "start_ns"))


def _encode_evidence(item: Evidence) -> dict[str, object]:
    return {
        "detector": _string(item.detector, "detector"),
        "bits": _number(item.bits, "bits"),
        "detail": _string(item.detail, "detail"),
    }


def _decode_evidence(value: object) -> Evidence:
    item = _object(value, "evidence item", {"detector", "bits", "detail"})
    return Evidence(
        detector=_string(item["detector"], "detector"),
        bits=_number(item["bits"], "bits"),
        detail=_string(item["detail"], "detail"),
    )


def _encode_loop(loop: LoopState | None) -> dict[str, object] | None:
    if loop is None:
        return None
    return {
        "s": _number(loop.s, "s"),
        "h": _number(loop.h, "h"),
        "window_count": _counter(loop.window_count, "window_count"),
        "last_alarm_s": None if loop.last_alarm_s is None else _number(loop.last_alarm_s, "last_alarm_s"),
        "last_alarm_ns": None if loop.last_alarm_ns is None else _integer(loop.last_alarm_ns, "last_alarm_ns"),
    }


def _decode_loop(value: object) -> LoopState | None:
    if value is None:
        return None
    loop = _object(value, "loop", {"s", "h", "window_count", "last_alarm_s", "last_alarm_ns"})
    last_alarm_s = loop["last_alarm_s"]
    last_alarm_ns = loop["last_alarm_ns"]
    return LoopState(
        s=_number(loop["s"], "s"),
        h=_number(loop["h"], "h"),
        window_count=_counter(loop["window_count"], "window_count"),
        last_alarm_s=None if last_alarm_s is None else _number(last_alarm_s, "last_alarm_s"),
        last_alarm_ns=None if last_alarm_ns is None else _integer(last_alarm_ns, "last_alarm_ns"),
    )


def _encode_node(node: NodeSnapshot) -> dict[str, object]:
    return {
        "key": _encode_key(node.key),
        "parent": None if node.parent is None else _encode_key(node.parent),
        "identity": _string(node.identity, "node identity"),
    }


def _decode_node(value: object) -> NodeSnapshot:
    node = _object(value, "node", {"key", "parent", "identity"})
    parent = node["parent"]
    return NodeSnapshot(
        key=_decode_key(node["key"]),
        parent=None if parent is None else _decode_key(parent),
        identity=_string(node["identity"], "node identity"),
    )


def _activity_kind(value: object) -> str:
    kind = _string(value, "activity kind")
    if kind not in ACTIVITY_KINDS:
        raise FrameError("unknown activity kind")
    return kind


def _activity_string(value: object, field: str, *, limit: int | None = None) -> str:
    text = _string(value, field)
    if limit is not None:
        _check_limit(len(text), limit, field)
    if UNSAFE_ACTIVITY_CHARS.search(text):
        raise FrameError(f"{field} contains an unsafe character")
    return text


def _activity_label(value: object) -> str | None:
    return None if value is None else _activity_string(value, "activity label", limit=MAX_ACTIVITY_CHARS)


def _encode_activity(item: ActivityItem) -> dict[str, object]:
    if not isinstance(item, ActivityItem) or not isinstance(item.key, ProcKey):
        raise FrameError("activity item must have a process key")
    return {
        "ts_ns": _integer(item.ts_ns, "activity ts_ns"),
        "kind": _activity_kind(item.kind),
        "key": _encode_key(item.key),
        "identity": _activity_string(item.identity, "activity identity", limit=MAX_ACTIVITY_CHARS),
        "text": _activity_string(item.text, "activity text", limit=MAX_ACTIVITY_CHARS),
        "label": _activity_label(item.label),
    }


def _decode_activity(value: object) -> ActivityItem:
    item = _object(value, "activity item", {"ts_ns", "kind", "key", "identity", "text", "label"})
    return ActivityItem(
        ts_ns=_integer(item["ts_ns"], "activity ts_ns"),
        kind=_activity_kind(item["kind"]),
        key=_decode_key(item["key"]),
        identity=_activity_string(item["identity"], "activity identity", limit=MAX_ACTIVITY_CHARS),
        text=_activity_string(item["text"], "activity text", limit=MAX_ACTIVITY_CHARS),
        label=_activity_label(item["label"]),
    )


def _encode_root(root: RootSnapshot) -> dict[str, object]:
    if not isinstance(root.activity, (list, tuple)):
        raise FrameError("activity must be an array")
    _check_limit(len(root.activity), MAX_ACTIVITY_ITEMS, "activity items")
    return {
        "key": _encode_key(root.key),
        "identity": _string(root.identity, "root identity"),
        "chain": [_string(identity, "chain identity") for identity in root.chain],
        "ai_tool": None if root.ai_tool is None else _string(root.ai_tool, "ai_tool"),
        "total_bits": _number(root.total_bits, "total_bits"),
        "threshold_bits": _number(root.threshold_bits, "threshold_bits"),
        "evidence": [_encode_evidence(item) for item in root.evidence],
        "loop": _encode_loop(root.loop),
        "nodes": [_encode_node(node) for node in root.nodes],
        "activity": [_encode_activity(item) for item in root.activity],
    }


def _decode_root(value: object) -> RootSnapshot:
    root = _object(value, "root", {
        "key", "identity", "chain", "ai_tool", "total_bits", "threshold_bits", "evidence", "loop", "nodes",
        "activity",
    })
    ai_tool = root["ai_tool"]
    activity = _array(root["activity"], "activity")
    _check_limit(len(activity), MAX_ACTIVITY_ITEMS, "activity items")
    return RootSnapshot(
        key=_decode_key(root["key"]),
        identity=_string(root["identity"], "root identity"),
        chain=tuple(_string(identity, "chain identity") for identity in _array(root["chain"], "chain")),
        ai_tool=None if ai_tool is None else _string(ai_tool, "ai_tool"),
        total_bits=_number(root["total_bits"], "total_bits"),
        threshold_bits=_number(root["threshold_bits"], "threshold_bits"),
        evidence=tuple(_decode_evidence(item) for item in _array(root["evidence"], "evidence")),
        loop=_decode_loop(root["loop"]),
        nodes=tuple(_decode_node(node) for node in _array(root["nodes"], "nodes")),
        activity=tuple(_decode_activity(item) for item in activity),
    )


def _encode_snapshot(snapshot: Snapshot) -> dict[str, object]:
    _check_limit(len(snapshot.roots), MAX_ROOTS, "roots")
    return {
        "events": _counter(snapshot.events, "events"),
        "enrolled_roots": _counter(snapshot.enrolled_roots, "enrolled_roots"),
        "live_roots": _counter(snapshot.live_roots, "live_roots"),
        "roots": [_encode_root(root) for root in snapshot.roots],
    }


def _decode_snapshot(value: object) -> Snapshot:
    snapshot = _object(value, "snapshot", {"events", "enrolled_roots", "live_roots", "roots"})
    roots = _array(snapshot["roots"], "roots")
    _check_limit(len(roots), MAX_ROOTS, "roots")
    return Snapshot(
        events=_counter(snapshot["events"], "events"),
        enrolled_roots=_counter(snapshot["enrolled_roots"], "enrolled_roots"),
        live_roots=_counter(snapshot["live_roots"], "live_roots"),
        roots=tuple(_decode_root(root) for root in roots),
    )


def encode_frame(
    ts_ns: int,
    snapshot: Snapshot,
    payloads: Sequence[dict],
    *,
    dropped_roots: int = 0,
    dropped_payloads: int = 0,
) -> bytes:
    """Write one newline-terminated JSON frame or raise FrameError."""
    try:
        _check_limit(len(payloads), MAX_PAYLOADS, "payloads")
        frame = {
            "v": FRAME_VERSION,
            "ts_ns": _integer(ts_ns, "ts_ns"),
            "dropped_roots": _counter(dropped_roots, "dropped_roots"),
            "dropped_payloads": _counter(dropped_payloads, "dropped_payloads"),
            "snapshot": _encode_snapshot(snapshot),
            "payloads": [_object(payload, "payload") for payload in payloads],
        }
        # Keep Unicode compact and escape any surrogates left in legacy fields.
        body = json.dumps(frame, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        line = body.encode("utf-8", "backslashreplace") + b"\n"
        _check_limit(len(line), MAX_LINE_BYTES, "frame bytes")
        return line
    except FrameError:
        raise
    except Exception:
        pass
    # Underlying encoder and parser errors can carry private frame data.
    raise FrameError("could not encode frame")


def decode_frame(line: bytes) -> Frame:
    """Read and validate a JSON frame or raise FrameError."""
    try:
        _check_limit(len(line), MAX_LINE_BYTES, "frame bytes")
        value = json.loads(line.decode("utf-8"), parse_constant=_reject_constant, parse_float=_parse_float)
        frame = _object(value, "frame")
        version = _integer(frame.get("v"), "v")
        if version != FRAME_VERSION:
            raise FrameError(f"unsupported frame version {version}")
        _object(frame, "frame", {"v", "ts_ns", "dropped_roots", "dropped_payloads", "snapshot", "payloads"})
        payloads = _array(frame["payloads"], "payloads")
        _check_limit(len(payloads), MAX_PAYLOADS, "payloads")
        return Frame(
            ts_ns=_integer(frame["ts_ns"], "ts_ns"),
            snapshot=_decode_snapshot(frame["snapshot"]),
            payloads=tuple(_object(payload, "payload") for payload in payloads),
            dropped_roots=_counter(frame["dropped_roots"], "dropped_roots"),
            dropped_payloads=_counter(frame["dropped_payloads"], "dropped_payloads"),
        )
    except FrameError:
        raise
    except Exception:
        pass
    raise FrameError("could not decode frame")
