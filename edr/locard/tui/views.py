"""Format display-safe snapshot and payload text with the shared terminal palette."""

from __future__ import annotations

from collections.abc import Iterable, Set
from math import exp, fsum

from rich.style import Style
from rich.text import Text
from textual.widget import Widget
from textual.widgets import Static

from locard.events import ProcKey
from locard.snapshot import MAX_SNAPSHOT_NODES, NodeSnapshot, RootSnapshot, Snapshot
from locard.sources import NS_PER_S

# T1c design caps the horizontal meter.
METER_WIDTH = 44
METER_CAP = 2.5  # Leave 60% of the bar for evidence beyond the threshold.
SOLID = "█▓▰▮▥▨"
SPARK = "▁▂▃▄▅▆▇█"
EVIDENCE_LABEL = "Evidence  "
LOOP_LABEL = "Loop      "
EASE_TAU_S = 0.12  # P9 leaves about 10% of the change after 0.28 s.
EASE_SNAP = 0.01  # P9 snaps below the precision of the printed bits.
EVENT_MARKS = {
    "taint_flow": "→",
    "agent_detected": "◆",
    "canary_touch": "◇",
    "local_model": "▪",
    "freeze": "⏸",
}


class Palette(Static):
    """Expose TCSS colors for styled spans in text renderables."""

    COMPONENT_CLASSES = {"quiet", "rule", "trace", "signal"}


def sent_title_text(widget: Palette, dropped: int) -> Text:
    text = Text("Sent", no_wrap=True, overflow="ellipsis")
    if dropped:
        indicator = Text(f"⋯ {dropped} dropped", style=widget.get_component_rich_style("quiet"))
        gap = max(2, widget.size.width - text.cell_len - indicator.cell_len)
        text.append(" " * gap)
        text.append(indicator)
    return text


def agents_text(
    widget: Palette,
    roots: tuple[RootSnapshot, ...],
    selected_key: ProcKey | None,
    frozen: Set[ProcKey] = frozenset(),
    *,
    height: int | None = None,
) -> Text:
    quiet = widget.get_component_rich_style("quiet")
    trace = widget.get_component_rich_style("trace")
    text = Text(no_wrap=True, overflow="ellipsis")
    freeze_mark = f" {EVENT_MARKS['freeze']}"
    for root in roots:
        selected = root.key == selected_key
        style = quiet if root.total_bits == 0 else trace
        text.append("› " if selected else "  ", style)
        text.append(root.identity, style + Style(bold=True) if selected else style)
        if root.key in frozen:
            text.append(freeze_mark, style)
        text.append("\n")
        if not selected:
            continue
        rows, depth = _tree_rows(root)
        available = widget.size.height if height is None else height
        # Reserve a line for each root, the summary, and the overflow count if needed.
        limit = max(0, available - len(roots) - 1)
        if len(root.nodes) - 1 > limit:
            limit = max(0, limit - 1)
        visible = rows[:limit]
        for node, branch in visible:
            text.append(branch, quiet)
            suffix = freeze_mark if node.key in frozen else ""
            text.append(f"{node.identity}{suffix}\n", style)
        hidden = len(root.nodes) - 1 - len(visible)
        if hidden > 0:
            text.append(f"  +{hidden} more\n", quiet)
        _append_tree_summary(text, len(root.nodes), depth, quiet)
    if not roots:
        text.append("No enrolled agents", quiet)
    text.rstrip()
    return text


def _tree_rows(root: RootSnapshot) -> tuple[list[tuple[NodeSnapshot, str]], int]:
    # Snapshot descendants have no display order. Visit siblings in process start order.
    children = sorted(root.nodes[1:], key=lambda node: (node.key.start_ns, node.key.pid))
    by_parent: dict[ProcKey | None, list[NodeSnapshot]] = {}
    for node in children:
        by_parent.setdefault(node.parent, []).append(node)
    rows = []
    depth = 1
    seen = {root.key}
    todo = [(node, "", 2) for node in reversed(by_parent.get(root.key, []))]
    while todo:
        node, indent, level = todo.pop()
        if node.key in seen:
            continue
        seen.add(node.key)
        last = node is by_parent[node.parent][-1]
        rows.append((node, indent + ("└ " if last else "├ ")))
        depth = max(depth, level)
        prefix = indent + ("  " if last else "│ ")
        todo.extend((child, prefix, level + 1) for child in reversed(by_parent.get(node.key, [])))
    return rows, depth


def _append_tree_summary(text: Text, count: int, depth: int, quiet: Style) -> None:
    text.append(f"{count}+" if count == MAX_SNAPSHOT_NODES else str(count))
    text.append(" processes, ", quiet)
    text.append(str(depth))
    text.append(" levels\n", quiet)


def ease(shown: float, target: float, dt_s: float, tau_s: float = EASE_TAU_S) -> float:
    """Move the drawn value toward its target for the elapsed wall time."""
    if dt_s <= 0:
        return shown
    result = target + (shown - target) * exp(-dt_s / tau_s)
    if abs(result - target) < EASE_SNAP:
        return target
    # Keep rounding at either end inside the range.
    return min(max(result, min(shown, target)), max(shown, target))


def evidence_text(
    widget: Palette,
    root: RootSnapshot | None,
    history: Iterable[tuple[float, bool]],
    first_ns: int,
    *,
    shown_bits: float | None = None,
    newest_progress: float = 1.0,
    totals: Iterable[float] = (),
    crossed_ns: int | None = None,
    snapshot_ns: int | None = None,
) -> Text:
    quiet = widget.get_component_rich_style("quiet")
    rule = widget.get_component_rich_style("rule")
    signal = widget.get_component_rich_style("signal")
    text = Text("Evidence", no_wrap=True, overflow="ellipsis")
    text.stylize(quiet)
    if root is None:
        text.append(f"\n\n{LOOP_LABEL}no turns yet", quiet)
        return text

    total, threshold = root.total_bits, root.threshold_bits
    ratio = total / threshold
    crossed = ratio >= 1
    label = signal + Style(bold=True) if crossed else signal
    text.append("   ")
    text.append(f"{total:.1f} of {threshold:.1f} bits", label)
    if ratio > METER_CAP:
        text.append("   ")
        text.append(f"▸ {ratio:.1f}x", signal)
    text.append("\n")

    bits: dict[str, float] = {}
    for item in root.evidence:
        bits[item.detector] = bits.get(item.detector, 0) + item.bits
    # Snapshots carry the strongest entries. The meter accounts for any remaining bits.
    remainder = total - fsum(bits.values())
    if remainder >= 0.05:
        bits["other"] = remainder
    glyphs = {detector: SOLID[i] if crossed else "░" for i, detector in enumerate(bits)}
    width = max(1, min(METER_WIDTH, widget.size.width - 1))
    marker = round(width / METER_CAP)
    shown_ratio = ratio if shown_bits is None else shown_bits / threshold
    filled = round(max(0.0, min(shown_ratio, METER_CAP)) / METER_CAP * width)
    bar = Text()
    edge = 0
    cumulative = 0.0
    for detector, bit_count in bits.items():
        cumulative += bit_count
        end = min(filled, round(cumulative / total * filled)) if total > 0 else 0
        bar.append(glyphs[detector] * (end - edge), signal)
        edge = end
    if total == 0 and filled:
        # The meter can still be shrinking after all the evidence has decayed.
        bar.append("░" * filled, signal)
        edge = filled
    bar.append("─" * (width - edge), rule)
    # Insert the threshold in its own cell so it never hides a filled cell.
    text.append(bar[:marker])
    text.append("│", signal)
    text.append(bar[marker:])
    text.append("\n")

    rows = [(item.detector, f"{item.bits:.1f} bits", item.detail) for item in root.evidence]
    if "other" in bits:
        rows.append(("other", f"{remainder:.1f} bits", ""))
    names = {detector: detector.replace("_", " ") for detector in bits}
    # Keep the detail column still as the usual detector labels and scores come and go.
    name_width = max(len("agent loop"), max(map(len, names.values()), default=0))
    bits_width = max(len("00.0 bits"), max((len(score) for _, score, _ in rows), default=0))
    for detector, score, detail in rows:
        # Keep padding outside the start of the next colored SVG text run.
        padding = " " * (1 + bits_width - len(score))
        text.append(f"{glyphs[detector]} {names[detector]:<{name_width}}{padding}", quiet)
        text.append(f"{score} ", signal)
        text.append(f"{detail}\n")

    text.append("\n")
    text.append(_trace_rows(widget, root, history, totals, first_ns, crossed_ns, newest_progress))
    if snapshot_ns is not None:
        text.append(_origin_lines(root, snapshot_ns, quiet))
    return text


def _spark_cell(value: float, scale: float) -> str:
    fraction = min(1.0, max(0.0, value / scale)) if scale else 0.0
    return SPARK[round(fraction * (len(SPARK) - 1))]


def _sparkline(points: list[float], width: int, minimum_scale: float = 0.0) -> str:
    scale = max(minimum_scale, max(points, default=0.0))
    return "".join(_spark_cell(point, scale) for point in points[-width:]) if width > 0 else ""


def _trace_rows(
    widget: Palette,
    root: RootSnapshot,
    history: Iterable[tuple[float, bool]],
    totals: Iterable[float],
    first_ns: int,
    crossed_ns: int | None,
    newest_progress: float,
) -> Text:
    quiet = widget.get_component_rich_style("quiet")
    trace = widget.get_component_rich_style("trace")
    signal = widget.get_component_rich_style("signal")
    evidence_suffix = Text(f"  ┄ {root.threshold_bits:.1f}", style=signal)
    if crossed_ns is not None:
        elapsed = (crossed_ns - first_ns) / NS_PER_S
        evidence_suffix.append(f"  crossed at +{elapsed:.1f} s", quiet)

    loop = root.loop
    loop_suffix = Text()
    if loop is not None:
        loop_suffix.append(f"  S {loop.s:.1f} / h {loop.h:.1f}", quiet)
        if loop.last_alarm_s is not None and loop.last_alarm_ns is not None:
            elapsed = (loop.last_alarm_ns - first_ns) / NS_PER_S
            loop_suffix.append(f"  alarm {loop.last_alarm_s:.1f} at +{elapsed:.1f} s", signal)
    suffix_width = max(evidence_suffix.cell_len, loop_suffix.cell_len)
    width = max(1, widget.size.width - len(EVIDENCE_LABEL) - suffix_width)

    text = Text()
    values = list(totals)
    if values:
        text.append(EVIDENCE_LABEL, quiet)
        text.append(_sparkline(values, width, root.threshold_bits), trace)
        text.append(evidence_suffix)
        text.append("\n")
    text.append(LOOP_LABEL, quiet)
    if loop is None:
        text.append("no turns yet", quiet)
        return text

    # Interpolate before trimming so a hidden previous point still sets the start.
    points = list(history)
    if points and newest_progress < 1.0:
        value, is_alarm = points[-1]
        prev = points[-2][0] if len(points) > 1 else 0.0
        points[-1] = (prev + (value - prev) * max(0.0, newest_progress), is_alarm)
    scale = max(loop.h, loop.last_alarm_s or 0.0)
    for s, is_alarm in points[-width:]:
        text.append(_spark_cell(s, scale), signal if is_alarm else trace)
    text.append(loop_suffix)
    return text


def _origin_lines(root: RootSnapshot, snapshot_ns: int, quiet: Style) -> Text:
    age = max(0, snapshot_ns - root.key.start_ns) / NS_PER_S
    if age < 60:
        started = f"{age:.1f} s"
    else:
        minutes, seconds = divmod(int(age), 60)
        started = f"{minutes} m {seconds} s"
    text = Text("\n\n")
    text.append("Launched  ", quiet)
    text.append(" → ".join(root.chain))
    text.append("\nVendor  ", quiet)
    text.append(root.ai_tool or "unknown")
    text.append("  started ", quiet)
    text.append(started)
    text.append(" ago", quiet)
    return text


def sensor_text(
    widget: Palette,
    snapshot: Snapshot | None,
    events_s: float,
    event_rates: Iterable[float],
    *,
    speed: float | None = None,
    frames_s: int | None = None,
    dropped: int = 0,
) -> Text:
    quiet = widget.get_component_rich_style("quiet")
    trace = widget.get_component_rich_style("trace")
    text = Text("Sensor\n", no_wrap=True, overflow="ellipsis")
    text.stylize(quiet)
    rate = Text("events/s  ")
    rate.stylize(quiet)
    rate.append(f"{events_s:.0f}")
    text.append(rate)
    width = widget.size.width - rate.cell_len - 2
    spark = _sparkline(list(event_rates), width)
    if spark:
        text.append("  " + spark, trace)
    enrolled = snapshot.enrolled_roots if snapshot is not None else 0
    live = snapshot.live_roots if snapshot is not None else 0
    text.append("\nroots  ", quiet)
    text.append(str(enrolled))
    text.append(" enrolled  ", quiet)
    text.append(str(live))
    text.append(" live", quiet)
    if frames_s is None:
        text.append("\nreplay  ", quiet)
        text.append(f"×{speed:g}" if speed is not None else "max speed")
    else:
        text.append("\nframes  ", quiet)
        text.append(f"{frames_s}/s  {dropped}")
        text.append(" dropped", quiet)
    return text


def _sent_prefix(widget: Widget, elapsed: float, kind: str, label: str) -> Text:
    quiet = widget.get_component_rich_style("quiet")
    signal = widget.get_component_rich_style("signal")
    clock = f"{elapsed:+.1f} s"
    text = Text()
    text.append(f"{clock:<7}", quiet)
    text.append(" ")
    # Give the type its own column even when an SVG renderer uses a fallback glyph.
    text.append(f"{EVENT_MARKS[kind]} ", signal)
    text.append(label, signal)
    text.append(" ")
    return text


def sent_text(widget: Widget, elapsed: float, payload: dict) -> Text:
    kind = payload["event_type"]
    text = _sent_prefix(widget, elapsed, kind, kind)
    if kind == "taint_flow":
        detail = payload["evidence"][0]["detail"]
        domain = payload["domain"]
        text.append(detail if detail.endswith(domain) else f"{detail} → {domain}")
    elif kind == "canary_touch":
        text.append(payload["evidence"][0]["detail"])
    else:
        bits = fsum(item["bits"] for item in payload["evidence"])
        text.append(payload["process"], widget.get_component_rich_style("trace"))
        text.append("  ")
        text.append(f"{bits:.1f} bits", widget.get_component_rich_style("signal"))
    return text


def freeze_text(
    widget: Widget, elapsed: float, identity: str, protected: bool, *, live: bool = False,
) -> Text:
    label = "freeze refused" if protected else "freeze"
    text = _sent_prefix(widget, elapsed, "freeze", label)
    text.append(identity, widget.get_component_rich_style("trace"))
    if live:
        detail = "SIGSTOP sent by the sensor"
    else:
        detail = "protected" if protected else "SIGSTOP, simulated: replay sends no signals"
    text.append(f"  {detail}")
    return text
