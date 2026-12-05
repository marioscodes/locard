"""Format display-safe snapshot and payload text with the shared terminal palette."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Set
from itertools import pairwise
from math import exp, fsum

from rich.cells import cell_len, get_character_cell_size
from rich.color import Color, blend_rgb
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
# L6 display timings, chosen by design.
CROSS_FLASH_S = 0.6
FADE_IN_S = 0.3
FREEZE_SHIMMER_S = 0.5
SPARK_SCROLL_S = 0.25
EVENT_MARKS = {
    "taint_flow": "→",
    "agent_detected": "◆",
    "canary_touch": "◇",
    "local_model": "▪",
    "freeze": "⏸",
}


def flash_phase(elapsed_s: float) -> str:
    """Return one of the two L6 flash pulses or the settled phase."""
    return _flash_phase(elapsed_s, 0.0)


def _flash_phase(now_s: float, start_s: float) -> str:
    # Compare clock deadlines directly to keep pulse boundaries exact after adding a start time.
    if now_s >= start_s + CROSS_FLASH_S:
        return "steady"
    if now_s < start_s + 0.15 or start_s + 0.30 <= now_s < start_s + 0.45:
        return "on"
    return "off"


def fade_progress(elapsed_s: float) -> float:
    return min(1.0, max(0.0, elapsed_s / FADE_IN_S))


def shimmer_column(elapsed_s: float, width: int) -> int | None:
    if width <= 0 or elapsed_s >= FREEZE_SHIMMER_S:
        return None
    return min(width - 1, int(width * max(0.0, elapsed_s) / FREEZE_SHIMMER_S))


def spark_scroll(elapsed_s: float) -> float:
    progress = min(1.0, max(0.0, elapsed_s / SPARK_SCROLL_S))
    # Smoothstep starts and ends the cell shift at rest.
    return progress * progress * (3.0 - 2.0 * progress)


class RowAnimations:
    """Track first appearances, threshold crossings and current freezes for one display run."""

    def __init__(self, animate: bool = True) -> None:
        self._animate = animate
        self.reset()

    def reset(self) -> None:
        self._baseline = True
        self._seen: set[ProcKey] = set()
        self._detected: set[ProcKey] = set()
        self._fading: dict[ProcKey, float] = {}
        self._flashing: dict[ProcKey, float] = {}
        self._frozen: dict[ProcKey, float] = {}

    def observe(
        self, roots: Iterable[RootSnapshot], now_s: float, frozen: Iterable[ProcKey] = (),
    ) -> None:
        self._fading = {
            key: start for key, start in self._fading.items() if now_s < start + FADE_IN_S
        }
        self._flashing = {
            key: start for key, start in self._flashing.items() if now_s < start + CROSS_FLASH_S
        }
        for root in roots:
            key = root.key
            if key not in self._seen:
                self._seen.add(key)
                if self._animate and not self._baseline:
                    self._fading[key] = now_s
            if root.total_bits >= root.threshold_bits and key not in self._detected:
                self._detected.add(key)
                if self._animate and not self._baseline:
                    self._flashing[key] = now_s
        self._baseline = False
        self._frozen = {key: self._frozen.get(key, now_s) for key in frozen}

    def flash(self, key: ProcKey, now_s: float) -> str:
        start = self._flashing.get(key)
        if start is not None:
            return _flash_phase(now_s, start)
        return "steady" if key in self._detected else "none"

    def fade(self, key: ProcKey, now_s: float) -> float:
        start = self._fading.get(key)
        if start is None or now_s >= start + FADE_IN_S:
            return 1.0
        return fade_progress(now_s - start)

    def icy(self, key: ProcKey) -> bool:
        return key in self._frozen

    def shimmer(self, key: ProcKey, now_s: float, width: int) -> int | None:
        start = self._frozen.get(key)
        if not self._animate or start is None or now_s >= start + FREEZE_SHIMMER_S:
            return None
        return shimmer_column(now_s - start, width)

    def active(self, now_s: float) -> bool:
        return self._animate and (
            any(now_s < start + FADE_IN_S for start in self._fading.values())
            or any(now_s < start + CROSS_FLASH_S for start in self._flashing.values())
            or any(now_s < start + FREEZE_SHIMMER_S for start in self._frozen.values())
        )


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
    anim: RowAnimations | None = None,
    now_s: float = 0.0,
) -> Text:
    quiet = widget.get_component_rich_style("quiet")
    trace = widget.get_component_rich_style("trace")
    text = Text(no_wrap=True, overflow="ellipsis")
    freeze_mark = f" {EVENT_MARKS['freeze']}"
    for root in roots:
        selected = root.key == selected_key
        style = quiet if root.total_bits == 0 else trace
        progress = anim.fade(root.key, now_s) if anim is not None else 1.0
        style = _fade_style(style, quiet, progress)
        root_style = style
        if anim is not None and anim.flash(root.key, now_s) == "steady":
            detected = widget.get_component_rich_style("signal") + Style(bold=True)
            root_style = _fade_style(detected, quiet, progress)
        prefix = "› " if selected else "  "
        suffix = freeze_mark if root.key in frozen else ""
        start = len(text)
        text.append(prefix, root_style)
        text.append(root.identity, root_style + Style(bold=True) if selected else root_style)
        text.append(suffix, root_style)
        if anim is not None and anim.icy(root.key):
            _style_frozen(
                text, prefix + root.identity + suffix, start, trace, anim, root.key,
                now_s, widget.size.width,
            )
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
            start = len(text)
            text.append(branch, quiet)
            suffix = freeze_mark if node.key in frozen else ""
            text.append(f"{node.identity}{suffix}\n", style)
            if anim is not None and anim.icy(node.key):
                _style_frozen(
                    text, branch + node.identity + suffix, start, trace, anim, node.key,
                    now_s, widget.size.width,
                )
        hidden = len(root.nodes) - 1 - len(visible)
        if hidden > 0:
            overflow = f"  +{hidden} more"
            start = len(text)
            text.append(f"{overflow}\n", quiet)
            if anim is not None:
                # The overflow count represents descendants outside the visible tree.
                frozen_node = next((node for node, _ in rows[limit:] if anim.icy(node.key)), None)
                if frozen_node is not None:
                    _style_frozen(
                        text, overflow, start, trace, anim, frozen_node.key, now_s, widget.size.width,
                    )
        _append_tree_summary(text, len(root.nodes), depth, quiet)
    if not roots:
        text.append("No enrolled agents", quiet)
    text.rstrip()
    return text


def _fade_style(style: Style, quiet: Style, progress: float) -> Style:
    if progress == 0.0:
        return quiet
    if progress == 1.0 or style.color is None or quiet.color is None or style.color == quiet.color:
        return style
    rgb = blend_rgb(quiet.color.get_truecolor(), style.color.get_truecolor(), progress)
    return style + Style(color=Color.from_triplet(rgb))


def _style_frozen(
    text: Text, row: str, start: int, trace: Style, anim: RowAnimations, key: ProcKey,
    now_s: float, width: int,
) -> None:
    text.stylize(trace + Style(underline=True), start, start + len(row))
    column = anim.shimmer(key, now_s, min(width, cell_len(row)))
    if column is None:
        return
    # Rich spans use character offsets. Terminal columns can differ for wide identities.
    for offset, char in enumerate(row, start):
        column -= get_character_cell_size(char)
        if column < 0:
            text.stylize(Style(reverse=True), offset, offset + 1)
            return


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


def ease_segments(
    shown: Mapping[str, float], target: Mapping[str, float], dt_s: float,
) -> dict[str, float]:
    return {
        detector: ease(shown.get(detector, 0.0), bits, dt_s)
        for detector, bits in target.items()
    }


def evidence_segments(root: RootSnapshot) -> dict[str, float]:
    bits: dict[str, float] = {}
    for item in root.evidence:
        bits[item.detector] = bits.get(item.detector, 0.0) + item.bits
    # Snapshots carry the strongest entries. The meter accounts for any remaining bits.
    remainder = root.total_bits - fsum(bits.values())
    if remainder >= 0.05:
        bits["other"] = remainder
    return bits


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
    flash: str = "none",
    shown_segments: Mapping[str, float] | None = None,
    scroll: float = 1.0,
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

    bits = evidence_segments(root)
    glyphs = {detector: SOLID[i] if crossed else "░" for i, detector in enumerate(bits)}
    width = max(1, min(METER_WIDTH, widget.size.width - 1))
    marker = round(width / METER_CAP)
    bar_bits = bits
    bar_total = total
    shown_total = total if shown_bits is None else shown_bits
    if shown_segments is not None:
        bar_bits = {detector: shown_segments.get(detector, 0.0) for detector in bits}
        bar_total = shown_total = fsum(bar_bits.values())
    shown_ratio = shown_total / threshold
    filled = round(max(0.0, min(shown_ratio, METER_CAP)) / METER_CAP * width)
    bar = Text()
    edge = 0
    cumulative = 0.0
    for detector, bit_count in bar_bits.items():
        cumulative += bit_count
        end = min(filled, round(cumulative / bar_total * filled)) if bar_total > 0 else 0
        bar.append(glyphs[detector] * (end - edge), signal)
        edge = end
    if total == 0 and filled:
        # The meter can still be shrinking after all the evidence has decayed.
        bar.append("░" * filled, signal)
        edge = filled
    bar.append("─" * (width - edge), rule)
    # Insert the threshold in its own cell so it never hides a filled cell.
    meter = bar[:marker]
    meter.append("│", signal)
    meter.append(bar[marker:])
    if flash == "on":
        meter.stylize(Style(bold=True, reverse=True))
    text.append(meter)
    text.append("\n")

    rows = [(item.detector, f"{item.bits:.1f} bits", item.detail) for item in root.evidence]
    if "other" in bits:
        rows.append(("other", f"{bits['other']:.1f} bits", ""))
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
    text.append(_trace_rows(widget, root, history, totals, first_ns, crossed_ns, newest_progress, scroll))
    if snapshot_ns is not None:
        text.append(_origin_lines(root, snapshot_ns, quiet))
    return text


def _spark_cell(value: float, scale: float) -> str:
    fraction = min(1.0, max(0.0, value / scale)) if scale else 0.0
    return SPARK[round(fraction * (len(SPARK) - 1))]


def _scroll_points(points: list[float], progress: float) -> list[float]:
    if progress >= 1.0:
        return points
    # A terminal draws whole cells. Blend adjacent heights to sample a fractional cell shift.
    return [left + (right - left) * progress for left, right in pairwise([0.0, *points])]


def _sparkline(
    points: list[float], width: int, quiet: Style, trace: Style,
    minimum_scale: float = 0.0, scroll: float = 1.0,
) -> Text:
    scale = max(minimum_scale, max(points, default=0.0))
    visible = _scroll_points(points, scroll)[-width:] if width > 0 else ()
    text = Text("".join(_spark_cell(point, scale) for point in visible), style=trace)
    text.highlight_regex("▁+", quiet)
    return text


def _trace_rows(
    widget: Palette,
    root: RootSnapshot,
    history: Iterable[tuple[float, bool]],
    totals: Iterable[float],
    first_ns: int,
    crossed_ns: int | None,
    newest_progress: float,
    scroll: float,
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
        text.append(_sparkline(values, width, quiet, trace, root.threshold_bits))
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
    values = _scroll_points([value for value, _ in points], scroll)
    alarms = [is_alarm for _, is_alarm in points]
    if scroll < 0.5:
        alarms = [False, *alarms[:-1]]
    for value, is_alarm in zip(values[-width:], alarms[-width:]):
        cell = _spark_cell(value, scale)
        style = quiet if cell == SPARK[0] else signal if is_alarm else trace
        text.append(cell, style)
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
    scroll: float = 1.0,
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
    spark = _sparkline(list(event_rates), width, quiet, trace, scroll=scroll)
    if spark:
        text.append("  ", trace)
        text.append(spark)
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
