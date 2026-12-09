"""Format display-safe snapshot and payload text with the shared terminal palette."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence, Set
from dataclasses import dataclass
from math import fsum
import re
from typing import Self

from rich.cells import cell_len
from rich.style import Style
from rich.text import Text
from textual.widget import Widget
from textual.widgets import RichLog

from locard.detectors.agent_loop import LoopState
from locard.events import ProcKey
from locard.snapshot import (
    ActivityItem,
    MAX_SNAPSHOT_NODES,
    NodeSnapshot,
    RootSnapshot,
    Snapshot,
    escape_unsafe_text,
)
from locard.sources import NS_PER_S
from locard.tui.anim import (
    APP_FLASH_S,
    CROSS_FLASH_S,
    EASE_SNAP,
    EASE_TAU_S,
    FADE_IN_S,
    FREEZE_SHIMMER_S,
    REVEAL_MAX_S,
    REVEAL_ROW_S,
    SPARK_SCROLL_S,
    Palette,
    RowAnimations,
    _append_coalesced,
    _blend_style,
    _ease_out_cubic,
    _fade_style,
    _flash_phase,
    _palette_style,
    _smoothstep,
    _style_frozen,
    crossing_pulse,
    ease,
    ease_segments,
    evidence_segments,
    fade_progress,
    reveal_duration,
    reveal_rows,
    shimmer_column,
    shimmer_position,
)
from locard.tui.charts import (
    BRAILLE_BASE,
    CHART_FOUR_ROW_PANE,
    CHART_SCALE_FACTOR,
    CHART_SUFFIX_WIDTH,
    CHART_TWO_ROW_PANE,
    CLAMP_MARK,
    EVIDENCE_LABEL,
    LARGE_FROM_COLUMNS,
    LEGACY_MAX_COLUMNS,
    METER_MAX_WIDTH,
    METER_WIDTH,
    OVER_TIME_LABEL,
    SENSOR_WIDTH_MAX,
    SENSOR_WIDTH_MIN,
    SPARK,
    STORY_CHART_MIN_TERMINAL_ROWS,
    STORY_CHART_ROWS,
    STORY_METER_MAX_WIDTH,
    TRACE_MAX_POINTS,
    TRACE_POINTS,
    TREE_WIDTH_MAX,
    TREE_WIDTH_MIN,
    WIDE_FROM_COLUMNS,
    WIDE_FULL_COLUMNS,
    BraillePlot,
    _append_chart,
    _column_width,
    _duration,
    _scroll_points,
    _sparkline,
    _story_chart_row,
    _style_chart_row,
    _trace_rows,
    braille_chart,
    chart_height,
    chart_rows,
    meter_width,
    sensor_width,
    tree_width,
)

STORY_BREAKDOWN_MIN_ROWS = 3

METER_CAP = 2.5  # Leave 60% of the bar for evidence beyond the threshold.
SOLID = "●◆▪▸"
METER_FULL = "━"
METER_HALF = "╸"
METER_TRACK = "─"
METER_TICK_TRACK = "│"
METER_TICK_BAR = "┿"
DETECTOR_MARK = "●"
DETECTOR_IDLE_MARK = "○"

LOOP_LABEL = "Loop      "

IDLE_THRESHOLD_BITS = 10.0  # Default meter scale when no enrolled root supplies a threshold.
IDLE_HEADLINE = "Watching — no AI agent yet"
NOTHING_SENT = "nothing sent yet"
EVENT_MARKS = {
    "sensitive_exposure": "→",
    "agent_detected": "◆",
    "canary_touch": "◇",
    "local_model": "▪",
    "freeze": "⏸",
}
EVENT_FILTERS = ("all", "agent_detected", "sensitive_exposure", "canary_touch", "local_model")
def display_safe(text: str) -> str:
    """Keep terminal controls and surrogate code points visible on one line."""
    return escape_unsafe_text(text)


def would_detect_at(
    history: Iterable[tuple[int, float]], threshold_bits: float, now_ns: int,
) -> int | None:
    for ts_ns, total in history:
        if ts_ns > now_ns:
            break
        if total >= threshold_bits:
            return ts_ns
    return None


def search_matches(roots: Iterable[RootSnapshot], query: str) -> list[ProcKey]:
    if not query:
        return []
    return [
        root.key for root in roots
        if query in root.identity or any(query in node.identity for node in root.nodes)
    ]


def feed_row(item: ActivityItem, first_ns: int, width: int, signal: Style | None = None) -> Text:
    elapsed = (item.ts_ns - first_ns) / NS_PER_S
    row = Text(f"{elapsed:+.1f} s  {display_safe(item.kind):<7}  {display_safe(item.text)}")
    if item.label is not None:
        row.append(f"  {display_safe(item.label)}", signal)
    row.truncate(width, overflow="ellipsis")
    return row





def sent_title_text(widget: Palette, dropped: int, event_filter: str = "all") -> Text:
    label = "Sent" if event_filter == "all" else f"Sent  {event_filter}"
    text = Text(label, no_wrap=True, overflow="ellipsis")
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
    collapse_siblings: bool = False,
    demote_unselected: bool = False,
    collapsed: Set[ProcKey] = frozenset(),
    selected_node: ProcKey | None = None,
    row_keys: dict[int, tuple[ProcKey, ProcKey | None]] | None = None,
) -> Text:
    quiet = widget.get_component_rich_style("quiet")
    trace = widget.get_component_rich_style("trace")
    signal = widget.get_component_rich_style("signal")
    frost = _palette_style(widget, "frost", trace)
    ink = Style(color=widget.rich_style.color)
    text = Text(no_wrap=True, overflow="ellipsis")
    freeze_mark = f" {EVENT_MARKS['freeze']}"
    row = 0
    if row_keys is not None:
        row_keys.clear()
    show_scores = collapse_siblings or demote_unselected
    row_width = widget.size.width
    for root in roots:
        if row_keys is not None:
            row_keys[row] = (root.key, None)
        selected = root.key == selected_key
        flash_state = anim.flash(root.key, now_s) if anim is not None else "none"
        detected = flash_state in ("active", "steady")
        pulse = anim.flash_intensity(root.key, now_s) if anim is not None else 0.0
        progress = anim.fade(root.key, now_s) if anim is not None else 1.0
        if detected:
            base_root = _blend_style(signal + Style(bold=True), frost, 0.55 * pulse)
        elif selected:
            base_root = ink + Style(bold=True)
        else:
            base_root = quiet if (demote_unselected or root.total_bits == 0) else trace
        root_style = _fade_style(base_root, quiet, progress)
        prefix = "› " if selected else "  "
        suffix = freeze_mark if root.key in frozen else ""
        is_icy = anim is not None and anim.icy(root.key)
        identity = display_safe(root.identity)
        score_str = f"{root.total_bits:.1f}" if show_scores else ""
        gap = ""
        if show_scores:
            if row_width > 0:
                fixed_cells = cell_len(prefix) + cell_len(suffix) + 1 + len(score_str)
                if row_width >= fixed_cells + 1:
                    max_id_w = row_width - fixed_cells
                    if cell_len(identity) > max_id_w:
                        id_txt = Text(identity)
                        id_txt.truncate(max_id_w, overflow="ellipsis")
                        identity = id_txt.plain
                    gap = " " * max(
                        1,
                        row_width - cell_len(prefix) - cell_len(identity) - cell_len(suffix) - len(score_str),
                    )
                else:
                    gap = " "
            else:
                gap = "  "

        start = len(text)
        text.append(prefix, root_style)
        text.append(identity, root_style)
        text.append(suffix, trace if (detected and is_icy) else root_style)
        if show_scores:
            if detected or root.total_bits >= root.threshold_bits:
                score_base = _blend_style(signal, frost, 0.55 * pulse)
            elif root.total_bits > 0:
                score_base = trace
            else:
                score_base = quiet
            score_style = _fade_style(score_base, quiet, progress)
            text.append(gap)
            text.append(score_str, score_style)
        if is_icy:
            assert anim is not None
            frozen_style = None if detected else (trace + Style(bold=True) if selected else trace)
            _style_frozen(
                text, prefix + identity + suffix + gap + score_str, start, frozen_style, anim,
                root.key, now_s, row_width, frost=frost, base_style=root_style,
            )
        text.append("\n")
        row += 1
        if not selected:
            continue
        rows, depth = _tree_rows(root, frozen=frozen, collapse_siblings=collapse_siblings)
        rows, counts = _collapse_rows(rows, collapsed) if collapsed else (rows, {})
        available = widget.size.height if height is None else height
        # Reserve a line for each root, summary, and overflow count; guarantee min tree space on large lists.
        min_tree = min(available, max(6, available // 2))
        limit = max(min_tree, available - len(roots) - 1)
        if len(rows) > limit:
            limit = max(0, limit - 1)
        visible = rows[:limit]
        hidden = len(root.nodes) - 1 - sum(counts.values()) - sum(count for _, _, count in visible)
        if anim is not None:
            shown = anim.reveal_limit(root.key, len(visible), now_s)
            if shown is not None:
                visible = visible[:shown]
        frozen_path = _ancestors_of(root.nodes, frozen)
        for node, branch, count in visible:
            if row_keys is not None:
                row_keys[row] = (root.key, node.key)
            row += 1
            start = len(text)
            text.append(branch, quiet)
            name = display_safe(node.identity)
            if count > 1:
                name += f" x{count}"
            if node.key in counts:
                name += f" +{counts[node.key]}"
            suffix = freeze_mark if node.key in frozen else ""
            node_style = ink if node.key in frozen_path or node.key == selected_node else quiet
            text.append(f"{name}{suffix}\n", node_style)
            if anim is not None and anim.icy(node.key):
                _style_frozen(
                    text, branch + name + suffix, start, trace, anim, node.key,
                    now_s, widget.size.width, frost=frost,
                )
        if hidden > 0:
            row += 1
            overflow = f"  +{hidden} more"
            start = len(text)
            text.append(f"{overflow}\n", quiet)
            if anim is not None:
                # The overflow count represents descendants outside the visible tree.
                frozen_node = next((node for node, _, _ in rows[limit:] if anim.icy(node.key)), None)
                if frozen_node is not None:
                    _style_frozen(
                        text, overflow, start, trace, anim, frozen_node.key, now_s,
                        widget.size.width, frost=frost,
                    )
        _append_tree_summary(text, len(root.nodes), depth, quiet)
        row += 1
    if not roots:
        text.append("No enrolled agents", quiet)
    text.rstrip()
    return text


def _collapse_rows(
    rows: list[tuple[NodeSnapshot, str, int]], collapsed: Set[ProcKey],
) -> tuple[list[tuple[NodeSnapshot, str, int]], dict[ProcKey, int]]:
    visible: list[tuple[NodeSnapshot, str, int]] = []
    counts: dict[ProcKey, int] = {}
    hidden_under: dict[ProcKey, ProcKey] = {}
    for node, branch, count in rows:
        ancestor = hidden_under.get(node.parent) if node.parent is not None else None
        if ancestor is not None:
            counts[ancestor] += count
            hidden_under[node.key] = ancestor
        else:
            visible.append((node, branch, count))
            if node.key in collapsed:
                hidden_under[node.key] = node.key
                counts[node.key] = 0
    return visible, {key: count for key, count in counts.items() if count}


def _ancestors_of(nodes: Sequence[NodeSnapshot], targets: Set[ProcKey]) -> set[ProcKey]:
    if not targets:
        return set()
    parent = {node.key: node.parent for node in nodes}
    ancestors: set[ProcKey] = set()
    for target in targets:
        if target not in parent:
            continue
        up = parent[target]
        while up is not None and up in parent and up not in ancestors:
            ancestors.add(up)
            up = parent[up]
    return ancestors

def _group_siblings(
    siblings: Sequence[NodeSnapshot],
    by_parent: Mapping[ProcKey | None, Sequence[NodeSnapshot]],
    frozen: Set[ProcKey],
    collapse: bool,
) -> list[tuple[NodeSnapshot, int]]:
    if not collapse:
        return [(node, 1) for node in siblings]
    groups: list[tuple[NodeSnapshot, int]] = []
    for node in siblings:
        is_leaf = not by_parent.get(node.key)
        if (
            is_leaf
            and node.key not in frozen
            and groups
            and not by_parent.get(groups[-1][0].key)
            and groups[-1][0].key not in frozen
            and groups[-1][0].identity == node.identity
        ):
            prev_node, count = groups[-1]
            groups[-1] = (prev_node, count + 1)
        else:
            groups.append((node, 1))
    return groups


def _tree_rows(
    root: RootSnapshot,
    *,
    frozen: Set[ProcKey] = frozenset(),
    collapse_siblings: bool = False,
) -> tuple[list[tuple[NodeSnapshot, str, int]], int]:
    # Snapshot descendants have no display order. Visit siblings in process start order.
    children = sorted(root.nodes[1:], key=lambda node: (node.key.start_ns, node.key.pid))
    by_parent: dict[ProcKey | None, list[NodeSnapshot]] = {}
    for node in children:
        by_parent.setdefault(node.parent, []).append(node)
    rows: list[tuple[NodeSnapshot, str, int]] = []
    depth = 1
    seen = {root.key}
    root_groups = _group_siblings(by_parent.get(root.key, ()), by_parent, frozen, collapse_siblings)
    todo = [
        (node, count, "", 2, index == len(root_groups) - 1)
        for index, (node, count) in reversed(list(enumerate(root_groups)))
    ]
    while todo:
        node, count, indent, level, last = todo.pop()
        if node.key in seen:
            continue
        seen.add(node.key)
        rows.append((node, indent + ("└ " if last else "├ "), count))
        depth = max(depth, level)
        prefix = indent + ("  " if last else "│ ")
        sub_groups = _group_siblings(by_parent.get(node.key, ()), by_parent, frozen, collapse_siblings)
        todo.extend(
            (child, sub_count, prefix, level + 1, index == len(sub_groups) - 1)
            for index, (child, sub_count) in reversed(list(enumerate(sub_groups)))
        )
    return rows, depth


def _append_tree_summary(text: Text, count: int, depth: int, quiet: Style) -> None:
    text.append(f"{count}+" if count == MAX_SNAPSHOT_NODES else str(count))
    text.append(" processes, ", quiet)
    text.append(str(depth))
    text.append(" levels\n", quiet)



def breakdown_text(
    root: RootSnapshot | None,*, why: bool, node: ProcKey | None, frozen: Set[ProcKey],
) -> Text:
    title = "Why" if why else "Details"
    text = Text(title, no_wrap=True, overflow="ellipsis")
    if root is None:
        text.append("  selected root is gone")
        return text

    text.append(f"  {display_safe(root.identity)}")
    if not why:
        if node is not None:
            selected = next((item for item in root.nodes if item.key == node), None)
            if selected is not None:
                text.append(f"\nNode  {display_safe(selected.identity)}")
        text.append("\nChain  " + " → ".join(map(display_safe, root.chain)))
        text.append(f"\nAI tool  {display_safe(root.ai_tool or 'unknown')}")
        text.append("\nfrozen  " + ("yes" if root.key in frozen or node in frozen else "no"))

    rows = [(item.detector, item.bits, item.detail) for item in root.evidence]
    remainder = root.total_bits - fsum(bits for _, bits, _ in rows)
    if remainder >= 0.05:  # Include remainders visible at one decimal place.
        rows.append(("other", remainder, ""))
    for detector, bits, detail in rows:
        text.append(f"\n{display_safe(detector)}  {bits:.1f}")
        if why and root.total_bits:
            text.append(f"  {bits / root.total_bits:.0%}")
        if detail:
            text.append(("\n  " if why else "  ") + display_safe(detail))
    if why:
        text.append(f"\ntotal  {root.total_bits:.1f}\nthreshold  {root.threshold_bits:.1f}")
    return text


def _detector_styles(
    widget: Widget,
    detectors: Iterable[str],
    *,
    crossed: bool,
    trace: Style,
    signal: Style,
    quiet: Style,
) -> dict[str, Style]:
    """Assign calm, distinct palette styles to active detectors."""
    steel = _palette_style(widget, "steel", trace)
    slate = _palette_style(widget, "slate", trace)
    order = (signal, trace, steel, slate, quiet) if crossed else (trace, steel, slate, quiet)
    return {det: order[min(i, len(order) - 1)] for i, det in enumerate(detectors)}




def _render_meter_bar(
    width: int,
    marker: int,
    threshold: float,
    bar_bits: Mapping[str, float],
    segment_styles: Mapping[str, Style],
    rule: Style,
    signal: Style,
    frost: Style,
    *,
    pulse: float = 0.0,
    shown_override: float | None = None,
) -> tuple[Text, float]:
    """Render a slim proportional horizontal meter with an integrated threshold tick."""
    bar_total = fsum(bar_bits.values())
    shown_total = bar_total if shown_override is None else shown_override
    shown_ratio = shown_total / threshold if threshold > 0 else 0.0
    total_cells = max(0.0, min(shown_ratio, METER_CAP)) / METER_CAP * width

    segments: list[tuple[float, float, Style]] = []
    cum = 0.0
    if bar_total > 0:
        for detector, bit_count in bar_bits.items():
            start_c = (cum / bar_total) * total_cells
            cum += bit_count
            end_c = min(total_cells, (cum / bar_total) * total_cells)
            if end_c > start_c:
                style = segment_styles.get(detector, signal)
                if pulse > 0:
                    style = _blend_style(style, frost, 0.35 * pulse)
                segments.append((start_c, end_c, style))
    elif total_cells > 0:
        # Shrinking decayed meter with zero remaining target bits.
        segments.append((0.0, total_cells, signal))

    tick_style = _blend_style(signal, frost, 0.65 * pulse) if pulse > 0 else signal
    cells: list[tuple[str, Style]] = []
    seg_idx = 0
    for col in range(width):
        while seg_idx + 1 < len(segments) and segments[seg_idx][1] <= col + 0.25:
            seg_idx += 1
        seg_style = segments[seg_idx][2] if segments else signal
        if col == marker:
            filled_at_marker = shown_ratio >= 1.0 or total_cells >= marker + 0.5
            tick_char = METER_TICK_BAR if filled_at_marker else METER_TICK_TRACK
            cells.append((tick_char, tick_style))
        elif total_cells >= col + 0.75:
            cells.append((METER_FULL, seg_style))
        elif total_cells >= col + 0.25:
            cells.append((METER_HALF, seg_style))
        else:
            cells.append((METER_TRACK, rule))

    meter = Text(no_wrap=True, overflow="ellipsis")
    _append_coalesced(meter, cells)
    return meter, total_cells


def _meter_scale_row(
    width: int,
    marker: int,
    threshold: float,
    total: float,
    total_cells: float,
    quiet: Style,
    signal: Style,
) -> Text:
    """Place clean minimal scale anchors (0, threshold, total) without overlap."""
    at_threshold = total > 0 and abs(total - threshold) < 0.05
    threshold_label = f"{threshold:.1f} bits" if (total == 0 or at_threshold) else f"{threshold:.1f}"
    candidates: list[tuple[int, str, Style, str]] = [
        (0, "0", quiet, "left"),
        (marker, threshold_label, signal, "left"),
    ]
    if total > 0 and not at_threshold:
        candidates.append((round(total_cells), f"{total:.1f} bits", quiet, "right"))

    placed: list[tuple[int, int, str, Style]] = []

    def fits(start: int, end: int) -> bool:
        if start < 0 or end > width:
            return False
        return all(end + 1 <= ps or start >= pe + 1 for ps, pe, _, _ in placed)

    for anchor, label, style, align in candidates:
        size = len(label)
        if align == "left":
            starts = [max(0, min(width - size, anchor))]
        else:
            starts = [
                max(0, min(width - size, anchor - size)),
                max(0, min(width - size, anchor)),
            ]
        for start in starts:
            if fits(start, start + size):
                placed.append((start, start + size, label, style))
                break

    placed.sort()
    line = Text(no_wrap=True, overflow="ellipsis")
    cursor = 0
    for start, end, label, style in placed:
        if start > cursor:
            line.append(" " * (start - cursor))
        line.append(label, style)
        cursor = end
    return line


def _loop_summary_line(
    loop: LoopState | None,
    first_ns: int,
    quiet: Style,
    signal: Style,
    *,
    indent: int = 0,
    max_width: int = 0,
) -> Text:
    status = Text(no_wrap=True, overflow="ellipsis")
    if loop is None:
        status.append("no turns yet", quiet)
    elif loop.last_alarm_s is not None and loop.last_alarm_ns is not None:
        elapsed = (loop.last_alarm_ns - first_ns) / NS_PER_S
        status.append(f"alarm at {elapsed:.1f} s ({loop.last_alarm_s:.1f} of {loop.h:.1f})", signal)
    else:
        status.append(f"no alarm yet ({loop.s:.1f} of {loop.h:.1f})", quiet)
    if max_width > 0:
        avail = max(1, max_width - indent)
        if status.cell_len > avail:
            status.truncate(avail, overflow="ellipsis")
    if indent > 0:
        line = Text(" " * indent, no_wrap=True, overflow="ellipsis")
        line.append(status)
        return line
    return status


def _story_breakdown_rows(
    root: RootSnapshot,
    bits: Mapping[str, float],
    names: Mapping[str, str],
    segment_styles: Mapping[str, Style],
    first_ns: int,
    column_width: int,
    quiet: Style,
    signal: Style,
    ink: Style,
    *,
    evidence_fade: float = 1.0,
    detector_fades: Mapping[str, float] | None = None,
    min_rows: int = STORY_BREAKDOWN_MIN_ROWS,
) -> Text:
    """Render a steady-height left-aligned detector breakdown with smooth fade-ins."""
    rows: list[tuple[str, float, str]] = [
        (item.detector, item.bits, item.detail) for item in root.evidence
    ]
    if "other" in bits:
        rows.append(("other", bits["other"], ""))

    all_names = [names.get(det, display_safe(det.replace("_", " "))) for det, _, _ in rows]
    all_names.append("agent loop")
    name_width = max(map(len, all_names))
    score_strs = [f"{b:.1f} bits" for _, b, _ in rows] or ["0.0 bits"]
    bits_width = max(len("0.0 bits"), max(map(len, score_strs)))
    total = root.total_bits
    show_pct = total > 0

    text = Text()
    loop_shown = False
    emitted = 0
    for detector, item_bits, detail in rows:
        fade = min(evidence_fade, detector_fades.get(detector, 1.0)) if detector_fades else evidence_fade
        det_style = _fade_style(segment_styles.get(detector, quiet), quiet, fade)
        detail_style = _fade_style(ink, quiet, fade)
        name = names.get(detector, display_safe(detector.replace("_", " ")))
        score = f"{item_bits:.1f} bits"
        score_pad = " " * (2 + bits_width - len(score))
        line = Text(no_wrap=True, overflow="ellipsis")
        line.append(f"{DETECTOR_MARK} ", det_style)
        line.append(f"{name:<{name_width}}", quiet)
        line.append(score_pad)
        line.append(score, det_style)
        if show_pct:
            pct = (item_bits / total) * 100.0 if total > 0 else 0.0
            line.append("  ")
            line.append(f"{pct:3.0f}%", quiet)
        if detail or (detector == "agent_loop" and not loop_shown):
            line.append("   ")
        if detail:
            line.append(display_safe(detail), detail_style)
        if detector == "agent_loop" and not loop_shown:
            loop_shown = True
            if detail:
                line.append("  ")
            loop_line = _loop_summary_line(root.loop, first_ns, quiet, signal)
            if fade < 1.0:
                loop_line = Text(loop_line.plain, style=quiet)
            line.append(loop_line)
        if column_width > 0 and line.cell_len > column_width:
            line.truncate(column_width, overflow="ellipsis")
        text.append(line)
        text.append("\n")
        emitted += 1

    if not loop_shown:
        score = "0.0 bits"
        score_pad = " " * (2 + bits_width - len(score))
        line = Text(no_wrap=True, overflow="ellipsis")
        line.append(f"{DETECTOR_IDLE_MARK} ", quiet)
        line.append(f"{'agent loop':<{name_width}}", quiet)
        line.append(score_pad)
        line.append(score, quiet)
        line.append("         " if show_pct else "   ")
        loop_line = _loop_summary_line(root.loop, first_ns, quiet, signal)
        if evidence_fade < 1.0:
            loop_line = Text(loop_line.plain, style=quiet)
        line.append(loop_line)
        if column_width > 0 and line.cell_len > column_width:
            line.truncate(column_width, overflow="ellipsis")
        text.append(line)
        text.append("\n")
        emitted += 1

    if emitted < min_rows:
        text.append("\n" * (min_rows - emitted))
    return text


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
    flash_intensity: float = 0.0,
    shown_segments: Mapping[str, float] | None = None,
    evidence_fade: float = 1.0,
    detector_fades: Mapping[str, float] | None = None,
    scroll: float = 1.0,
    pane_rows: int = 0,
    story: bool = False,
    terminal_rows: int = 0,
    events: int = 0,
    events_s: float = 0.0,
    event_rates: Iterable[float] = (),
) -> Text:
    quiet = widget.get_component_rich_style("quiet")
    rule = widget.get_component_rich_style("rule")
    signal = widget.get_component_rich_style("signal")
    trace = widget.get_component_rich_style("trace")
    frost = _palette_style(widget, "frost", trace)
    ink = Style(color=widget.rich_style.color)
    column_width = widget.size.width
    if root is None:
        return _idle_evidence_text(
            column_width, story, events, events_s, event_rates, quiet, rule, trace, signal,
        )

    pulse = max(flash_intensity, 1.0 if flash == "on" else 0.0)
    total, threshold = root.total_bits, root.threshold_bits
    ratio = total / threshold if threshold > 0 else 0
    crossed = total >= threshold
    header_target = (
        _blend_style(signal + Style(bold=True), frost, 0.5 * pulse)
        if crossed
        else trace
    )
    header_style = _fade_style(header_target, quiet, evidence_fade)

    title = "Evidence so far" if story else "Evidence"
    text = Text(title, no_wrap=True, overflow="ellipsis")
    text.stylize(quiet)
    score_summary = f"{total:.1f} of {threshold:.1f} bits"
    extra_badge = f"▸ {ratio:.1f}×" if ratio > METER_CAP else ""
    if story:
        identity = display_safe(root.identity)
        fixed_len = (
            cell_len(title) + 2 + 3 + len(score_summary)
            + (3 + len(extra_badge) if extra_badge else 0)
        )
        if column_width > 0 and fixed_len + cell_len(identity) > column_width:
            avail_id = max(1, column_width - fixed_len)
            id_txt = Text(identity)
            id_txt.truncate(avail_id, overflow="ellipsis")
            identity = id_txt.plain
        text.append("  ")
        text.append(identity, _fade_style(ink, quiet, evidence_fade))
    text.append("   ")
    text.append(score_summary, header_style)
    if extra_badge:
        text.append("   ")
        text.append(extra_badge, _fade_style(signal, quiet, evidence_fade))
    if column_width > 0 and text.cell_len > column_width:
        text.truncate(column_width, overflow="ellipsis")
    text.append("\n")

    bits = evidence_segments(root)
    segment_styles = _detector_styles(
        widget, bits.keys(), crossed=crossed, trace=trace, signal=signal, quiet=quiet,
    )
    if evidence_fade < 1.0:
        segment_styles = {
            det: _fade_style(st, quiet, evidence_fade) for det, st in segment_styles.items()
        }
    if story:
        thr_suffix_len = len(f"  ┄ {threshold:.1f}")
        width = min(STORY_METER_MAX_WIDTH, max(2, column_width - thr_suffix_len))
    else:
        width = max(1, min(meter_width(column_width), column_width))
    marker = max(0, min(width - 1, round(width / METER_CAP)))

    bar_bits = bits
    shown_override: float | None = None
    if shown_segments is not None:
        bar_bits = {detector: shown_segments.get(detector, 0.0) for detector in bits}
    elif shown_bits is not None:
        shown_override = shown_bits

    tick_base = _fade_style(signal, quiet, evidence_fade)
    meter, _ = _render_meter_bar(
        width, marker, threshold, bar_bits, segment_styles, rule, tick_base, frost,
        pulse=pulse, shown_override=shown_override,
    )
    text.append(meter)
    text.append("\n")

    names = {detector: display_safe(detector.replace("_", " ")) for detector in bits}
    if story:
        target_cells = max(0.0, min(ratio, METER_CAP)) / METER_CAP * width if threshold > 0 else 0.0
        text.append(_meter_scale_row(
            width, marker, threshold, total, target_cells, quiet, tick_base,
        ))
        text.append("\n\n")
        text.append(_story_breakdown_rows(
            root, bits, names, segment_styles, first_ns, column_width, quiet, signal, ink,
            evidence_fade=evidence_fade, detector_fades=detector_fades,
        ))
        chart_h = chart_height(pane_rows)
        if terminal_rows >= STORY_CHART_MIN_TERMINAL_ROWS:
            chart_h = max(STORY_CHART_ROWS, chart_h)
        story_chart_view = _story_chart_row(
            widget, root, totals, first_ns, crossed_ns, chart_h, width, pulse=pulse,
        )
        if story_chart_view:
            # Drop the blank row before the chart when extra rows would overflow the pane.
            available_rows = pane_rows + 4 if pane_rows > 0 else 0
            used_rows = text.plain.count("\n")
            origin_rows = 2 if snapshot_ns is not None else 0
            if available_rows <= 0 or used_rows + 1 + (1 + chart_h) + origin_rows <= available_rows:
                text.append("\n")
            text.append(story_chart_view)
    else:
        rows = [(item.detector, f"{item.bits:.1f} bits", item.detail) for item in root.evidence]
        if "other" in bits:
            rows.append(("other", f"{bits['other']:.1f} bits", ""))
        name_width = max(len("agent loop"), max(map(len, names.values()), default=0))
        bits_width = max(len("00.0 bits"), max((len(score) for _, score, _ in rows), default=0))
        for detector, score, detail in rows:
            det_style = segment_styles.get(detector, quiet)
            padding = " " * (1 + bits_width - len(score))
            text.append(f"{DETECTOR_MARK} ", det_style)
            text.append(f"{names[detector]:<{name_width}}{padding}", quiet)
            text.append(f"{score} ", det_style)
            text.append(display_safe(detail) + "\n")
        text.append("\n")
        text.append(_trace_rows(
            widget, root, history, totals, first_ns, crossed_ns, newest_progress, scroll,
        ))
    if snapshot_ns is not None:
        text.append(_origin_lines(
            root, snapshot_ns, quiet,
            merged=story,
            max_width=column_width if story else 0,
        ))
    return text

def _idle_evidence_text(
    column_width: int,
    story: bool,
    events: int,
    events_s: float,
    event_rates: Iterable[float],
    quiet: Style,
    rule: Style,
    trace: Style,
    signal: Style,
) -> Text:
    counts = f"events/s {events_s:.0f}   events {events}   roots 0"
    if not story:
        line = Text(no_wrap=True, overflow="ellipsis")
        line.append(IDLE_HEADLINE, quiet)
        line.append("   ")
        line.append(counts, quiet)
        if column_width > 0:
            line.truncate(column_width, overflow="ellipsis")
        return line

    text = Text(no_wrap=True, overflow="ellipsis")
    header = Text(IDLE_HEADLINE, no_wrap=True, overflow="ellipsis")
    header.append("   ")
    header.append(counts, quiet)
    if column_width > 0:
        header.truncate(column_width, overflow="ellipsis")
    text.append(header)
    text.append("\n")

    thr_suffix_len = len(f"  ┄ {IDLE_THRESHOLD_BITS:.1f}")
    width = min(STORY_METER_MAX_WIDTH, max(2, column_width - thr_suffix_len))
    marker = max(0, min(width - 1, round(width / METER_CAP)))
    text.append(METER_TRACK * marker, rule)
    text.append(METER_TICK_TRACK, signal)
    text.append(METER_TRACK * (width - marker - 1), rule)
    text.append("\n")
    text.append(_meter_scale_row(width, marker, IDLE_THRESHOLD_BITS, 0.0, 0.0, quiet, signal))

    rates = list(event_rates)
    if rates:
        # Align with enrolled Over time chart: finish scale (1) + blank (1) + 3 reserved + blank (1).
        text.append("\n" * (STORY_BREAKDOWN_MIN_ROWS + 3))
        rate_label = Text("Event rate", style=quiet, no_wrap=True, overflow="ellipsis")
        peak_rate = max(rates)
        if peak_rate > 0:
            rate_label.append("   ")
            rate_label.append(f"peak {peak_rate:.0f}/s", quiet)
        if column_width > 0 and rate_label.cell_len > column_width:
            rate_label.truncate(column_width, overflow="ellipsis")
        text.append(rate_label)
        plot = braille_chart(rates, width, 2, peak_rate)
        for row in plot.rows:
            text.append("\n")
            text.append(Text(row.rstrip(), style=trace))
    return text

def _origin_lines(
    root: RootSnapshot,
    snapshot_ns: int,
    quiet: Style,
    *,
    merged: bool = False,
    max_width: int = 0,
) -> Text:
    age = max(0, snapshot_ns - root.key.start_ns) / NS_PER_S
    if merged:
        line = Text(no_wrap=True, overflow="ellipsis")
        line.append("Launched  ", quiet)
        if root.chain:
            line.append(" → ".join(map(display_safe, root.chain)))
            line.append("  ")
        line.append(display_safe(root.ai_tool or "unknown"))
        line.append(", started ", quiet)
        line.append(_duration(age))
        line.append(" ago", quiet)
        if max_width > 0:
            line.truncate(max_width, overflow="ellipsis")
        text = Text("\n\n")
        text.append(line)
        return text
    text = Text("\n\n")
    text.append("Launched  ", quiet)
    text.append(" → ".join(map(display_safe, root.chain)))
    text.append("\nVendor  ", quiet)
    text.append(display_safe(root.ai_tool or "unknown"))
    text.append("  started ", quiet)
    text.append(_duration(age))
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
    detail = _sent_detail(payload)
    if kind in ("sensitive_exposure", "canary_touch"):
        text.append(detail)
    else:
        text.append(display_safe(payload["process"]), widget.get_component_rich_style("trace"))
        text.append("  ")
        text.append(detail, widget.get_component_rich_style("signal"))
    return text


def _sent_detail(payload: dict) -> str:
    kind = payload["event_type"]
    if kind == "sensitive_exposure":
        detail = payload["evidence"][0]["detail"]
        domain = payload["domain"]
        return display_safe(detail if detail.endswith(domain) else f"{detail} → {domain}")
    if kind == "canary_touch":
        return display_safe(payload["evidence"][0]["detail"])
    bits = fsum(item["bits"] for item in payload["evidence"])
    return f"{bits:.1f} bits"


def _freeze_reason(
    trigger: str | None, before_detection: bool, protected: bool, live: bool,
) -> str:
    if protected:
        return "protected"
    parts = []
    if trigger:
        parts.append(f"on {display_safe(trigger.replace('_', ' '))}")
    if before_detection:
        parts.append("before detection")
    how = "SIGSTOP sent by the sensor" if live else "simulated: replay sends no signals"
    return f"{', '.join(parts)} ({how})" if parts else how


def sent_story_row(widget: Widget, elapsed: float, payload: dict, width: int) -> Text:
    """Format one emitted payload for the story strip: spaced type, no tool, non-logged action."""
    quiet = widget.get_component_rich_style("quiet")
    trace = widget.get_component_rich_style("trace")
    signal = widget.get_component_rich_style("signal")
    kind = payload["event_type"]
    display_kind = kind.replace("_", " ")
    action = payload.get("action_taken", "logged")
    detail = _sent_detail(payload)
    clock = f"{elapsed:+.1f} s"
    text = Text(no_wrap=True, overflow="ellipsis")
    text.append(f"{clock:<8}", quiet)
    text.append(" ")
    text.append(f"{EVENT_MARKS[kind]} ", signal)
    text.append(f"{display_kind:<14}", signal)
    text.append("  ")
    if kind in ("sensitive_exposure", "canary_touch"):
        process = payload.get("process")
        if process:
            text.append(display_safe(process), trace)
            text.append("  ")
        if action and action != "logged":
            text.append(f"{display_safe(action)}  ", signal)
        text.append(detail)
    else:
        text.append(display_safe(payload["process"]), trace)
        if action and action != "logged":
            text.append(f"  {display_safe(action)}", signal)
        text.append("  ")
        text.append(detail, signal)
    if width > 0:
        text.truncate(width, overflow="ellipsis")
    return text


def _freeze_story_row(
    widget: Widget,
    elapsed: float,
    identity: str,
    protected: bool,
    width: int,
    *,
    live: bool = False,
    trigger: str | None = None,
    before_detection: bool = False,
) -> Text:
    quiet = widget.get_component_rich_style("quiet")
    trace = widget.get_component_rich_style("trace")
    signal = widget.get_component_rich_style("signal")
    label = "freeze refused" if protected else "froze"
    reason = _freeze_reason(trigger, before_detection, protected, live)
    clock = f"{elapsed:+.1f} s"
    text = Text(no_wrap=True, overflow="ellipsis")
    text.append(f"{clock:<8}", quiet)
    text.append(" ")
    text.append(f"{EVENT_MARKS['freeze']} ", signal)
    text.append(f"{label:<14}", signal)
    text.append("  ")
    text.append(display_safe(identity), trace)
    text.append(f"  {reason}")
    if width > 0:
        text.truncate(width, overflow="ellipsis")
    return text


@dataclass(frozen=True)
class _FreezeRow:
    elapsed: float
    identity: str
    protected: bool
    live: bool = False
    trigger: str | None = None
    before_detection: bool = False


class Sent(RichLog):
    """Keep row inputs so resizing can reformat the scrollback."""

    COMPONENT_CLASSES = Palette.COMPONENT_CLASSES

    def __init__(self) -> None:
        super().__init__(id="events", min_width=1)
        self._entries: list[tuple[float, dict] | _FreezeRow | Text] = []
        self._story = False
        self._format_width = 0
        self._event_filter = "all"
        self._placeholder = False

    def on_mount(self) -> None:
        self._show_placeholder()

    def on_resize(self) -> None:
        if not self._entries and not self._placeholder:
            self._show_placeholder()

    def _show_placeholder(self) -> None:
        if self._entries or not self.is_mounted:
            return
        width = self._format_width or self.size.width
        if width <= 0:
            return
        super().clear()
        self.write(
            Text(NOTHING_SENT, style=self.get_component_rich_style("quiet")),
            width=width,
            scroll_end=False,
            animate=False,
        )
        self._placeholder = True

    def set_format(self, story: bool, width: int, event_filter: str = "all") -> None:
        changed = (story, width, event_filter) != (self._story, self._format_width, self._event_filter)
        self._story = story
        self._format_width = width
        self._event_filter = event_filter
        if not self._entries:
            if changed or not self._placeholder:
                self._show_placeholder()
            return
        if not changed:
            return
        at_end, y = self.is_vertical_scroll_end, self.scroll_offset.y
        super().clear()
        self._placeholder = False
        for entry in self._entries:
            self._write_entry(entry, scroll_end=False)
        if at_end:
            self.scroll_end(animate=False, x_axis=False)
        else:
            self.scroll_to(y=y, animate=False)

    def add(self, entry: tuple[float, dict] | _FreezeRow | Text) -> None:
        if self._placeholder:
            super().clear()
            self._placeholder = False
        self._entries.append(entry)
        self._write_entry(entry)

    def add_freeze(
        self,
        elapsed: float,
        identity: str,
        protected: bool,
        *,
        live: bool = False,
        trigger: str | None = None,
        before_detection: bool = False,
    ) -> None:
        self.add(_FreezeRow(elapsed, identity, protected, live, trigger, before_detection))

    def _write_entry(
        self, entry: tuple[float, dict] | _FreezeRow | Text, *, scroll_end: bool | None = None,
    ) -> None:
        if self._event_filter != "all" and (
            not isinstance(entry, tuple) or entry[1]["event_type"] != self._event_filter
        ):
            return
        width = self._format_width
        if isinstance(entry, Text):
            line = entry.copy()
            if width:
                line.truncate(width, overflow="ellipsis")
        elif isinstance(entry, _FreezeRow):
            if self._story:
                line = _freeze_story_row(
                    self, entry.elapsed, entry.identity, entry.protected, width,
                    live=entry.live, trigger=entry.trigger, before_detection=entry.before_detection,
                )
            else:
                line = freeze_text(
                    self, entry.elapsed, entry.identity, entry.protected, live=entry.live,
                )
        else:
            elapsed, payload = entry
            if self._story:
                line = sent_story_row(self, elapsed, payload, width)
            else:
                line = sent_text(self, elapsed, payload)
        self.write(line, width=width or None, scroll_end=scroll_end, animate=False)

    def clear(self) -> Self:
        self._entries.clear()
        self._placeholder = False
        result = super().clear()
        self._show_placeholder()
        return result


def freeze_text(
    widget: Widget, elapsed: float, identity: str, protected: bool, *, live: bool = False,
) -> Text:
    label = "freeze refused" if protected else "freeze"
    text = _sent_prefix(widget, elapsed, "freeze", label)
    text.append(display_safe(identity), widget.get_component_rich_style("trace"))
    if live:
        detail = "SIGSTOP sent by the sensor"
    else:
        detail = "protected" if protected else "SIGSTOP, simulated: replay sends no signals"
    text.append(f"  {detail}")
    return text
