"""Responsive sizing, sparklines, and 2x4 Braille charts for the Locard TUI."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from itertools import pairwise
import re

from rich.style import Style
from rich.text import Text

from locard.snapshot import RootSnapshot
from locard.sources import NS_PER_S
from locard.tui.anim import Palette, _append_coalesced, _blend_style, _palette_style

# Minimum dimensions and large-terminal layout breakpoints.
METER_WIDTH = 44
METER_MAX_WIDTH = 120
STORY_METER_MAX_WIDTH = 100
TRACE_POINTS = 32
TRACE_MAX_POINTS = 120
CHART_TWO_ROW_PANE = 16
CHART_FOUR_ROW_PANE = 24
STORY_CHART_ROWS = 3
STORY_CHART_MIN_TERMINAL_ROWS = 32
STORY_BREAKDOWN_MIN_ROWS = 3
TREE_WIDTH_MIN = 26
TREE_WIDTH_MAX = 40
SENSOR_WIDTH_MIN = 35
SENSOR_WIDTH_MAX = 60
LEGACY_MAX_COLUMNS = 100
WIDE_FROM_COLUMNS = 120
LARGE_FROM_COLUMNS = 160
WIDE_FULL_COLUMNS = 180

SPARK = "▁▂▃▄▅▆▇█"
BRAILLE_BASE = 0x2800
# Unicode Braille dot bitmasks ordered (row 0..3) x (col 0..1).
_BRAILLE_BITS = (
    (0x01, 0x08),
    (0x02, 0x10),
    (0x04, 0x20),
    (0x40, 0x80),
)
EVIDENCE_LABEL = "Evidence  "
OVER_TIME_LABEL = "Over time"
LOOP_LABEL = "Loop      "
# Reserve suffix space for the loop value, threshold and last alarm time.
CHART_SUFFIX_WIDTH = 38

CHART_SCALE_FACTOR = 1.5  # Threshold sits at 2/3 of the plot height; never rescales at crossing.
CLAMP_MARK = "▴"  # Single-cell peak marker for values above CHART_SCALE_FACTOR * threshold.

def meter_width(column_width: int) -> int:
    available = column_width - len(EVIDENCE_LABEL) - CHART_SUFFIX_WIDTH
    return min(METER_MAX_WIDTH, max(METER_WIDTH, available))

def _column_width(columns: int, minimum: int, maximum: int) -> int:
    fraction = (columns - WIDE_FROM_COLUMNS) / (WIDE_FULL_COLUMNS - WIDE_FROM_COLUMNS)
    return minimum + round(min(1.0, max(0.0, fraction)) * (maximum - minimum))


def tree_width(columns: int) -> int:
    return _column_width(columns, TREE_WIDTH_MIN, TREE_WIDTH_MAX)


def sensor_width(columns: int) -> int:
    return _column_width(columns, SENSOR_WIDTH_MIN, SENSOR_WIDTH_MAX)


def chart_height(pane_rows: int) -> int:
    if pane_rows >= CHART_FOUR_ROW_PANE:
        return 4
    if pane_rows >= CHART_TWO_ROW_PANE:
        return 2
    return 1


def chart_rows(
    values: Iterable[float], width: int, rows: int, scale: float, mark: float | None = None,
) -> list[str]:
    """Draw the newest samples as columns of eighth-cell blocks, top row first."""
    def level(value: float) -> int:
        fraction = min(1.0, max(0.0, value / scale)) if scale else 0.0
        return round(fraction * (rows * len(SPARK) - 1))

    levels = [level(value) for value in list(values)[-width:]] if width > 0 else []
    mark_level = level(mark) if mark is not None and rows > 1 else None
    chart = []
    for row in reversed(range(rows)):
        base = row * len(SPARK)
        cells = []
        for value in levels:
            on_mark = mark_level is not None and mark_level // len(SPARK) == row
            if value < base or (on_mark and value == 0 and mark_level > 0):
                cells.append("┄" if on_mark else " ")
            else:
                cells.append(SPARK[min(value - base, len(SPARK) - 1)])
        chart.append("".join(cells))
    return chart

@dataclass(frozen=True, slots=True)
class BraillePlot:
    """Pure Braille line plot geometry and semantic cell metadata."""

    rows: tuple[str, ...]
    threshold_row: int
    peak: float
    clamped: bool
    data_mask: tuple[tuple[bool, ...], ...]
    above_mask: tuple[tuple[bool, ...], ...]
    peak_cell: tuple[int, int] | None
    crossed_cell: tuple[int, int] | None


def braille_chart(
    values: Sequence[float],
    width: int,
    rows: int,
    scale: float,
    *,
    threshold: float | None = None,
) -> BraillePlot:
    """Render a crisp 2x4-subpixel Unicode Braille trajectory plot."""
    if width <= 0 or rows <= 0:
        return BraillePlot((), 0, 0.0, False, (), (), None, None)

    dot_w = 2 * width
    dot_h = 4 * rows
    # Keep a fixed 1-cell (2-dot-column) x-stride per sample so history scrolls smoothly.
    pts = list(values)[-width:]
    peak = max(pts, default=0.0)
    clamped = scale > 0 and peak > scale

    def to_py(val: float) -> int:
        frac = min(1.0, max(0.0, val / scale)) if scale > 0 else 0.0
        return (dot_h - 1) - round(frac * (dot_h - 1))

    thr_py: int | None = None
    thr_row = 0
    if threshold is not None and scale > 0 and rows > 1:
        thr_py = to_py(threshold)
        thr_row = thr_py // 4

    data_grid = [[0] * width for _ in range(rows)]
    above_grid = [[False] * width for _ in range(rows)]

    def set_dot(px: int, py: int, above: bool) -> None:
        if 0 <= px < dot_w and 0 <= py < dot_h:
            col, cx = px // 2, px % 2
            row, cy = py // 4, py % 4
            data_grid[row][col] |= _BRAILLE_BITS[cy][cx]
            if above:
                above_grid[row][col] = True

    crossed_cell: tuple[int, int] | None = None
    peak_cell: tuple[int, int] | None = None
    if pts:
        peak_idx = max(range(len(pts)), key=lambda i: (pts[i], i)) if peak > 0 else -1
        seen_below = False
        prev_y: int | None = None
        prev_above = False

        for idx, val in enumerate(pts):
            py = to_py(val)
            px = 2 * idx
            above = threshold is not None and scale > 0 and val >= threshold
            if threshold is not None:
                if val < threshold:
                    seen_below = True
                elif seen_below and crossed_cell is None:
                    crossed_cell = (py // 4, px // 2)

            set_dot(px, py, above)
            set_dot(px + 1, py, above)
            if prev_y is not None and prev_y != py:
                step_lo, step_hi = min(prev_y, py), max(prev_y, py)
                for sy in range(step_lo, step_hi + 1):
                    dot_above = (above or prev_above) and (thr_py is None or sy <= thr_py)
                    set_dot(px, sy, dot_above)
            if idx == peak_idx:
                peak_cell = (0 if clamped else py // 4, px // 2)
            prev_y = py
            prev_above = above

    ref_char = ""
    if thr_py is not None:
        # Single left dot per cell creates a quiet, whisper-thin threshold reference line.
        ref_char = chr(BRAILLE_BASE + _BRAILLE_BITS[thr_py % 4][0])

    rendered_rows: list[str] = []
    for r in range(rows):
        chars: list[str] = []
        for c in range(width):
            mask = data_grid[r][c]
            if clamped and peak_cell == (r, c):
                chars.append(CLAMP_MARK)
            elif mask:
                chars.append(chr(BRAILLE_BASE + mask))
            elif thr_py is not None and r == thr_row:
                chars.append(ref_char)
            else:
                chars.append(" ")
        rendered_rows.append("".join(chars))

    return BraillePlot(
        rows=tuple(rendered_rows),
        threshold_row=thr_row,
        peak=peak,
        clamped=clamped,
        data_mask=tuple(tuple(bool(cell) for cell in row) for row in data_grid),
        above_mask=tuple(tuple(row) for row in above_grid),
        peak_cell=peak_cell,
        crossed_cell=crossed_cell,
    )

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
    scrolled = _scroll_points(points, scroll)
    (row,) = chart_rows(scrolled, width, 1, scale)
    text = Text(row, style=trace)
    text.highlight_regex("▁+", quiet)
    return text

def _style_chart_row(
    row: str, *, is_bottom: bool, quiet: Style, trace: Style, signal: Style | None = None,
) -> Text:
    # Leave blank cells unstyled so SVG screenshots preserve column offsets.
    line = Text(row)
    if is_bottom:
        line.highlight_regex(f"[{SPARK[1:]}]+", trace)
        line.highlight_regex("▁+", quiet)
    else:
        line.highlight_regex(f"[{SPARK}]+", trace)
    line.highlight_regex("┄+", quiet)
    if CLAMP_MARK in row:
        line.highlight_regex(re.escape(CLAMP_MARK) + "+", signal or trace)
    return line


def _append_chart(
    text: Text, label: str, suffix: Text, chart: list[str], quiet: Style, trace: Style,
    signal: Style, alarms: Iterable[bool] = (),
) -> None:
    bottom = len(chart) - 1
    for index, row in enumerate(chart):
        if index:
            text.append("\n" + " " * len(label))
        else:
            text.append(label, quiet)
        line = _style_chart_row(row, is_bottom=(index == bottom), quiet=quiet, trace=trace)
        bar_glyphs = SPARK[1:] if index == bottom else SPARK
        for column, (cell, is_alarm) in enumerate(zip(row, alarms)):
            if is_alarm and cell in bar_glyphs:
                line.stylize(signal, column, column + 1)
        text.append(line)
        if index == 0:
            text.append(suffix)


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
    evidence_suffix = Text("  ")
    evidence_suffix.append(f"┄ {root.threshold_bits:.1f}", signal)
    if crossed_ns is not None:
        elapsed = (crossed_ns - first_ns) / NS_PER_S
        evidence_suffix.append("  ")
        evidence_suffix.append(f"crossed at +{elapsed:.1f} s", quiet)

    loop = root.loop
    loop_suffix = Text()
    if loop is not None:
        loop_suffix.append("  ")
        loop_suffix.append(f"S {loop.s:.1f} / h {loop.h:.1f}", quiet)
        if loop.last_alarm_s is not None and loop.last_alarm_ns is not None:
            elapsed = (loop.last_alarm_ns - first_ns) / NS_PER_S
            loop_suffix.append("  ")
            loop_suffix.append(f"alarm {loop.last_alarm_s:.1f} at +{elapsed:.1f} s", signal)
    suffix_room = widget.size.width - len(EVIDENCE_LABEL)
    suffix_width = max(evidence_suffix.cell_len, loop_suffix.cell_len)
    width = max(1, min(TRACE_POINTS, suffix_room - suffix_width))

    text = Text()
    values = list(totals)[-width:] if width > 0 else []
    if values:
        scale = max(root.threshold_bits, max(values))
        chart = chart_rows(values, width, 1, scale)
        _append_chart(text, EVIDENCE_LABEL, evidence_suffix, chart, quiet, trace, signal)
        text.append("\n")
    if loop is None:
        text.append(LOOP_LABEL, quiet)
        text.append("no turns yet", quiet)
        return text

    # Interpolate before trimming so a hidden previous point still sets the start.
    points = list(history)
    if points and newest_progress < 1.0:
        value, is_alarm = points[-1]
        prev = points[-2][0] if len(points) > 1 else 0.0
        points[-1] = (prev + (value - prev) * max(0.0, newest_progress), is_alarm)
    scale = max(loop.h, loop.last_alarm_s or 0.0)
    values = _scroll_points([value for value, _ in points], scroll)[-width:] if width > 0 else []
    alarms = [is_alarm for _, is_alarm in points]
    if scroll < 0.5 and alarms:
        alarms = [False, *alarms[:-1]]
    alarms = alarms[-width:] if width > 0 else []
    chart = chart_rows(values, width, 1, scale)
    _append_chart(text, LOOP_LABEL, loop_suffix, chart, quiet, trace, signal, alarms)
    return text


def _duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, seconds = divmod(int(seconds), 60)
    return f"{minutes} m {seconds} s"


def _story_chart_row(
    widget: Palette,
    root: RootSnapshot,
    totals: Iterable[float],
    first_ns: int,
    crossed_ns: int | None,
    rows: int,
    plot_width: int,
    *,
    pulse: float = 0.0,
) -> Text:
    quiet = widget.get_component_rich_style("quiet")
    trace = widget.get_component_rich_style("trace")
    signal = widget.get_component_rich_style("signal")
    frost = _palette_style(widget, "frost", trace)
    values = list(totals)[-plot_width:] if plot_width > 0 else []
    if not values:
        return Text()

    threshold = root.threshold_bits
    scale = CHART_SCALE_FACTOR * threshold
    plot = braille_chart(values, plot_width, rows, scale, threshold=threshold)

    column_width = widget.size.width
    label = Text(OVER_TIME_LABEL, style=quiet)
    if crossed_ns is not None:
        elapsed = (crossed_ns - first_ns) / NS_PER_S
        label.append("   ")
        cross_style = _blend_style(signal, frost, 0.5 * pulse) if pulse > 0 else quiet
        label.append(f"crossed at +{elapsed:.1f} s", cross_style)
    if plot.peak > 0:
        label.append("   ")
        label.append(f"peak {plot.peak:.1f}", quiet)
        if plot.clamped:
            label.append(" ")
            label.append(f"({CLAMP_MARK} >{scale:.1f})", signal)
    if column_width > 0 and label.cell_len > column_width:
        label.truncate(column_width, overflow="ellipsis")

    right_labels: dict[int, tuple[str, Style]] = {}
    if rows >= 3 and 0 != plot.threshold_row:
        right_labels[0] = (f"  {scale:.1f}", quiet)
    right_labels[plot.threshold_row] = (f"  ┄ {threshold:.1f}", signal)
    if rows >= 3 and (rows - 1) != plot.threshold_row:
        right_labels[rows - 1] = ("  0", quiet)

    text = Text()
    text.append(label)
    peak_style = _blend_style(signal + Style(bold=True), frost, 0.65 * pulse)
    cross_cell_style = signal + Style(bold=True)
    for r, row_str in enumerate(plot.rows):
        text.append("\n")
        suffix_entry = right_labels.get(r)
        limit = plot_width if suffix_entry is not None else len(row_str.rstrip())
        cells: list[tuple[str, Style]] = []
        for c in range(limit):
            ch = row_str[c]
            if ch == " ":
                cells.append((ch, Style.null()))
            elif plot.clamped and plot.peak_cell == (r, c):
                cells.append((ch, peak_style))
            elif plot.crossed_cell == (r, c):
                cells.append((ch, cross_cell_style))
            elif plot.data_mask[r][c]:
                cells.append((ch, signal if plot.above_mask[r][c] else trace))
            else:
                cells.append((ch, quiet))
        line = Text(no_wrap=True, overflow="ellipsis")
        _append_coalesced(line, cells)
        if suffix_entry is not None:
            suffix_text, suffix_style = suffix_entry
            if column_width > 0:
                avail = max(0, column_width - plot_width)
                if len(suffix_text) > avail:
                    suffix_text = suffix_text[:max(0, avail - 1)] + ("…" if avail > 0 else "")
            if suffix_text:
                line.append(suffix_text, suffix_style)
        text.append(line)
    return text
