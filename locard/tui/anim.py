"""Animation timing, easing, and row-transition state for the Locard TUI."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from math import cos, exp, fsum, pi

from rich.cells import cell_len, get_character_cell_size
from rich.color import Color, blend_rgb
from rich.style import Style
from rich.text import Text
from textual.widgets import Static

from locard.events import ProcKey
from locard.snapshot import RootSnapshot


class Palette(Static):
    """Expose TCSS colors for styled spans in text renderables."""

    COMPONENT_CLASSES = {"quiet", "rule", "trace", "signal", "steel", "slate", "frost"}


def _palette_style(widget: Palette, name: str, fallback: Style) -> Style:
    """Return a TCSS component style, falling back when a mock widget omits newer classes."""
    try:
        return widget.get_component_rich_style(name)
    except KeyError:
        return fallback


def _append_coalesced(text: Text, cells: Iterable[tuple[str, Style]]) -> None:
    """Append consecutive (char, style) cells with matching styles as single spans."""
    run_chars: list[str] = []
    run_style: Style | None = None
    for char, style in cells:
        if style == run_style:
            run_chars.append(char)
        else:
            if run_chars:
                text.append("".join(run_chars), run_style)
            run_chars = [char]
            run_style = style
    if run_chars:
        text.append("".join(run_chars), run_style)


def evidence_segments(root: RootSnapshot) -> dict[str, float]:
    """Sum each detector's decayed bits on ``root``."""
    totals: dict[str, float] = {}
    for ev in root.evidence:
        totals[ev.detector] = fsum((totals.get(ev.detector, 0.0), ev.bits))
    return totals

EASE_TAU_S = 0.12  # Exponential ease time constant (~10% remaining after 0.28 s).
EASE_SNAP = 0.01  # Snap below the precision of the printed bits.
# Calm, purposeful animation durations (no strobing).
CROSS_FLASH_S = 0.75
APP_FLASH_S = 0.9
FADE_IN_S = 0.35
FREEZE_SHIMMER_S = 0.6
SPARK_SCROLL_S = 0.25

REVEAL_MAX_S = 0.5  # Cap on initial root tree reveal duration (design choice; tune on 1x).
REVEAL_ROW_S = 0.03  # Per-row reveal step (design choice; tune on 1x).

def _smoothstep(t: float) -> float:
    t = min(1.0, max(0.0, t))
    return t * t * (3.0 - 2.0 * t)


def _ease_out_cubic(t: float) -> float:
    t = min(1.0, max(0.0, t))
    return 1.0 - (1.0 - t) ** 3


def reveal_duration(rows: int) -> float:
    return min(REVEAL_MAX_S, REVEAL_ROW_S * max(0, rows))


def reveal_rows(total: int, elapsed_s: float) -> int:
    """Return how many top-down tree rows are visible elapsed_s after a root first appears."""
    if total <= 0:
        return 0
    if elapsed_s <= 0:
        return 1
    duration = reveal_duration(total)
    if elapsed_s >= duration:
        return total
    t = elapsed_s / duration
    eased = 1.0 - (1.0 - t) ** 2
    return 1 + int(eased * (total - 1))


def crossing_pulse(elapsed_s: float, duration_s: float = CROSS_FLASH_S) -> float:
    """Return a smooth raised-cosine crossing accent in [0.0, 1.0] (1.0 at t=0, settling to 0.0)."""
    if duration_s <= 0 or elapsed_s < 0 or elapsed_s >= duration_s:
        return 0.0
    t = elapsed_s / duration_s
    return 0.5 * (1.0 + cos(pi * t))

def _flash_phase(now_s: float, start_s: float, duration_s: float = CROSS_FLASH_S) -> str:
    if now_s >= start_s + duration_s:
        return "steady"
    return "active"


def fade_progress(elapsed_s: float) -> float:
    return _ease_out_cubic(elapsed_s / FADE_IN_S)


def shimmer_column(elapsed_s: float, width: int) -> int | None:
    if width <= 0 or elapsed_s >= FREEZE_SHIMMER_S:
        return None
    progress = _smoothstep(max(0.0, elapsed_s) / FREEZE_SHIMMER_S)
    return min(width - 1, int(width * progress))


def shimmer_position(elapsed_s: float, width: int) -> float | None:
    """Return the continuous eased shimmer center in [0, width - 1], or None when done."""
    if width <= 0 or elapsed_s >= FREEZE_SHIMMER_S:
        return None
    return _smoothstep(max(0.0, elapsed_s) / FREEZE_SHIMMER_S) * max(0, width - 1)

class RowAnimations:
    """Track first appearances, threshold crossings and current freezes for one display run."""

    def __init__(
        self,
        animate: bool = True,
        *,
        flash_s: float = CROSS_FLASH_S,
        fade_first_only: bool = False,
    ) -> None:
        self._animate = animate
        self._flash_s = flash_s
        self._fade_first_only = fade_first_only
        self.reset()

    def reset(self) -> None:
        self._baseline = True
        self._seen: set[ProcKey] = set()
        self._detected: set[ProcKey] = set()
        self._seen_detectors: dict[ProcKey, set[str]] = {}
        self._pending_reveal: set[ProcKey] = set()
        self._fading: dict[ProcKey, float] = {}
        self._fading_detectors: dict[tuple[ProcKey, str], float] = {}
        self._flashing: dict[ProcKey, float] = {}
        self._frozen: dict[ProcKey, float] = {}
        self._revealing: dict[ProcKey, tuple[float, float]] = {}

    def observe(
        self,
        roots: Iterable[RootSnapshot],
        now_s: float,
        frozen: Iterable[ProcKey] = (),
        *,
        selected_key: ProcKey | None = None,
        defer_unselected: bool = False,
    ) -> None:
        self._fading = {
            key: start for key, start in self._fading.items() if now_s < start + FADE_IN_S
        }
        self._fading_detectors = {
            item: start for item, start in self._fading_detectors.items() if now_s < start + FADE_IN_S
        }
        self._flashing = {
            key: start for key, start in self._flashing.items() if now_s < start + self._flash_s
        }
        self._revealing = {
            key: (start, dur)
            for key, (start, dur) in self._revealing.items()
            if now_s < start + dur
        }
        root_list = list(roots)
        active_keys = {root.key for root in root_list}
        self._seen_detectors = {
            key: dets for key, dets in self._seen_detectors.items() if key in active_keys
        }
        self._pending_reveal.intersection_update(active_keys)
        for root in root_list:
            key = root.key
            if key not in self._seen:
                first_root = not self._seen
                self._seen.add(key)
                if self._animate and not self._baseline:
                    if not self._fade_first_only or first_root:
                        self._fading[key] = now_s
                    if defer_unselected and key != selected_key:
                        self._pending_reveal.add(key)
                    else:
                        child_count = max(0, len(root.nodes) - 1)
                        if child_count > 1:
                            self._revealing[key] = (now_s, reveal_duration(child_count))
            dets = set(evidence_segments(root))
            seen_dets = self._seen_detectors.get(key)
            if seen_dets is None:
                self._seen_detectors[key] = dets
                if self._animate and not self._baseline:
                    for det in dets:
                        self._fading_detectors[(key, det)] = now_s
            else:
                new_dets = dets - seen_dets
                if new_dets:
                    seen_dets.update(new_dets)
                    if self._animate and not self._baseline:
                        for det in new_dets:
                            self._fading_detectors[(key, det)] = now_s
            if root.total_bits >= root.threshold_bits and key not in self._detected:
                self._detected.add(key)
                if self._animate and not self._baseline:
                    self._flashing[key] = now_s
        self._baseline = False
        self._frozen = {key: self._frozen.get(key, now_s) for key in frozen}

    def mark_selected(self, root: RootSnapshot | None, now_s: float) -> None:
        """Start a deferred tree reveal when an unselected non-baseline root is first selected."""
        if not self._animate or root is None or root.key not in self._pending_reveal:
            return
        self._pending_reveal.discard(root.key)
        child_count = max(0, len(root.nodes) - 1)
        if child_count > 1:
            self._revealing[root.key] = (now_s, reveal_duration(child_count))

    def flash(self, key: ProcKey, now_s: float) -> str:
        start = self._flashing.get(key)
        if start is not None:
            return _flash_phase(now_s, start, self._flash_s)
        return "steady" if key in self._detected else "none"

    def flash_intensity(self, key: ProcKey, now_s: float) -> float:
        """Return smooth crossing-accent intensity in [0.0, 1.0], or 0.0 when settled."""
        start = self._flashing.get(key)
        if not self._animate or start is None:
            return 0.0
        return crossing_pulse(now_s - start, self._flash_s)

    def fade(self, key: ProcKey, now_s: float) -> float:
        start = self._fading.get(key)
        if start is None or now_s >= start + FADE_IN_S:
            return 1.0
        return fade_progress(now_s - start)

    def detector_fades(self, key: ProcKey, now_s: float) -> dict[str, float]:
        """Return per-detector fade progress in [0.0, 1.0] for newly appeared detectors."""
        if not self._animate:
            return {}
        return {
            det: fade_progress(now_s - start)
            for (root_key, det), start in self._fading_detectors.items()
            if root_key == key and now_s < start + FADE_IN_S
        }

    def icy(self, key: ProcKey) -> bool:
        return key in self._frozen

    def shimmer(self, key: ProcKey, now_s: float, width: int) -> int | None:
        start = self._frozen.get(key)
        if not self._animate or start is None or now_s >= start + FREEZE_SHIMMER_S:
            return None
        return shimmer_column(now_s - start, width)

    def shimmer_pos(self, key: ProcKey, now_s: float, width: int) -> float | None:
        """Return the continuous shimmer position in [0, width - 1], or None when done."""
        start = self._frozen.get(key)
        if not self._animate or start is None or now_s >= start + FREEZE_SHIMMER_S:
            return None
        return shimmer_position(now_s - start, width)

    def reveal_limit(self, key: ProcKey, total: int, now_s: float) -> int | None:
        entry = self._revealing.get(key)
        if not self._animate or entry is None or total <= 1:
            return None
        start, _ = entry
        elapsed = now_s - start
        if elapsed >= reveal_duration(total):
            return None
        return reveal_rows(total, elapsed)

    def active(self, now_s: float) -> bool:
        return self._animate and (
            any(now_s < start + FADE_IN_S for start in self._fading.values())
            or any(now_s < start + FADE_IN_S for start in self._fading_detectors.values())
            or any(now_s < start + self._flash_s for start in self._flashing.values())
            or any(now_s < start + FREEZE_SHIMMER_S for start in self._frozen.values())
            or any(now_s < start + dur for start, dur in self._revealing.values())
        )

def _blend_style(base: Style, target: Style, fraction: float) -> Style:
    fraction = min(1.0, max(0.0, fraction))
    if fraction <= 0.0:
        return base
    if fraction >= 1.0 or base.color is None or target.color is None or base.color == target.color:
        return base if base.color is None or target.color is None else base + Style(color=target.color)
    rgb = blend_rgb(base.color.get_truecolor(), target.color.get_truecolor(), fraction)
    return base + Style(color=Color.from_triplet(rgb))


def _fade_style(style: Style, quiet: Style, progress: float) -> Style:
    if progress == 0.0:
        return quiet
    if progress == 1.0 or style.color is None or quiet.color is None or style.color == quiet.color:
        return style
    return _blend_style(style, quiet, 1.0 - progress)


def _style_frozen(
    text: Text, row: str, start: int, style: Style | None, anim: RowAnimations, key: ProcKey,
    now_s: float, width: int, *, frost: Style | None = None, base_style: Style | None = None,
) -> None:
    if style is not None:
        text.stylize(style, start, start + len(row))
    pos = anim.shimmer_pos(key, now_s, min(width, cell_len(row)))
    if pos is None:
        return
    base = style if style is not None else (base_style if base_style is not None else Style())
    glow_target = frost if frost is not None else Style(color=Color.from_rgb(220, 235, 242))
    radius = 2.4
    col = 0.0
    for offset, char in enumerate(row, start):
        cell_w = get_character_cell_size(char)
        dist = abs((col + 0.5 * cell_w) - pos)
        if dist < radius:
            strength = 0.45 * (1.0 + cos(pi * dist / radius))
            text.stylize(_blend_style(base, glow_target, strength), offset, offset + 1)
        col += cell_w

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
