"""Format snapshots and emitted payloads using only their display-safe fields."""

from __future__ import annotations

from collections.abc import Iterable
from math import fsum

from rich.style import Style
from rich.text import Text
from textual.widget import Widget
from textual.widgets import Static

from sentinel_edr.events import ProcKey
from sentinel_edr.snapshot import RootSnapshot

# T1c design caps the selected tree preview and the horizontal meter.
CHILD_LIMIT = 6
METER_WIDTH = 44
SOLID = "█▓▰▮▥▨"
HOLLOW = "░▒▱▯┆┊"
SPARK = "▁▂▃▄▅▆▇█"
EVENT_MARKS = {"taint_flow": "→", "agent_detected": "◆", "canary_touch": "◇", "local_model": "▪"}


class Palette(Static):
    """Expose TCSS colors for styled spans in text renderables."""

    COMPONENT_CLASSES = {"quiet", "rule", "trace", "signal"}


def agents_text(
    widget: Palette, roots: tuple[RootSnapshot, ...], selected_key: ProcKey | None
) -> Text:
    quiet = widget.get_component_rich_style("quiet")
    trace = widget.get_component_rich_style("trace")
    text = Text(no_wrap=True, overflow="ellipsis")
    for root in roots:
        selected = root.key == selected_key
        style = quiet if root.total_bits == 0 else trace
        text.append("› " if selected else "  ", style)
        text.append(root.identity, style + Style(bold=True) if selected else style)
        text.append("\n")
        if not selected:
            continue
        # Snapshot descendants have no display order. Visit siblings in process start order.
        children = sorted(root.nodes[1:], key=lambda node: (node.key.start_ns, node.key.pid))
        children_by_parent: dict[ProcKey | None, list[ProcKey]] = {}
        for node in children:
            children_by_parent.setdefault(node.parent, []).append(node.key)
        by_key = {node.key: node for node in children}
        todo = [(key, "") for key in reversed(children_by_parent.get(root.key, []))]
        displayed = 0
        while todo and displayed < CHILD_LIMIT:
            key, indent = todo.pop()
            node = by_key[key]
            last = key == children_by_parent[node.parent][-1]
            text.append("  " + indent + ("└ " if last else "├ "), quiet)
            text.append(f"{node.identity}\n", style)
            prefix = indent + ("  " if last else "│ ")
            todo.extend((k, prefix) for k in reversed(children_by_parent.get(key, [])))
            displayed += 1
        if len(children) > displayed:
            text.append(f"  +{len(children) - displayed} more\n", quiet)
    if not roots:
        text.append("No enrolled agents", quiet)
    text.rstrip()
    return text


def evidence_text(
    widget: Palette, root: RootSnapshot | None, history: Iterable[tuple[float, bool]]
) -> Text:
    quiet = widget.get_component_rich_style("quiet")
    rule = widget.get_component_rich_style("rule")
    trace = widget.get_component_rich_style("trace")
    signal = widget.get_component_rich_style("signal")
    text = Text("Evidence")
    text.stylize(quiet)
    if root is None:
        return text

    total, threshold = root.total_bits, root.threshold_bits
    ratio = total / threshold
    crossed = ratio >= 1
    label = signal + Style(bold=True) if crossed else signal
    text.append(f"   {total:.1f} of {threshold:.1f} bits", label)
    if ratio > 1:
        text.append(f"   ▸ {ratio:.1f}x", signal)
    text.append("\n")

    bits: dict[str, float] = {}
    for item in root.evidence:
        bits[item.detector] = bits.get(item.detector, 0) + item.bits
    # Snapshots carry the strongest entries. The meter accounts for any remaining bits.
    remainder = total - fsum(bits.values())
    if remainder >= 0.05:
        bits["other"] = remainder
    glyphs = dict(zip(bits, SOLID if crossed else HOLLOW))
    width = max(1, min(METER_WIDTH, widget.size.width - 1))
    filled = min(width, max(len(bits), round(ratio * width))) if total > 0 else 0
    edge = 0
    cumulative = 0.0
    for i, (detector, bit_count) in enumerate(bits.items()):
        cumulative += bit_count
        proportional = round(cumulative / total * filled) if total > 0 else 0
        remaining = max(0, filled - (len(bits) - i - 1))
        end = min(max(edge + 1, proportional), remaining)
        text.append(glyphs[detector] * (end - edge), signal)
        edge = end
    text.append("─" * (width - edge), rule)
    text.append("│\n", signal)
    for item in root.evidence:
        text.append(f"{glyphs[item.detector]} {item.detector} ", quiet)
        text.append(f"{item.bits:.1f} bits", signal)
        text.append(f"  {item.detail}\n")
    if "other" in bits:
        text.append(f"{glyphs['other']} other ", quiet)
        text.append(f"{remainder:.1f} bits\n", signal)

    loop = root.loop
    if loop is not None:
        text.append("\nAgent loop  ", quiet)
        text.append(f"S {loop.s:.1f}", trace)
        if loop.last_alarm_s is not None:
            text.append(f"   last alarm {loop.last_alarm_s:.1f}", signal)
        text.append("\n")
        points = list(history)[-max(1, width - 8):]
        if any(is_alarm for _, is_alarm in points):
            text.append("".join("◆" if is_alarm else " " for _, is_alarm in points) + "\n", signal)
        text.append("┄" * max(8, len(points)) + f" h {loop.h:.1f}\n", signal)
        text.append(
            "".join(
                " " if is_alarm else SPARK[round(min(1.0, s / loop.h) * (len(SPARK) - 1))]
                for s, is_alarm in points
            ),
            trace,
        )
    text.rstrip()
    return text


def sent_text(widget: Widget, elapsed: float, payload: dict) -> Text:
    kind = payload["event_type"]
    quiet = widget.get_component_rich_style("quiet")
    signal = widget.get_component_rich_style("signal")
    trace = widget.get_component_rich_style("trace")
    clock = f"+{elapsed:.1f} s"
    text = Text(f"{clock:<9} ")
    text.stylize(quiet)
    text.append(f"{EVENT_MARKS[kind]} {kind:<14} ", signal)
    if kind == "taint_flow":
        detail = payload["evidence"][0]["detail"]
        domain = payload["domain"]
        text.append(detail if detail.endswith(domain) else f"{detail} → {domain}")
    else:
        bits = fsum(item["bits"] for item in payload["evidence"])
        text.append(payload["process"], trace)
        text.append(f"  {bits:.1f} bits", signal)
    return text
