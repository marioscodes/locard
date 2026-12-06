"""Pure, I/O-free detection pipeline wiring tree, netmap, enrollment and detectors (T20).

What: ``Pipeline`` accepts one event at a time via ``feed(ev)`` and periodic time
advances via ``tick(now_ns)``, returning validated ``agent-event`` payload dicts
for ``EventQueue.put``.

Why it is built this way:
- **No I/O and no wall clock.** Replay and the live sensor run the exact same
  detection code, so every test against a recording tests the live path.
- **One fixed order inside ``feed``:** ``tree.apply`` -> ``netmap.apply`` (``Dns``)
  -> ``enrollment.observe`` -> canary (``FileOpen``) -> taint -> each extra
  detector -> findings with an ``event_type`` become payloads via
  ``report.build_event``.
- **Enrollment as gate (E5, E39).** Canaries still alarm outside enrolled trees
  (E40); taint runs tree-wide inside enrolled trees (E50) while protecting all
  AI destinations in ``NetMap`` via ``rules.ai_destination_for`` (E66).
- **Freeze hook, still no I/O (E106, E131, E182).** ``responder`` and ``freeze_enabled`` are
  plain callables handed in by ``__main__``. For ``canary_touch`` and ``taint_flow`` in an
  enrolled tree, and only when ``freeze_enabled()`` is True, the pipeline calls
  ``responder(trigger_key)`` and uses its outcome as ``action_taken``. When the pipeline
  skips the responder, ``action_taken`` is ``"logged"``. ``agent_detected`` and
  ``local_model`` never call it: they are statistical or informational, and a wrong freeze
  stops someone's work (E106 (b)). The signals and the state file live in ``response.py``,
  so replay and tests run the same code with lambdas.
- **Container-level wording in ``/proc`` mode (E137 (b)).** With ``--source proc`` an inotify
  hit on a canary or sensitive file is attributed to the one live agent root
  (``live_agent_root``, see ``procsource.py``), not to the process that read it, which inotify
  cannot tell us. So ``attribution="container"`` changes only the evidence ``detail`` to name
  the *agent tree* and say "(container-level)"; the wire format (``events.py``, the contract)
  is unchanged. Tracee and replay keep ``"process"`` and today's text, because there the
  reader is known.
- **Policy domains are destinations only (E133).** ``set_policy_domains`` adds the dashboard's
  ``ai_tool_domains`` as taint destinations and NetMap-protected names. They never reach
  ``Enrollment`` (it only sees the local ``ai_domains.toml``), because chat sites that every
  browser visits must never enroll a process. Where the local list names a domain too, the
  local entry wins (so ``enroll = true`` keeps enrolling).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from locard import report
from locard.behaviour import Behaviour, load_behaviour
from locard.canary import CanaryRules, CanaryWatch, Touch, load_canary_rules
from locard.detectors.agent_loop import AgentLoopDetector, load_agent_loop_config
from locard.detectors.base import Detector, Finding
from locard.detectors.lineage import (
    LineageDetector,
    load_lineage_config,
    load_lineage_model,
)
from locard.detectors.taint import (
    Flow,
    SensitiveRules,
    TaintWatch,
    load_sensitive_rules,
)
from locard.enroll import (
    AI_DOMAIN,
    LOCAL_AI,
    MODEL_FILE,
    AiSignalRules,
    Enrollment,
    FileReader,
    Signal,
    is_loopback,
    load_ai_signal_rules,
)
from locard.events import AnyEvent, Connect, Dns, Exec, FileOpen, ProcKey
from locard.fusion import FusionConfig, Ledger, load_fusion_config
from locard.loop_context import LoopContext
from locard.netmap import NetMap
from locard.snapshot import (
    MAX_ACTIVITY_CHARS,
    MAX_ACTIVITY_ITEMS,
    MAX_SNAPSHOT_NODES,
    ActivityItem,
    NodeSnapshot,
    RootSnapshot,
    Snapshot,
    sanitise_activity_text,
)
from locard.tree import Node, ProcessTree, load_identity_rules

# E106 (b): only these near-certain detections may freeze an agent.
FREEZE_TRIGGERS = frozenset({"canary_touch", "taint_flow"})

log = logging.getLogger(__name__)

# E137 (b): marker added to the evidence detail when inotify hits are attributed per container.
CONTAINER_LEVEL = "(container-level)"

# T20 frozen interface default (10 s); unverified interval between tree prune sweeps.
DEFAULT_PRUNE_EVERY_NS = 10 * 10**9

# E16 (draft, unverified): 60 s grace period after process exit before pruning a tree.
DEFAULT_PRUNE_GRACE_NS = 60 * 10**9


def _activity_argv_prefix(argv: tuple[str, ...]) -> str:
    """Take enough of a space-joined argv to detect truncation after escaping."""
    parts: list[str] = []
    remaining = MAX_ACTIVITY_CHARS + 1
    for arg in argv:
        part = arg[:remaining]
        parts.append(part)
        remaining -= len(part) + 1  # Reserve a space if there is another argument.
        if remaining < 0:
            break
    return " ".join(parts)


def default_detectors(
    config_dir: Path | None = None,
    *,
    root_of: Callable[[ProcKey], ProcKey | None] | None = None,
    wire_name: Callable[[str], str] | None = None,
) -> tuple[Detector, ...]:
    """Return the default detectors configured from ``config_dir`` (E90, E110, E116).

    Always ``agent_loop``; plus ``lineage`` when ``<config_dir>/lineage_model.json`` exists.
    The model is fitted offline (E135), so a fresh clone has none: then log ONE warning and run
    without lineage rather than refuse to start. ``root_of`` lets lineage follow root merges.
    ``wire_name`` gives lineage evidence the same reporting identities as process chains.
    """
    if config_dir is not None:
        agent_loop_cfg = load_agent_loop_config(config_dir / "agent_loop.toml")
        lineage_cfg_path: Path | None = config_dir / "lineage.toml"
        model_path: Path | None = config_dir / "lineage_model.json"
    else:
        agent_loop_cfg = load_agent_loop_config()
        lineage_cfg_path = None
        model_path = None
    detectors: list[Detector] = [AgentLoopDetector(agent_loop_cfg)]
    # None -> load_lineage_model()'s own default location (the shipped config/ directory).
    if model_path is not None and not model_path.exists():
        log.warning("lineage model %s not found: running without the lineage detector", model_path)
        return tuple(detectors)
    try:
        model = load_lineage_model(model_path)
    except FileNotFoundError:
        log.warning("lineage model not found: running without the lineage detector")
        return tuple(detectors)
    detectors.append(
        LineageDetector(load_lineage_config(lineage_cfg_path), model, root_of=root_of, wire_name=wire_name)
    )
    return tuple(detectors)


@dataclass
class PipelineStats:
    """Counters updated as events flow through ``Pipeline``."""

    events: int = 0
    payloads: int = 0
    enrolled_roots: int = 0  # cumulative count of roots ever enrolled (E84)
    live_roots: int = 0  # currently live enrolled roots (E84)
    dropped_payloads: int = 0  # findings dropped due to ValueError/KeyError (E84)
    findings: dict[str, int] = field(default_factory=dict)


class Pipeline:
    """Single-threaded, I/O-free sensor pipeline from ``AnyEvent`` to wire payloads."""

    def __init__(
        self,
        *,
        agent_id: str,
        policy_version: Callable[[], int],
        config_dir: Path | None = None,
        manifest_path: Path | None = None,
        detectors: Sequence[Detector] | None = (),
        prune_every_ns: int = DEFAULT_PRUNE_EVERY_NS,
        prune_grace_ns: int = DEFAULT_PRUNE_GRACE_NS,
        read_file: FileReader | None = None,
        responder: Callable[[ProcKey], str] | None = None,
        freeze_enabled: Callable[[], bool] = lambda: False,
        attribution: Literal["process", "container"] = "process",
        wire_name: Callable[[str], str] | None = None,
    ) -> None:
        """Initialise the detection pipeline.

        ``read_file`` is passed by live sources so ``Enrollment`` verifies model-file magic
        bytes (at most 8 bytes); replays pass ``None`` so replays stay deterministic (E39, E126).
        ``wire_name`` is applied before formatting evidence so truncation cannot expose a plain
        name. The tree keeps plain identities for detection and offline analysis.
        """
        self._agent_id = agent_id
        # E131: freeze_enabled() combines response.toml `freeze` and the policy mode
        # in __main__. Default: log only.
        self._responder = responder
        self._freeze_enabled = freeze_enabled
        # E137 (b): "container" for --source proc (inotify hits go to the agent tree).
        if attribution not in ("process", "container"):
            raise ValueError(f"attribution must be 'process' or 'container', got {attribution!r}")
        self._attribution = attribution
        self._policy_version = policy_version
        self._prune_every_ns = prune_every_ns
        self._prune_grace_ns = prune_grace_ns
        self._wire_name = wire_name if wire_name is not None else lambda name: name

        if config_dir is not None:
            ai_rules = load_ai_signal_rules(
                path=config_dir / "ai_signals.toml",
                domains_path=config_dir / "ai_domains.toml",
            )
            canary_rules = load_canary_rules(
                path=config_dir / "canaries.toml",
                manifest_path=manifest_path,
            )
            sensitive_rules = load_sensitive_rules(path=config_dir / "sensitive.toml")
            fusion_cfg = load_fusion_config(path=config_dir / "fusion.toml")
            identity_rules = load_identity_rules(config_dir / "identity.toml")
        else:
            ai_rules = load_ai_signal_rules()
            canary_rules = load_canary_rules(manifest_path=manifest_path)
            sensitive_rules = load_sensitive_rules()
            fusion_cfg = load_fusion_config()
            identity_rules = None

        self._ai_rules: AiSignalRules = ai_rules
        self._canary_rules: CanaryRules = canary_rules
        self._sensitive_rules: SensitiveRules = sensitive_rules
        self._fusion_cfg: FusionConfig = fusion_cfg

        self.tree = ProcessTree(identity_rules=identity_rules)
        behaviour = load_behaviour(config_dir)
        self._behaviour = Behaviour(behaviour, self.tree) if behaviour.enabled or behaviour.loop_context else None
        self._loop_context = LoopContext() if behaviour.loop_context else None
        # E66: protect every AI destination (including enroll=false shared Google domains).
        # E133: policy domains (set later by the runner) are checked after the local list.
        self._policy_domains: dict[str, str] = {}  # domain -> tool name from the policy
        self._netmap = NetMap(protect=lambda name: self._destination_for(name) is not None)
        self._enroll = Enrollment(
            self.tree,
            self._netmap,
            ai_rules,
            read_file=read_file,
        )
        self._canary = CanaryWatch(canary_rules, self.tree, root_of=self._enroll.root_of)
        self._taint = TaintWatch(
            sensitive_rules,
            self.tree,
            self._netmap,
            ai_destination_for=self._destination_for,
            root_of=self._enroll.root_of,
        )
        self._ledger = Ledger(fusion_cfg)
        # E110: None = the defaults, built here because lineage needs enrollment's root_of.
        self._detectors = (
            default_detectors(config_dir, root_of=self._enroll.root_of, wire_name=self._wire_name)
            if detectors is None
            else tuple(detectors)
        )
        self._enrolled_roots: set[ProcKey] = set()
        self._activity: dict[ProcKey, list[ActivityItem]] = {}
        self._local_model_sent: set[ProcKey] = set()
        self._last_prune_ns: int | None = None
        self.stats = PipelineStats()

    def set_policy_domains(self, domains: Mapping[str, Sequence[str]]) -> None:
        """Replace the policy's AI-tool domains, used as taint destinations only (E133).

        ``domains`` is the policy's ``ai_tool_domains`` (``{"ChatGPT": ["chatgpt.com"]}``).
        Each call replaces the previous set, so a domain removed in the dashboard goes away.
        Enrollment is untouched: these names never enroll a process.
        """
        found: dict[str, str] = {}
        for tool, hosts in domains.items():
            # A bad entry is skipped with one warning; valid entries still work. The 64-char cap
            # is the ai_tool length limit in edr/schema/event.schema.json.
            if not isinstance(tool, str) or not tool or len(tool) > 64 or not isinstance(hosts, (list, tuple)):
                log.warning("pipeline: skipping malformed policy domain entry %r", str(tool)[:64])
                continue
            for host in hosts:
                if not isinstance(host, str):
                    log.warning("pipeline: skipping non-string policy domain for %r", tool)
                    continue
                name = host.strip().rstrip(".").lower()
                # E145: the tool that comes first in sorted order owns a shared domain.
                if name and (name not in found or tool < found[name]):
                    found[name] = tool
        self._policy_domains = found

    def _destination_for(self, name: str) -> str | None:
        """Local ``ai_domains.toml`` first (it wins, E133), then the policy domains."""
        local = self._ai_rules.ai_destination_for(name)
        if local is not None:
            return local
        name = name.rstrip(".").lower()
        for domain in sorted(self._policy_domains):  # sorted: same answer on every run
            if name == domain or name.endswith("." + domain):
                return domain
        return None

    @property
    def netmap(self) -> NetMap:
        """Public accessor for the sensor's IP-to-domain table (startup seeding, E100)."""
        return self._netmap

    @property
    def enrollment(self) -> Enrollment:
        """Public accessor for enrollment, which ``Freezer.freeze`` needs to pick its target (E106 (d))."""
        return self._enroll

    @property
    def ai_rules(self) -> AiSignalRules:
        """Public accessor for loaded AI signal and domain rules."""
        return self._ai_rules

    def live_agent_root(self) -> ProcKey | None:
        """The one live enrolled root, or None when zero or several are live (E137 (a)).

        ``__main__`` hands this to ``proc_source`` as ``attribute_to``. Exactly one, because with
        two agents an inotify hit could belong to either, and guessing would blame the wrong one.
        """
        live = [
            root
            for root in self._enrolled_roots
            if (node := self.tree.get(root)) is not None and node.exited_ns is None
        ]
        return live[0] if len(live) == 1 else None

    def feed(self, ev: AnyEvent) -> list[dict]:
        """Process one event and return ``agent-event`` payloads ready for ``EventQueue.put``."""
        self.stats.events += 1
        node = self.tree.apply(ev)
        if node is None:
            return []  # E6, E35: thread Fork creates no process node

        if isinstance(ev, Dns):
            # E89 (T33): attribute DNS answers to the receiving process (node.key).
            self._netmap.apply(ev, node.key)

        if self._loop_context is not None and isinstance(ev, Exec):
            self._loop_context.forget(node.key)

        sig = self._enroll.observe(ev, node)
        if sig is not None:
            self._sync_enrolled_roots(node.key)

        behaviour = self._behaviour
        payloads: list[dict] = []
        if behaviour is not None:
            payloads.extend(self._behavioural_enrollment(behaviour, ev, node))
        root = self._enroll.root_of(node.key)
        if behaviour is not None and behaviour.cfg.enabled and root is None:
            behaviour.remember(ev, node)

        if (
            sig is not None
            and sig.kind == MODEL_FILE
            and root is not None
            and root not in self._local_model_sent
        ):
            self._local_model_sent.add(root)
            payloads.extend(self._record_finding(self._local_model_finding(sig, root)))

        canary_label = None
        if isinstance(ev, FileOpen):
            canary_label = self._canary.match_label(ev)
            touch = self._canary.observe(ev, node)
            if touch is not None:
                finding = self._canary_finding(touch, root)
                payloads.extend(
                    self._record_finding(finding, chain=touch.chain, trigger=touch.key)
                )

        # E84: a canary FileOpen is never also passed to taint (even when deduped/allowlisted).
        if canary_label is None:
            for flow in self._taint.observe(ev, node):
                finding = self._taint_finding(flow)
                # E106: freeze from the process holding the AI connection (it sends the data).
                payloads.extend(
                    self._record_finding(finding, chain=flow.chain, trigger=flow.connector_key)
                )

        for detector in self._detectors:
            for finding in detector.observe(ev, node, root):
                payloads.extend(self._record_finding(finding))

        if root is not None:
            self._record_activity(ev, node, root, canary_label)

        return payloads

    def tick(self, now_ns: int) -> list[dict]:
        """Advance detector windows to ``now_ns`` and periodically prune exited trees (E80).

        Every pruned key is forgotten in detectors (when it was an enrolled root) and in
        enrollment (for all pruned keys) so state stays bounded over long runs.
        """
        payloads: list[dict] = []
        if self._behaviour is not None:
            self._behaviour.expire(now_ns)
        for detector in self._detectors:
            for finding in detector.tick(now_ns):
                payloads.extend(self._record_finding(finding))

        if (
            self._last_prune_ns is None
            or now_ns - self._last_prune_ns >= self._prune_every_ns
        ):
            self._last_prune_ns = now_ns
            if hasattr(self.tree, "prune"):  # T4 lands separately
                pruned = self.tree.prune(now_ns, self._prune_grace_ns)
                for key in pruned:
                    if key in self._enrolled_roots:
                        # E95: forget detectors (incl. taint/canary/ledger) before enrollment.
                        for detector in self._detectors:
                            detector.forget(key)
                        self._taint.forget(key)
                        self._canary.forget(key)
                        self._ledger.forget(key)
                        self._activity.pop(key, None)
                        self._local_model_sent.discard(key)
                        self._enrolled_roots.discard(key)
                    # Forget every pruned process in enrollment so _roots and _seen stay bounded.
                    self._enroll.forget(key)
                    if self._behaviour is not None:
                        self._behaviour.forget(key)
                    if self._loop_context is not None:
                        self._loop_context.forget(key)
                self.stats.live_roots = len(self._enrolled_roots)

        return payloads

    def root_of(self, key: ProcKey) -> ProcKey | None:
        """Return the enrolled root for ``key``, or ``None`` if it is not enrolled (E90)."""
        return self._enroll.root_of(key)

    def snapshot(self, now_ns: int) -> Snapshot:
        """Copy the enrolled trees, evidence and counters at the pipeline's current clock.

        Call only with the pipeline's current clock. ``Ledger.total`` and ``Ledger.evidence``
        drop items older than four half-lives, so a future time could evict evidence early.
        """
        loop = next((d for d in self._detectors if isinstance(d, AgentLoopDetector)), None)
        roots: list[RootSnapshot] = []
        for root in self.enrollment.roots():
            node = self.tree.get(root)
            if node is None:
                continue
            nodes = [node, *self.tree.descendants(root)[: MAX_SNAPSHOT_NODES - 1]]
            roots.append(
                RootSnapshot(
                    key=root,
                    identity=node.identity,
                    chain=tuple(self.tree.chain(root)),
                    ai_tool=self._tree_ai_tool(root),
                    total_bits=self._ledger.total(root, now_ns),
                    threshold_bits=self._fusion_cfg.threshold_bits,
                    evidence=tuple(self._ledger.evidence(root, now_ns)),
                    loop=loop.state(root) if loop is not None else None,
                    nodes=tuple(NodeSnapshot(n.key, n.parent, n.identity) for n in nodes),
                    activity=tuple(self._activity.get(root, ())),
                )
            )
        return Snapshot(
            roots=tuple(roots),
            events=self.stats.events,
            enrolled_roots=self.stats.enrolled_roots,
            live_roots=self.stats.live_roots,
        )

    # --- internals ---------------------------------------------------------------------------

    def _record_activity(self, ev: AnyEvent, node: Node, root: ProcKey, canary_label: str | None) -> None:
        label = None
        if isinstance(ev, Exec):
            kind = "exec"
            text = _activity_argv_prefix(ev.argv)
        elif isinstance(ev, Connect) and ev.family != "AF_UNIX" and ev.addr and ev.port > 0:
            kind = "connect"
            text, label = self._activity_destination(ev, node.key)
        elif isinstance(ev, FileOpen):
            kind = "open"
            label = canary_label if canary_label is not None else self._taint.read_label(ev)
            if label is None:
                return
            text = ev.pathname
        else:
            return

        items = self._activity.setdefault(root, [])
        items.append(ActivityItem(
            ts_ns=ev.ts_ns,
            kind=kind,
            key=node.key,
            identity=sanitise_activity_text(node.identity),
            text=sanitise_activity_text(text),
            label=None if label is None else sanitise_activity_text(label),
        ))
        if len(items) > 1 and items[-2].ts_ns > ev.ts_ns:
            items.sort(key=lambda item: item.ts_ns)
        del items[:-MAX_ACTIVITY_ITEMS]

    def _activity_destination(self, ev: Connect, key: ProcKey) -> tuple[str, str | None]:
        names = sorted(self._netmap.names_for(ev.addr, ev.ts_ns, key, port=ev.port))
        ai_name = next((name for name in names if self._ai_rules.ai_destination_for(name) is not None), None)
        is_ai = ai_name is not None or (self._ai_rules.local_ai_for(ev.port) is not None and is_loopback(ev.addr))
        if names:
            host = ai_name if ai_name is not None else names[0]
        else:
            host = ev.addr
        # A long host already fills the display. Bound the concatenation before escaping.
        host = host[: MAX_ACTIVITY_CHARS + 1]
        if not names and (ev.family == "AF_INET6" or ":" in ev.addr):
            host = f"[{host}]"
        return f"{host}:{ev.port}", "AI" if is_ai else None

    def _behavioural_enrollment(self, behaviour: Behaviour, ev: AnyEvent, node: Node) -> list[dict]:
        payloads: list[dict] = []
        for candidate in behaviour.observe(ev, node):
            root = self.root_of(candidate)
            if self._loop_context is not None and root in (None, candidate):
                self._loop_context.observe_workspace(candidate, ev.ts_ns)
            if root is not None or not behaviour.cfg.enabled:
                continue
            previous_count = len(self._enrolled_roots)
            self._enroll.observe_behaviour(candidate, ev.ts_ns)
            self._sync_enrolled_roots(candidate)
            prefix = behaviour.take(candidate, ev.ts_ns)
            # B25x: an absorbed tree already has ledger evidence. Avoid double counting.
            if not prefix or len(self._enrolled_roots) <= previous_count:
                continue
            for old, snapshot in prefix:
                for detector in self._detectors:
                    if isinstance(detector, AgentLoopDetector):
                        findings = detector.observe_root(old, candidate)
                    elif isinstance(detector, LineageDetector):
                        findings = detector.observe(old, snapshot, candidate)
                    else:
                        continue
                    for finding in findings:
                        payloads.extend(self._record_finding(finding, emit_ns=ev.ts_ns))
            for detector in self._detectors:
                if isinstance(detector, AgentLoopDetector):
                    for finding in detector.tick_root(candidate, ev.ts_ns):
                        payloads.extend(self._record_finding(finding, emit_ns=ev.ts_ns))
        return payloads

    def _sync_enrolled_roots(self, key: ProcKey) -> None:
        """Keep ``self._enrolled_roots`` aligned with ``Enrollment`` top roots after a signal."""
        root = self._enroll.root_of(key)
        if root is not None and root not in self._enrolled_roots:
            # E39, E84, E95: if an ancestor enrolled, lower roots merged into it; forget them.
            absorbed = [r for r in self._enrolled_roots if self._enroll.root_of(r) != r]
            for lower in absorbed:
                for detector in self._detectors:
                    detector.forget(lower)
                self._taint.forget(lower)
                self._canary.forget(lower)
                merged_into = self._enroll.root_of(lower)
                lower_items = self._activity.pop(lower, ())
                if merged_into is not None:
                    self._ledger.merge(lower, merged_into)
                    if lower_items:
                        items = self._activity.setdefault(merged_into, [])
                        items.extend(lower_items)
                        items.sort(key=lambda item: item.ts_ns)
                        del items[:-MAX_ACTIVITY_ITEMS]
                else:
                    self._ledger.forget(lower)
                if lower in self._local_model_sent:
                    self._local_model_sent.discard(lower)
                    self._local_model_sent.add(root)
                self._enrolled_roots.discard(lower)
                if self._loop_context is not None:
                    self._loop_context.forget(lower)
            self._enrolled_roots.add(root)
            self.stats.enrolled_roots += 1
            self.stats.live_roots = len(self._enrolled_roots)

    def _tree_ai_tool(self, root: ProcKey | None) -> str | None:
        """Vendor of the tree's first ``ai_domain`` or ``local_ai`` signal if enrolled, else None."""
        if root is None:
            return None
        for sig in self._enroll.signals(root):
            if sig.kind == AI_DOMAIN:
                return self._ai_rules.vendor_for(sig.label)
            if sig.kind == LOCAL_AI:
                return self._ai_rules.local_ai_vendor_for(sig.label)
        return None

    def _local_model_finding(self, sig: Signal, root: ProcKey) -> Finding:
        # E34, E59: sig.label is the model format (e.g. "gguf"), never a file path.
        detail = sig.label[: report.MAX_DETAIL_CHARS]
        return Finding(
            detector="model_load",
            root=root,
            subject=sig.key,
            ts_ns=sig.ts_ns,
            bits=self._fusion_cfg.local_model_bits,
            detail=detail,
            event_type="local_model",
            domain=None,
            ai_tool=self._tree_ai_tool(root),
        )

    def _tree_identity(self, root: ProcKey | None, fallback: str) -> str:
        """Identity of the agent tree's root, or ``fallback`` when the root is unknown."""
        node = self.tree.get(root) if root is not None else None
        return node.identity if node is not None else fallback

    def _canary_finding(self, touch: Touch, root: ProcKey | None) -> Finding:
        if self._attribution == "container":
            # E137 (b): the tree, not the reader; E59: shorten the identity, keep the marker.
            if root is not None:
                name = self._tree_identity(root, touch.identity)
                where = "opened in agent tree"
            else:
                # E140 (1): no live agent tree, the hit fell back to the container's PID 1;
                # never call that process an agent.
                name = touch.identity
                where = "opened in container of"
            detail = _fit(f"canary {touch.label} {where} ", self._wire_name(name), f" {CONTAINER_LEVEL}")
        else:
            # E59: canary labels are <= 40 chars; trim trailing identity to fit 120 chars.
            name = self._wire_name(touch.identity)
            detail = f"canary {touch.label} opened by {name}"[: report.MAX_DETAIL_CHARS]
        return Finding(
            detector="canary",
            root=root,
            subject=touch.key,
            ts_ns=touch.ts_ns,
            bits=self._canary_rules.bits,
            detail=detail,
            event_type="canary_touch",
            domain=None,
            ai_tool=self._tree_ai_tool(root),
        )

    def _taint_finding(self, flow: Flow) -> Finding:
        # E34, E59: label -> reader -> domain contains no paths and is capped at 120 chars.
        if self._attribution == "container":
            # E137 (b): name the agent tree, not a reader process we cannot know in /proc mode.
            name = self._wire_name(self._tree_identity(flow.root, flow.reader))
            detail = _fit(
                f"{flow.label} → agent tree ", name, f" {CONTAINER_LEVEL} → {flow.domain}"
            )
        else:
            name = self._wire_name(flow.reader)
            detail = f"{flow.label} → {name} → {flow.domain}"[: report.MAX_DETAIL_CHARS]
        return Finding(
            detector="taint",
            root=flow.root,
            subject=flow.root,
            ts_ns=flow.ts_ns,
            bits=self._sensitive_rules.bits,
            detail=detail,
            event_type="taint_flow",
            domain=flow.domain,
            # E133: a policy domain has no local vendor; its tool name comes from the policy.
            ai_tool=self._ai_rules.vendor_for(flow.domain) or self._policy_domains.get(flow.domain),
        )

    def _respond(self, finding: Finding, trigger: ProcKey | None) -> str:
        """Call the responder if this finding may freeze (E106, E131); return ``action_taken``."""
        if (
            self._responder is None
            or trigger is None
            or finding.event_type not in FREEZE_TRIGGERS
            or finding.root is None  # E106: only inside an enrolled tree (E40 canaries may be outside)
            or not self._freeze_enabled()
        ):
            return "logged"
        return self._responder(trigger)

    def _record_finding(
        self,
        finding: Finding,
        *,
        chain: Sequence[str] | None = None,
        trigger: ProcKey | None = None,
        emit_ns: int | None = None,
    ) -> list[dict]:
        if self._loop_context is not None:
            finding = self._loop_context.adjust(finding, emit_ns)
        self.stats.findings[finding.detector] = self.stats.findings.get(finding.detector, 0) + 1
        payloads: list[dict] = []

        if finding.event_type is not None:
            # Never freeze or count what cannot be reported: build the payload FIRST. If it cannot
            # be built (for example a policy domain whose tool key is empty), the responder is
            # not called and the ledger never sees the finding; _build_payload logs one warning.
            # The payload starts as "logged" and then records the responder outcome (E182).
            # agent_detected below never freezes (E106 (b)).
            payload = self._build_payload(
                finding,
                action_taken="logged",
                chain=chain,
                evidence=[
                    report.Evidence(
                        detector=finding.detector,
                        bits=finding.bits,
                        detail=finding.detail,
                    )
                ],
            )
            if payload is None:
                return payloads
            payload["action_taken"] = self._respond(finding, trigger)
            payloads.append(payload)

        agent_finding = self._ledger.add(finding)
        if agent_finding is not None and agent_finding.root is not None:
            evidence = self._ledger.evidence(agent_finding.root, agent_finding.ts_ns)
            # E70, E93: agent_detected uses the root's chain and first AI-domain tool.
            enriched = Finding(
                detector=agent_finding.detector,
                root=agent_finding.root,
                subject=agent_finding.subject,
                ts_ns=agent_finding.ts_ns if emit_ns is None else emit_ns,
                bits=agent_finding.bits,
                detail=agent_finding.detail,
                event_type=agent_finding.event_type,
                domain=None,
                ai_tool=self._tree_ai_tool(agent_finding.root),
            )
            payload = self._build_payload(enriched, evidence=evidence)
            if payload is not None:
                payloads.append(payload)

        return payloads

    def _build_payload(
        self,
        finding: Finding,
        *,
        evidence: list[report.Evidence],
        chain: Sequence[str] | None = None,
        action_taken: str = "logged",
    ) -> dict | None:
        assert finding.event_type is not None
        try:
            resolved_chain = (
                chain
                if chain is not None
                else self.tree.chain(finding.subject, report.MAX_CHAIN_LENGTH)
            )
            payload = report.build_event(
                agent_id=self._agent_id,
                event_type=finding.event_type,
                occurred_ns=finding.ts_ns,
                chain=[self._wire_name(name) for name in resolved_chain],
                evidence=evidence,
                policy_version=self._policy_version(),
                ai_tool=finding.ai_tool,
                domain=finding.domain,
                action_taken=action_taken,
            )
        except (ValueError, KeyError) as exc:
            # E84: one bad finding (e.g. pruned subject or invalid payload) never stops the sensor.
            log.warning(
                "pipeline: dropping finding from %s (%s): %s",
                finding.detector,
                finding.event_type,
                exc,
            )
            self.stats.dropped_payloads += 1
            return None

        self.stats.payloads += 1
        return payload


def _fit(prefix: str, name: str, suffix: str) -> str:
    """``prefix + name + suffix`` within 120 chars, shortening ``name`` first (E59).

    The marker in ``suffix`` must survive, so the identity is what gets cut; the final slice
    is a guard for an unusually long label or domain.
    """
    room = report.MAX_DETAIL_CHARS - len(prefix) - len(suffix)
    return (prefix + name[: max(room, 0)] + suffix)[: report.MAX_DETAIL_CHARS]
