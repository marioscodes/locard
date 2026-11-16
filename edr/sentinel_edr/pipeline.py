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
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from sentinel_edr import report
from sentinel_edr.canary import CanaryRules, CanaryWatch, Touch, load_canary_rules
from sentinel_edr.detectors.base import Detector, Finding
from sentinel_edr.detectors.taint import (
    Flow,
    SensitiveRules,
    TaintWatch,
    load_sensitive_rules,
)
from sentinel_edr.enroll import AI_DOMAIN, AiSignalRules, Enrollment, load_ai_signal_rules
from sentinel_edr.events import AnyEvent, Dns, FileOpen, ProcKey
from sentinel_edr.netmap import NetMap
from sentinel_edr.tree import ProcessTree

log = logging.getLogger(__name__)

# T20 frozen interface default (10 s); unverified interval between tree prune sweeps.
DEFAULT_PRUNE_EVERY_NS = 10 * 10**9

# E16 (draft, unverified): 60 s grace period after process exit before pruning a tree.
DEFAULT_PRUNE_GRACE_NS = 60 * 10**9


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
        detectors: Sequence[Detector] = (),
        prune_every_ns: int = DEFAULT_PRUNE_EVERY_NS,
        prune_grace_ns: int = DEFAULT_PRUNE_GRACE_NS,
    ) -> None:
        self._agent_id = agent_id
        self._policy_version = policy_version
        self._prune_every_ns = prune_every_ns
        self._prune_grace_ns = prune_grace_ns

        if config_dir is not None:
            ai_rules = load_ai_signal_rules(
                path=config_dir / "ai_signals.toml",
                domains_path=config_dir / "ai_domains.toml",
            )
            canary_rules = load_canary_rules(path=config_dir / "canaries.toml")
            sensitive_rules = load_sensitive_rules(path=config_dir / "sensitive.toml")
        else:
            ai_rules = load_ai_signal_rules()
            canary_rules = load_canary_rules()
            sensitive_rules = load_sensitive_rules()

        self._ai_rules: AiSignalRules = ai_rules
        self._canary_rules: CanaryRules = canary_rules
        self._sensitive_rules: SensitiveRules = sensitive_rules

        self.tree = ProcessTree()
        # E66: protect every AI destination (including enroll=false shared Google domains).
        self._netmap = NetMap(protect=lambda name: ai_rules.ai_destination_for(name) is not None)
        self._enroll = Enrollment(self.tree, self._netmap, ai_rules)
        self._canary = CanaryWatch(canary_rules, self.tree, root_of=self._enroll.root_of)
        self._taint = TaintWatch(
            sensitive_rules,
            self.tree,
            self._netmap,
            ai_destination_for=ai_rules.ai_destination_for,
            root_of=self._enroll.root_of,
        )
        self._detectors = tuple(detectors)
        self._enrolled_roots: set[ProcKey] = set()
        self._last_prune_ns: int | None = None
        self.stats = PipelineStats()

    def feed(self, ev: AnyEvent) -> list[dict]:
        """Process one event and return ``agent-event`` payloads ready for ``EventQueue.put``."""
        self.stats.events += 1
        node = self.tree.apply(ev)
        if node is None:
            return []  # E6, E35: thread Fork creates no process node

        if isinstance(ev, Dns):
            # E89 (T33): attribute DNS answers to the receiving process (node.key).
            self._netmap.apply(ev, node.key)

        if self._enroll.observe(ev, node) is not None:
            self._sync_enrolled_roots(node.key)

        root = self._enroll.root_of(node.key)
        payloads: list[dict] = []

        is_canary = isinstance(ev, FileOpen) and self._canary.is_canary(ev)
        if isinstance(ev, FileOpen):
            touch = self._canary.observe(ev, node)
            if touch is not None:
                finding = self._canary_finding(touch, root)
                payload = self._record_finding(finding, chain=touch.chain)
                if payload is not None:
                    payloads.append(payload)

        # E84: a canary FileOpen is never also passed to taint (even when deduped/allowlisted).
        if not is_canary:
            for flow in self._taint.observe(ev, node):
                finding = self._taint_finding(flow)
                payload = self._record_finding(finding, chain=flow.chain)
                if payload is not None:
                    payloads.append(payload)

        for detector in self._detectors:
            for finding in detector.observe(ev, node, root):
                payload = self._record_finding(finding)
                if payload is not None:
                    payloads.append(payload)

        return payloads

    def tick(self, now_ns: int) -> list[dict]:
        """Advance detector windows to ``now_ns`` and periodically prune exited trees (E80).

        Every pruned key is forgotten in detectors (when it was an enrolled root) and in
        enrollment (for all pruned keys) so state stays bounded over long runs.
        """
        payloads: list[dict] = []
        for detector in self._detectors:
            for finding in detector.tick(now_ns):
                payload = self._record_finding(finding)
                if payload is not None:
                    payloads.append(payload)

        if (
            self._last_prune_ns is None
            or now_ns - self._last_prune_ns >= self._prune_every_ns
        ):
            self._last_prune_ns = now_ns
            if hasattr(self.tree, "prune"):  # T4 lands separately
                pruned = self.tree.prune(now_ns, self._prune_grace_ns)
                for key in pruned:
                    if key in self._enrolled_roots:
                        for detector in self._detectors:
                            detector.forget(key)
                        self._enrolled_roots.discard(key)
                    # Forget every pruned process in enrollment so _roots and _seen stay bounded.
                    self._enroll.forget(key)
                self.stats.live_roots = len(self._enrolled_roots)

        return payloads

    # --- internals ---------------------------------------------------------------------------

    def _sync_enrolled_roots(self, key: ProcKey) -> None:
        """Keep ``self._enrolled_roots`` aligned with ``Enrollment`` top roots after a signal."""
        root = self._enroll.root_of(key)
        if root is not None and root not in self._enrolled_roots:
            # E39, E84: if an ancestor enrolled, lower roots merged into it; forget them in detectors.
            absorbed = [r for r in self._enrolled_roots if self._enroll.root_of(r) != r]
            for lower in absorbed:
                for detector in self._detectors:
                    detector.forget(lower)
                self._enrolled_roots.discard(lower)
            self._enrolled_roots.add(root)
            self.stats.enrolled_roots += 1
            self.stats.live_roots = len(self._enrolled_roots)

    def _tree_ai_tool(self, root: ProcKey | None) -> str | None:
        """Vendor of the tree's first ``ai_domain`` signal if enrolled, else None."""
        if root is None:
            return None
        for sig in self._enroll.signals(root):
            if sig.kind == AI_DOMAIN:
                return self._ai_rules.vendor_for(sig.label)
        return None

    def _canary_finding(self, touch: Touch, root: ProcKey | None) -> Finding:
        # E59: canary labels are <= 40 chars; trim trailing identity to fit 120 chars.
        detail = f"canary {touch.label} opened by {touch.identity}"[: report.MAX_DETAIL_CHARS]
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
        detail = f"{flow.label} → {flow.reader} → {flow.domain}"[: report.MAX_DETAIL_CHARS]
        return Finding(
            detector="taint",
            root=flow.root,
            subject=flow.root,
            ts_ns=flow.ts_ns,
            bits=self._sensitive_rules.bits,
            detail=detail,
            event_type="taint_flow",
            domain=flow.domain,
            ai_tool=self._ai_rules.vendor_for(flow.domain),
        )

    def _record_finding(
        self,
        finding: Finding,
        *,
        chain: Sequence[str] | None = None,
    ) -> dict | None:
        self.stats.findings[finding.detector] = self.stats.findings.get(finding.detector, 0) + 1
        if finding.event_type is None:
            return None  # fusion-only finding (T24)

        try:
            resolved_chain = (
                list(chain)
                if chain is not None
                else self.tree.chain(finding.subject, report.MAX_CHAIN_LENGTH)
            )
            evidence = [
                report.Evidence(
                    detector=finding.detector,
                    bits=finding.bits,
                    detail=finding.detail,
                )
            ]
            payload = report.build_event(
                agent_id=self._agent_id,
                event_type=finding.event_type,
                occurred_ns=finding.ts_ns,
                chain=resolved_chain,
                evidence=evidence,
                policy_version=self._policy_version(),
                ai_tool=finding.ai_tool,
                domain=finding.domain,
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
