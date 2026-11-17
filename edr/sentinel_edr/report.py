"""Build `agent-event` payloads for the server.

What: `build_event` turns one detection (who, when, the process chain and the
evidence) into a dict that matches `contract/schemas/agent-event.schema.json`.
`Evidence` is one reason for the detection.

Why it is built this way:
- **One place for the privacy rules.** Every detector ends here, so the limits
  on what may leave the sensor are checked once. Evidence `detail` is capped at
  120 characters (the contract's maxLength). There is deliberately no `/` check
  (E34): detectors are responsible for writing labels, never paths, file
  contents or prompt text, and each detector's card tests that.
- **The contract is strict.** It rejects unknown fields, nulls where a value is
  required, and values out of range, and a rejected event is lost. So we raise
  `ValueError` for these contract rules, checked by hand (E38 and the review):
    - `event_type` is one of the four EDR types;
    - `agent_id` and `event_id` match the contract's lowercase UUID pattern;
    - `occurred_ns` gives a year from 1000 to 9999 (four-digit RFC 3339 year);
    - `chain` has 1 to 16 entries, each 1 to 128 characters;
    - `evidence` is not empty; each item has a known `detector`, a `detail` of
      at most 120 characters, and `bits` that is a finite number, not a bool;
    - `policy_version` is an int (not a bool) of at least 1;
    - `ai_tool`, when given, is 1 to 64 characters;
    - `domain`, when given, matches `^[a-z0-9.-]+$` and is at most 253 characters;
    - `taint_flow` has both `ai_tool` and `domain`.
  Anything not on this list is not checked here; only the tests validate the
  result against the full schema.
  Fields left as `None` are omitted, not sent as null.
- **Standard library only (E8).** The sensor does not ship `jsonschema`.
- **Log only by default (E10, E106).** `action_taken` is `logged` unless the caller says
  `blocked`: the pipeline does that only when the freeze stopped the agent (T39b). The
  sensor never warns or redacts, so only these two values are accepted.
- **Injected id.** `new_id` makes the event id a parameter, so tests can fix it.
"""

from __future__ import annotations

import math
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

# From contract/schemas/common.schema.json, $defs.evidence_item.properties.detector.enum.
DETECTORS: frozenset[str] = frozenset(
    {"agent_loop", "lineage", "taint", "canary", "model_load"}
)

# From contract/schemas/common.schema.json, $defs.edr_event_type.enum
# (the event types only the EDR sensor sends).
EDR_EVENT_TYPES: frozenset[str] = frozenset(
    {"agent_detected", "taint_flow", "canary_touch", "local_model"}
)

# The two values of contract/schemas/common.schema.json $defs.action_taken that the EDR
# sensor can honestly report: it logs, or it froze the agent (E106 (f)).
EDR_ACTIONS: frozenset[str] = frozenset({"logged", "blocked"})

# From contract/schemas/common.schema.json, $defs.evidence_item.properties.detail.maxLength (E34).
MAX_DETAIL_CHARS = 120

# From contract/schemas/agent-event.schema.json, $defs.body.properties.evidence.maxItems.
MAX_EVIDENCE_ITEMS = 8

# From contract/schemas/agent-event.schema.json, $defs.body.properties.process_chain.maxItems.
# The tree (T3) cuts longer chains to the 16 nearest the process first (E19).
MAX_CHAIN_LENGTH = 16

# From contract/schemas/agent-event.schema.json, $defs.body.properties.process_chain.items
# (minLength 1, maxLength 128). E38.
MIN_CHAIN_ENTRY_CHARS = 1
MAX_CHAIN_ENTRY_CHARS = 128

# From contract/schemas/common.schema.json, $defs.ai_tool_name (minLength 1, maxLength 64).
MIN_AI_TOOL_CHARS = 1
MAX_AI_TOOL_CHARS = 64

# From contract/schemas/common.schema.json, $defs.domain (pattern ^[a-z0-9.-]+$, maxLength 253).
DOMAIN_PATTERN = re.compile(r"[a-z0-9.-]{1,253}")

# From contract/schemas/common.schema.json, $defs.uuid (pattern; lowercase hex only).
UUID_PATTERN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# From contract/schemas/agent-event.schema.json, $defs.body.properties.policy_version (minimum 1).
MIN_POLICY_VERSION = 1

NS_PER_SECOND = 1_000_000_000
NS_PER_MILLISECOND = 1_000_000

# contract/schemas/common.schema.json, $defs.timestamp has format "date-time"
# (RFC 3339), whose year is exactly four digits, so years 1000-9999 only (review).
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
ONE_SECOND = timedelta(seconds=1)
MIN_EPOCH_SECONDS = (datetime(1000, 1, 1, tzinfo=timezone.utc) - EPOCH) // ONE_SECOND
MAX_EPOCH_SECONDS = (datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc) - EPOCH) // ONE_SECOND


@dataclass(frozen=True)
class Evidence:
    """One reason the sensor sent an event.

    `bits` is how much this detector moved the evidence total (log2 of a
    likelihood ratio, per the contract's description of evidence_item).
    `detail` is a short human-readable label: never a path, file contents or
    prompt text (E34; detectors are responsible for this).
    """

    detector: str
    bits: float
    detail: str

    def __post_init__(self) -> None:
        if self.detector not in DETECTORS:
            raise ValueError(f"unknown detector {self.detector!r}")
        # bool is a subclass of int in Python, so it is excluded by name.
        # common.schema.json, $defs.evidence_item.properties.bits is "number";
        # NaN and infinity are not valid JSON numbers (E38).
        if isinstance(self.bits, bool) or not isinstance(self.bits, (int, float)):
            raise ValueError(f"evidence bits must be a number, got {self.bits!r}")
        if not math.isfinite(self.bits):
            raise ValueError(f"evidence bits must be finite, got {self.bits!r}")
        if len(self.detail) > MAX_DETAIL_CHARS:
            raise ValueError(
                f"evidence detail is {len(self.detail)} characters; "
                f"the limit is {MAX_DETAIL_CHARS} (E34)"
            )


def _new_uuid() -> str:
    """Default event id: a random UUID in the lowercase form the contract expects."""
    return str(uuid.uuid4())


def _check_uuid(name: str, value: str) -> None:
    """Raise ValueError unless `value` matches the contract's lowercase UUID pattern."""
    if not isinstance(value, str) or UUID_PATTERN.fullmatch(value) is None:
        raise ValueError(f"{name} is not a lowercase UUID: {value!r}")


def format_occurred_at(occurred_ns: int) -> str:
    """Nanoseconds since the Unix epoch -> UTC ISO 8601 with milliseconds and `Z`.

    Integer division only, so the milliseconds are truncated, never rounded up
    (a float would turn ...123999999 ns into ...124 ms). `//` and `%` round
    toward minus infinity, so times before 1970 also work.
    """
    seconds = occurred_ns // NS_PER_SECOND
    millis = (occurred_ns % NS_PER_SECOND) // NS_PER_MILLISECOND
    if not MIN_EPOCH_SECONDS <= seconds <= MAX_EPOCH_SECONDS:
        raise ValueError(f"occurred_ns {occurred_ns} is outside the years 1000-9999")
    whole = EPOCH + timedelta(seconds=seconds)
    return whole.strftime("%Y-%m-%dT%H:%M:%S") + f".{millis:03d}Z"


def build_event(
    *,
    agent_id: str,
    event_type: str,
    occurred_ns: int,
    chain: list[str],
    evidence: list[Evidence],
    policy_version: int,
    ai_tool: str | None = None,
    domain: str | None = None,
    action_taken: str = "logged",
    new_id: Callable[[], str] = _new_uuid,
) -> dict:
    """Build one EDR `agent-event` payload; raise `ValueError` on the checks in the module docstring."""
    if event_type not in EDR_EVENT_TYPES:
        raise ValueError(f"{event_type!r} is not an EDR event type")
    if action_taken not in EDR_ACTIONS:
        raise ValueError(f"action_taken {action_taken!r} is not one of {sorted(EDR_ACTIONS)}")
    _check_uuid("agent_id", agent_id)
    if not chain:
        raise ValueError("process chain is empty")
    if len(chain) > MAX_CHAIN_LENGTH:
        raise ValueError(
            f"process chain has {len(chain)} entries; the limit is {MAX_CHAIN_LENGTH} (E19)"
        )
    for entry in chain:
        if not MIN_CHAIN_ENTRY_CHARS <= len(entry) <= MAX_CHAIN_ENTRY_CHARS:
            raise ValueError(
                f"process chain entry has {len(entry)} characters; "
                f"allowed {MIN_CHAIN_ENTRY_CHARS}-{MAX_CHAIN_ENTRY_CHARS} (E38)"
            )
    if not evidence:
        raise ValueError("an EDR event needs at least one evidence item")
    # bool is a subclass of int, so it is excluded by name.
    if isinstance(policy_version, bool) or not isinstance(policy_version, int):
        raise ValueError(f"policy_version must be an int, got {policy_version!r}")
    if policy_version < MIN_POLICY_VERSION:
        raise ValueError(f"policy_version must be at least 1, got {policy_version}")
    if ai_tool is not None and not MIN_AI_TOOL_CHARS <= len(ai_tool) <= MAX_AI_TOOL_CHARS:
        raise ValueError(
            f"ai_tool has {len(ai_tool)} characters; "
            f"allowed {MIN_AI_TOOL_CHARS}-{MAX_AI_TOOL_CHARS}"
        )
    if domain is not None and DOMAIN_PATTERN.fullmatch(domain) is None:
        raise ValueError(f"domain {domain!r} does not match the contract's domain pattern")
    # The contract requires ai_tool and domain on taint_flow
    # (agent-event.schema.json, $defs.body.allOf, the taint_flow rule). E38.
    if event_type == "taint_flow" and (ai_tool is None or domain is None):
        raise ValueError("taint_flow needs both ai_tool and domain")

    occurred_at = format_occurred_at(occurred_ns)
    event_id = new_id()
    _check_uuid("event_id", event_id)

    # Every Evidence item was already checked in __post_init__ when it was made,
    # including the ones the top-8 cut drops below.
    strongest = sorted(evidence, key=lambda item: item.bits, reverse=True)
    kept = strongest[:MAX_EVIDENCE_ITEMS]

    event: dict = {
        "event_id": event_id,
        "agent_id": agent_id,
        "occurred_at": occurred_at,
        "event_type": event_type,
        "process": chain[-1],
        "process_chain": list(chain),
        "action_taken": action_taken,  # E10, E106: "logged" unless the freeze stopped the agent
        "policy_version": policy_version,
        "evidence": [
            {"detector": item.detector, "bits": item.bits, "detail": item.detail}
            for item in kept
        ],
    }
    # Omit what we don't know rather than sending null.
    if ai_tool is not None:
        event["ai_tool"] = ai_tool
    if domain is not None:
        event["domain"] = domain
    return event
