"""Tests for report.py: building and validating agent-event payloads."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
import pytest
from referencing import Registry, Resource

from sentinel_edr.report import Evidence, build_event

SCHEMAS = Path(__file__).resolve().parents[2] / "contract" / "schemas"
BASE = "https://sentinel.example/schemas/"
AGENT_EVENT_SCHEMA = json.loads((SCHEMAS / "agent-event.schema.json").read_text())
SCHEMA_PROPERTIES = set(AGENT_EVENT_SCHEMA["$defs"]["body"]["properties"])

AGENT_ID = "c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e"
EVENT_ID = "3f9a2c71-5b8e-4d0a-9c6f-1e2d3b4a5c6d"
TS_NS = 1_763_286_067_123_999_999


def _validator() -> Draft202012Validator:
    resources = [
        (BASE + p.name, Resource.from_contents(json.loads(p.read_text())))
        for p in SCHEMAS.glob("*.schema.json")
    ]
    registry = Registry().with_resources(resources)
    return Draft202012Validator(
        {"$ref": BASE + "agent-event.schema.json#"},
        registry=registry,
        format_checker=FormatChecker(),
    )


VALIDATOR = _validator()


def _build(**overrides: object) -> dict:
    params: dict = {
        "agent_id": AGENT_ID,
        "event_type": "agent_detected",
        "occurred_ns": TS_NS,
        "chain": ["bash", "node:claude"],
        "evidence": [
            Evidence(detector="agent_loop", bits=4.5, detail="ask-act loop"),
        ],
        "policy_version": 1,
        "new_id": lambda: EVENT_ID,
    }
    params.update(overrides)
    return build_event(**params)


def test_agent_detected_validates() -> None:
    ev = build_event(
        agent_id=AGENT_ID,
        event_type="agent_detected",
        occurred_ns=TS_NS,
        chain=["bash", "node:claude"],
        evidence=[
            Evidence(detector="agent_loop", bits=4.5, detail="3 ask-act turns"),
            Evidence(detector="lineage", bits=2.0, detail="bash -> node:claude"),
        ],
        policy_version=1,
        new_id=lambda: EVENT_ID,
    )
    VALIDATOR.validate(ev)


def test_taint_flow_requires_domain() -> None:
    with pytest.raises(ValueError):
        _build(event_type="taint_flow", ai_tool="Claude Code", domain=None)


def test_taint_flow_validates() -> None:
    ev = _build(
        event_type="taint_flow",
        ai_tool="Claude Code",
        domain="api.anthropic.com",
        chain=["bash", "node:claude", "python3"],
        evidence=[
            Evidence(detector="taint", bits=6.3, detail="sensitive label read before AI connect"),
        ],
    )
    VALIDATOR.validate(ev)


def test_process_is_last_in_chain() -> None:
    ev = _build(chain=["bash", "node:claude", "python3"])
    assert ev["process"] == "python3"


def test_action_is_logged() -> None:
    ev = _build()
    assert ev["action_taken"] == "logged"


def test_occurred_at_utc_millis() -> None:
    ev = _build(occurred_ns=1_763_286_067_123_999_999)
    assert ev["occurred_at"] == "2025-11-16T09:41:07.123Z"


def test_evidence_strongest_first_max_8() -> None:
    items = [
        Evidence(detector="agent_loop", bits=float(b), detail=f"signal {b}")
        for b in [1.0, 9.5, 3.0, 7.5, 2.0, 10.0, 4.0, 8.5, 5.0, 6.0]
    ]
    ev = _build(evidence=items)
    kept_bits = [item["bits"] for item in ev["evidence"]]
    assert len(kept_bits) == 8
    assert kept_bits == [10.0, 9.5, 8.5, 7.5, 6.0, 5.0, 4.0, 3.0]


def test_detail_too_long_rejected() -> None:
    with pytest.raises(ValueError):
        _build(evidence=[Evidence(detector="agent_loop", bits=1.0, detail="x" * 121)])


def test_unknown_detector_rejected() -> None:
    with pytest.raises(ValueError):
        _build(evidence=[Evidence(detector="magic", bits=1.0, detail="ok")])


def test_empty_chain_rejected() -> None:
    with pytest.raises(ValueError):
        _build(chain=[])


def test_chain_over_16_rejected() -> None:
    with pytest.raises(ValueError):
        _build(chain=[f"p{i}" for i in range(17)])


def test_none_fields_omitted() -> None:
    ev = _build(
        event_type="canary_touch",
        ai_tool=None,
        domain=None,
        evidence=[Evidence(detector="canary", bits=8.0, detail="canary env opened")],
    )
    assert "ai_tool" not in ev
    assert "domain" not in ev


def test_event_id_from_new_id() -> None:
    fixed = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    ev = _build(new_id=lambda: fixed)
    assert ev["event_id"] == fixed


def test_chain_entry_length_checked() -> None:
    for entry in ("", "x" * 129):
        with pytest.raises(ValueError):
            _build(chain=["bash", entry])


def test_non_finite_bits_rejected() -> None:
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            _build(evidence=[Evidence(detector="agent_loop", bits=bad, detail="sig")])


def test_bool_bits_rejected() -> None:
    with pytest.raises(ValueError):
        _build(evidence=[Evidence(detector="agent_loop", bits=True, detail="sig")])


def test_domain_and_ai_tool_checked() -> None:
    for bad_domain in ("API.Anthropic.com", "api.anthropic.com/v1", "", "a" * 250 + ".com"):
        with pytest.raises(ValueError):
            _build(event_type="taint_flow", ai_tool="Claude Code", domain=bad_domain)
    for bad_tool in ("", "a" * 65):
        with pytest.raises(ValueError):
            _build(event_type="taint_flow", ai_tool=bad_tool, domain="api.anthropic.com")


def test_uuid_checked() -> None:
    for bad_agent_id in ("not-a-uuid", AGENT_ID.upper()):
        with pytest.raises(ValueError):
            _build(agent_id=bad_agent_id)
    with pytest.raises(ValueError):
        _build(new_id=lambda: "bad-id")


def test_policy_version_int_not_bool() -> None:
    for bad in (True, 2.0):
        with pytest.raises(ValueError):
            _build(policy_version=bad)


def test_occurred_at_year_range() -> None:
    # 0999-12-31T23:59:59Z and 10000-01-01T00:00:00Z
    for bad_ns in (-30_610_224_001_000_000_000, 253_402_300_800_000_000_000):
        with pytest.raises(ValueError):
            _build(occurred_ns=bad_ns)


def test_no_unknown_fields() -> None:
    ev = _build(
        event_type="taint_flow",
        ai_tool="Claude Code",
        domain="api.anthropic.com",
    )
    assert set(ev.keys()) <= SCHEMA_PROPERTIES
