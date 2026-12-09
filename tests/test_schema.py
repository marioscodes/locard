"""Tests for Locard's JSON schemas and example payloads."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft202012Validator

from locard.report import Evidence, build_event
from tests._support import AGENT_ID, EVENT_VALIDATOR, SCHEMA_DIR, get_validator

EXPECTED_SCHEMAS = (
    "event.schema.json",
    "sensor-record.schema.json",
)


def test_expected_schemas_exist() -> None:
    names = {p.name for p in SCHEMA_DIR.glob("*.schema.json")}
    assert names == set(EXPECTED_SCHEMAS)


@pytest.mark.parametrize("name", EXPECTED_SCHEMAS)
def test_schema_is_valid_draft_2020_12(name: str) -> None:
    doc = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(doc)


@pytest.mark.parametrize("name", EXPECTED_SCHEMAS)
def test_every_schema_has_a_valid_example(name: str) -> None:
    example = SCHEMA_DIR / "examples" / name.replace(".schema.json", ".json")
    assert example.is_file(), f"missing example {example}"
    data = json.loads(example.read_text(encoding="utf-8"))
    get_validator(name).validate(data)


@pytest.mark.parametrize(
    "event_type",
    ["agent_detected", "sensitive_exposure", "canary_touch", "local_model"],
)
def test_build_event_validates_against_event_schema(event_type: str) -> None:
    payload = build_event(
        event_type=event_type,
        agent_id=AGENT_ID,
        occurred_ns=1_700_000_000 * 10**9,
        policy_version=1,
        chain=["bash", "node:claude"],
        evidence=[Evidence("agent_loop", 10.5, "12 commands in 10 s")],
        ai_tool="Claude Code",
        domain="api.anthropic.com",
    )
    EVENT_VALIDATOR.validate(payload)
