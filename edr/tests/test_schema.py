"""P4: the sensor's own wire schema in edr/schema/.

Interface the implementer must follow (the tests below rely on it):

- Folder `edr/schema/`, JSON Schema draft 2020-12, one file per payload:
  `event.schema.json`          one event as `report.build_event` builds it (strict)
  `events-batch.schema.json`   the body of POST /api/events: an array of 1-50 events (strict)
  `register-request.schema.json`  the register body from `client.registration_info` (strict)
  `heartbeat.schema.json`      the heartbeat body (strict)
  `register-response.schema.json`  only what the sensor reads (lenient: unknown fields allowed)
  `policy.schema.json`         only what the sensor reads (lenient)
  `heartbeat-response.schema.json`     only what the sensor reads (lenient)
  `events-batch-response.schema.json`  only what the sensor reads (lenient)
- Each schema file IS the payload schema at its top level (no `$defs/request` or
  `$defs/body` indirection to reach it): `event.schema.json` has top-level `properties`.
- `$id` base is `https://locard.example/schema/`; every schema's `$id` is that base
  plus its file name, and `$ref`s between files are relative file names.
- Examples: `edr/schema/examples/<schema-stem>.json`, where the stem is the file name
  without `.schema.json` (`examples/event.json`, `examples/events-batch.json`, ...), one
  per schema, each valid against its schema.
- `event.schema.json` requires at least: event_id, agent_id, occurred_at, event_type,
  process, process_chain, evidence, action_taken, policy_version (all always sent by
  `build_event`), and rejects unknown top-level fields.
- Fields the sensor reads (client.py, runner.py), required in the lenient schemas:
  register response: agent_id, token, hash_key, policy_version.
  policy: policy_version (integer), mode (one of monitor, warn, redact, block),
  ai_tool_domains (object: tool name -> array of domain strings).
  heartbeat response: policy_version (integer).
  events-batch response: accepted and duplicates (integers >= 0), rejected (array of
  objects; each requires event_id (string); `error` (string) is optional, read with .get).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from locard.report import Evidence, build_event
from tests._support import (
    EDR_ROOT,
    SCHEMA_BASE as BASE,
    SCHEMA_DIR,
    get_validator as _validator,
    load_schema_registry as _registry,
)

EXAMPLES_DIR = SCHEMA_DIR / "examples"

EXPECTED_SCHEMAS = (
    "event.schema.json",
    "events-batch.schema.json",
    "register-request.schema.json",
    "heartbeat.schema.json",
    "register-response.schema.json",
    "policy.schema.json",
    "heartbeat-response.schema.json",
    "events-batch-response.schema.json",
)

AGENT_ID = "c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e"
EVENT_ID = "3f9a2c71-5b8e-4d0a-9c6f-1e2d3b4a5c6d"
TS_NS = 1_763_286_067_123_999_999


def _schema_files() -> list[Path]:
    return sorted(SCHEMA_DIR.glob("*.schema.json"))


def _load(name: str) -> Any:
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


def _valid(name: str, instance: Any) -> bool:
    return _validator(name).is_valid(instance)


def _build(event_type: str = "agent_detected", **overrides: Any) -> dict:
    params: dict = {
        "agent_id": AGENT_ID,
        "event_type": event_type,
        "occurred_ns": TS_NS,
        "chain": ["bash", "node:claude"],
        "evidence": [Evidence(detector="agent_loop", bits=4.5, detail="ask-act loop")],
        "policy_version": 1,
        "new_id": lambda: EVENT_ID,
    }
    if event_type == "sensitive_exposure":
        params["ai_tool"] = "claude"
        params["domain"] = "api.anthropic.com"
        params["evidence"] = [Evidence(detector="sensitive_files", bits=9.0, detail="customer-file -> ai")]
    if event_type == "canary_touch":
        params["evidence"] = [Evidence(detector="canary", bits=20.0, detail="canary opened")]
    if event_type == "local_model":
        params["evidence"] = [Evidence(detector="model_load", bits=6.0, detail="gguf model opened")]
    params.update(overrides)
    return build_event(**params)


# 1 -------------------------------------------------------------------------------------


def test_all_expected_schema_files_exist() -> None:
    names = {p.name for p in _schema_files()}
    assert set(EXPECTED_SCHEMAS) <= names, f"missing: {set(EXPECTED_SCHEMAS) - names}"


def _refs(node: Any) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str):
                found.append(value)
            else:
                found.extend(_refs(value))
    elif isinstance(node, list):
        for item in node:
            found.extend(_refs(item))
    return found


@pytest.mark.parametrize("name", EXPECTED_SCHEMAS)
def test_schema_is_valid_draft_2020_12_and_refs_resolve(name: str) -> None:
    assert (SCHEMA_DIR / name).is_file(), f"{name} does not exist"
    schema = _load(name)
    Draft202012Validator.check_schema(schema)
    assert schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema"
    assert schema.get("$id") == BASE + name
    resolver = _registry().resolver(base_uri=BASE + name)
    for ref in _refs(schema):
        # Raises if the target is not a file or a pointer inside edr/schema/.
        resolver.lookup(ref)


# 2 -------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", EXPECTED_SCHEMAS)
def test_every_schema_has_a_valid_example(name: str) -> None:
    stem = name.removesuffix(".schema.json")
    example = EXAMPLES_DIR / f"{stem}.json"
    assert example.is_file(), f"missing example {example.name}"
    _validator(name).validate(json.loads(example.read_text(encoding="utf-8")))


def test_every_example_belongs_to_a_schema() -> None:
    assert EXAMPLES_DIR.is_dir()
    stems = {p.name.removesuffix(".schema.json") for p in _schema_files()}
    for example in EXAMPLES_DIR.glob("*.json"):
        assert example.stem in stems, f"example {example.name} has no schema"


# 3 -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "event_type", ["agent_detected", "sensitive_exposure", "canary_touch", "local_model"]
)
def test_built_events_validate(event_type: str) -> None:
    _validator("event.schema.json").validate(_build(event_type))


def test_schema_accepts_sensitive_exposure_and_rejects_taint_flow() -> None:
    """D6: event.schema.json accepts sensitive_exposure + sensitive_files and rejects legacy taint_flow."""
    event = _build("sensitive_exposure")
    assert _valid("event.schema.json", event)
    legacy = dict(event)
    legacy["event_type"] = "taint_flow"
    assert not _valid("event.schema.json", legacy)
    legacy_det = dict(event)
    legacy_det["evidence"] = [{"detector": "taint", "bits": 8.0, "detail": "customer export"}]
    assert not _valid("event.schema.json", legacy_det)


def test_built_event_with_blocked_action_validates() -> None:
    _validator("event.schema.json").validate(_build(action_taken="blocked"))


# W3 item 1
@pytest.mark.parametrize(
    "outcome", ["logged", "blocked", "blocked_partial", "block_refused", "block_failed"]
)
def test_action_taken_accepts_the_five_freeze_outcomes(outcome: str) -> None:
    event = _build()
    event["action_taken"] = outcome  # schema only; the builder is covered by the pipeline tests
    assert _valid("event.schema.json", event)


@pytest.mark.parametrize("value", ["frozen", "block_partial", "", None])
def test_action_taken_rejects_other_values(value: object) -> None:
    event = _build()
    event["action_taken"] = value  # the builder would refuse these, so set it after
    assert not _valid("event.schema.json", event)


# 4 -------------------------------------------------------------------------------------


def test_event_with_unknown_top_level_field_is_rejected() -> None:
    event = _build()
    event["prompt_hint"] = "x"
    assert not _valid("event.schema.json", event)


@pytest.mark.parametrize(
    "field",
    [
        "event_id",
        "agent_id",
        "occurred_at",
        "event_type",
        "process",
        "process_chain",
        "evidence",
        "action_taken",
        "policy_version",
    ],
)
def test_event_missing_a_required_field_is_rejected(field: str) -> None:
    event = _build()
    del event[field]
    assert not _valid("event.schema.json", event)


def test_event_with_nine_evidence_items_is_rejected_and_eight_accepted() -> None:
    item = {"detector": "agent_loop", "bits": 1.0, "detail": "x"}
    event = _build()
    event["evidence"] = [dict(item) for _ in range(8)]
    assert _valid("event.schema.json", event)
    event["evidence"] = [dict(item) for _ in range(9)]
    assert not _valid("event.schema.json", event)


def test_event_detail_of_121_characters_is_rejected_and_120_accepted() -> None:
    event = _build()
    event["evidence"][0]["detail"] = "d" * 120
    assert _valid("event.schema.json", event)
    event["evidence"][0]["detail"] = "d" * 121
    assert not _valid("event.schema.json", event)


def test_event_evidence_item_with_unknown_field_is_rejected() -> None:
    event = _build()
    event["evidence"][0]["raw"] = "x"
    assert not _valid("event.schema.json", event)


# 5 -------------------------------------------------------------------------------------


@pytest.mark.parametrize("count,ok", [(0, False), (1, True), (50, True), (51, False)])
def test_batch_size_limits(count: int, ok: bool) -> None:
    batch = [_build() for _ in range(count)]
    assert _valid("events-batch.schema.json", batch) is ok


# 6 -------------------------------------------------------------------------------------

REGISTER_RESPONSE = {
    "agent_id": AGENT_ID,
    "token": "stk_test_token_0123456789abcdef0123456789abcdef",
    "hash_key": "9c" * 32,
    "policy_version": 1,
}
POLICY = {
    "policy_version": 3,
    "mode": "monitor",
    "ai_tool_domains": {"claude": ["api.anthropic.com"], "chatgpt": ["chatgpt.com"]},
}


@pytest.mark.parametrize(
    "name,sample", [("register-response.schema.json", REGISTER_RESPONSE), ("policy.schema.json", POLICY)]
)
def test_lenient_read_accepts_unknown_fields(name: str, sample: dict) -> None:
    assert _valid(name, sample)
    extended = {**sample, "field_added_by_a_newer_server": {"a": 1}}
    assert _valid(name, extended)


@pytest.mark.parametrize(
    "name,sample", [("register-response.schema.json", REGISTER_RESPONSE), ("policy.schema.json", POLICY)]
)
def test_lenient_read_rejects_a_missing_field_the_sensor_reads(name: str, sample: dict) -> None:
    for field in sample:
        broken = copy.deepcopy(sample)
        del broken[field]
        assert not _valid(name, broken), f"{name} accepted a response without {field}"


def test_policy_with_unknown_mode_is_rejected() -> None:
    assert not _valid("policy.schema.json", {**POLICY, "mode": "explode"})


HEARTBEAT_RESPONSE = {"policy_version": 7}
BATCH_RESPONSE = {
    "accepted": 2,
    "duplicates": 1,
    "rejected": [{"event_id": EVENT_ID, "error": "schema error"}],
}
RESPONSE_SAMPLES = [
    ("heartbeat-response.schema.json", HEARTBEAT_RESPONSE),
    ("events-batch-response.schema.json", BATCH_RESPONSE),
]


@pytest.mark.parametrize("name,sample", RESPONSE_SAMPLES)
def test_response_schemas_accept_unknown_fields(name: str, sample: dict) -> None:
    assert _valid(name, sample)
    assert _valid(name, {**sample, "field_added_by_a_newer_server": 1})


@pytest.mark.parametrize("name,sample", RESPONSE_SAMPLES)
def test_response_schemas_reject_a_missing_read_field(name: str, sample: dict) -> None:
    for field in sample:
        broken = copy.deepcopy(sample)
        del broken[field]
        assert not _valid(name, broken), f"{name} accepted a response without {field}"


def test_batch_response_rejected_items_need_event_id_and_counts_are_not_negative() -> None:
    name = "events-batch-response.schema.json"
    assert _valid(name, {**BATCH_RESPONSE, "rejected": []})
    assert _valid(name, {**BATCH_RESPONSE, "rejected": [{"event_id": EVENT_ID}]})
    assert not _valid(name, {**BATCH_RESPONSE, "rejected": [{"error": "x"}]})
    assert not _valid(name, {**BATCH_RESPONSE, "accepted": -1})
    assert not _valid(name, {**BATCH_RESPONSE, "duplicates": "1"})


HB_NAME = "heartbeat.schema.json"
HB_COUNTERS = ("events_dropped_queue", "events_dropped_batch", "events_rejected", "bad_lines", "proc_errors")
HB_BODY = {
    "status": "ok",
    "sent_at": "2026-12-03T08:31:15Z",
    "queue_depth": 1,
    "health": dict.fromkeys(HB_COUNTERS, 0),
}


def test_heartbeat_requires_health_with_the_five_counters() -> None:
    assert _valid(HB_NAME, HB_BODY)
    assert not _valid(HB_NAME, {k: v for k, v in HB_BODY.items() if k != "health"})
    for counter in HB_COUNTERS:
        health = {k: v for k, v in HB_BODY["health"].items() if k != counter}
        assert not _valid(HB_NAME, {**HB_BODY, "health": health}), counter


def test_heartbeat_health_rejects_negative_non_integer_and_extra_keys() -> None:
    for counter in HB_COUNTERS:
        for bad in (-1, 1.5, "1", True):
            health = {**HB_BODY["health"], counter: bad}
            assert not _valid(HB_NAME, {**HB_BODY, "health": health}), (counter, bad)
    assert not _valid(HB_NAME, {**HB_BODY, "health": {**HB_BODY["health"], "extra": 0}})
    assert not _valid(HB_NAME, {**HB_BODY, "extra": 0})


def test_heartbeat_collector_lost_is_optional_and_not_negative() -> None:
    assert _valid(HB_NAME, {**HB_BODY, "health": {**HB_BODY["health"], "collector_lost": 12}})
    assert not _valid(HB_NAME, {**HB_BODY, "health": {**HB_BODY["health"], "collector_lost": -1}})


def test_heartbeat_response_policy_version_must_be_an_integer() -> None:
    assert not _valid("heartbeat-response.schema.json", {"policy_version": "7"})


# 7 -------------------------------------------------------------------------------------

FORBIDDEN_PROPERTY_NAMES = {"content", "contents", "prompt", "text", "body", "env", "value_raw"}


def _property_names(node: Any) -> set[str]:
    names: set[str] = set()
    if isinstance(node, dict):
        props = node.get("properties")
        if isinstance(props, dict):
            names.update(props)
        for value in node.values():
            names.update(_property_names(value))
    elif isinstance(node, list):
        for item in node:
            names.update(_property_names(item))
    return names


def test_no_schema_defines_a_raw_content_property() -> None:
    files = _schema_files()
    assert files, "edr/schema/ has no schema files"
    for path in files:
        names = {n.lower() for n in _property_names(json.loads(path.read_text(encoding="utf-8")))}
        assert not names & FORBIDDEN_PROPERTY_NAMES, f"{path.name}: {names & FORBIDDEN_PROPERTY_NAMES}"


# 8 -------------------------------------------------------------------------------------

# Built from parts so this file does not contain the needle itself.
NEEDLE = "contr" + "act" + "/"
CHECKED_DIRS = ("locard", "tests", "tools", "config")
CHECKED_FILES = ("Dockerfile", "compose.yaml")


def test_no_code_file_names_the_old_shared_folder() -> None:
    paths: list[Path] = [EDR_ROOT / f for f in CHECKED_FILES]
    for d in CHECKED_DIRS:
        assert (EDR_ROOT / d).is_dir(), d
        paths.extend(p for p in (EDR_ROOT / d).rglob("*") if p.is_file())
    offenders = []
    for path in paths:
        if "__pycache__" in path.parts or path.suffix == ".md":
            continue
        if path.name == "test_docs.py":
            continue  # D1: the docs check names the old folder in order to forbid it in docs
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if NEEDLE in text:
            offenders.append(str(path.relative_to(EDR_ROOT)))
    assert not offenders, f"still name the old folder: {offenders}"


# --- W1: register request v2 (schema_version, collector, kernel) and policy modes ---------------

REGISTER_V2 = {
    "schema_version": 2,
    "kind": "edr",
    "hostname": "host-1",
    "os": "linux",
    "os_version": "Debian GNU/Linux 12 (6.1.0-28-amd64)",
    "agent_version": "0.4.0",
    "os_user": "robin",
    "collector": {"source": "tracee", "name": "tracee", "version": "0.24.1"},
    "kernel": "6.1.0-28-amd64",
}


def test_register_request_v2_sample_is_valid() -> None:
    assert _valid("register-request.schema.json", REGISTER_V2)


@pytest.mark.parametrize("field", ["schema_version", "collector", "kernel"])
def test_register_request_missing_v2_field_is_rejected(field: str) -> None:
    assert _valid("register-request.schema.json", REGISTER_V2)  # the rejection below is about `field` only
    broken = {k: v for k, v in REGISTER_V2.items() if k != field}
    assert not _valid("register-request.schema.json", broken)


def test_register_request_schema_version_1_is_rejected() -> None:
    assert _valid("register-request.schema.json", REGISTER_V2)  # only the change below may be the reason
    assert not _valid("register-request.schema.json", {**REGISTER_V2, "schema_version": 1})


def test_register_request_unknown_collector_source_is_rejected() -> None:
    assert _valid("register-request.schema.json", REGISTER_V2)  # only the change below may be the reason
    bad = {**REGISTER_V2, "collector": {**REGISTER_V2["collector"], "source": "ebpf"}}
    assert not _valid("register-request.schema.json", bad)


def test_register_request_extra_top_level_key_is_rejected() -> None:
    assert _valid("register-request.schema.json", REGISTER_V2)  # only the change below may be the reason
    assert not _valid("register-request.schema.json", {**REGISTER_V2, "extra": 1})


def test_register_request_extra_collector_key_is_rejected() -> None:
    assert _valid("register-request.schema.json", REGISTER_V2)  # only the change below may be the reason
    bad = {**REGISTER_V2, "collector": {**REGISTER_V2["collector"], "extra": 1}}
    assert not _valid("register-request.schema.json", bad)


def test_register_request_example_is_v2_and_valid() -> None:
    example = json.loads((EXAMPLES_DIR / "register-request.json").read_text(encoding="utf-8"))
    assert example["schema_version"] == 2
    assert {"collector", "kernel"} <= example.keys()
    assert _valid("register-request.schema.json", example)


@pytest.mark.parametrize("mode", ["monitor", "block"])
def test_policy_accepts_monitor_and_block(mode: str) -> None:
    assert _valid("policy.schema.json", {**POLICY, "mode": mode})


@pytest.mark.parametrize("mode", ["warn", "redact"])
def test_policy_rejects_dropped_modes(mode: str) -> None:
    assert not _valid("policy.schema.json", {**POLICY, "mode": mode})
