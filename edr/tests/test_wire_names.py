"""P5: pseudonymise unknown process identities on the wire (keyed hash).

Card: planning/P5-identity-hmac.md (the 14 approved test items; item numbers are in the comments).

Interface the implementer must follow (the tests below rely on it):

- New module ``sentinel_edr/wire_names.py``:
  - ``TOKEN_HEX_DIGITS = 16``.
  - ``pseudonymise(identity: str, key: bytes | None, known: frozenset[str]) -> str``.
    Known identity (in ``known``, or the placeholder ``"unknown"``) -> returned unchanged.
    Otherwise, with a key: ``<interpreter>:h_<16 lowercase hex>`` when the identity has an
    interpreter prefix (the part before the first ``:``), else ``h_<16 hex>``, where
    ``<hex>`` = ``hmac.new(key, identity.encode(), hashlib.sha256).hexdigest()[:16]``.
    With ``key=None``: ``<interpreter>:?`` or ``?``. The result must never be longer than
    128 characters for an identity of at most 128 characters (the chain entry limit).
  - ``load_known(config_dir: Path | None = None) -> frozenset[str]``: reads
    ``wire_identities.toml`` (lists ``ai_tools`` and ``tools``) from the package config or
    from ``config_dir`` (which replaces it, not extends it). A malformed entry (not a
    non-empty string) is skipped; one ``logging`` WARNING per file, however many entries are bad.
  - ``load_key(env: Mapping[str, str], key_file: Path | None) -> bytes | None``:
    ``env["SENTINEL_EDR_ID_KEY"]`` (UTF-8) wins over the file (raw bytes, one trailing
    ``\\n`` stripped). ``None`` when neither is set. ``ValueError`` for a key under 32 bytes
    (env or file) and for a key file with any group/other permission bit; the message never
    contains key material.
- ``config/wire_identities.toml`` in the package config (so ``load_known()`` works). It must
  list at least ``bash``, ``git``, ``grep`` and ``node:claude`` (examples named on the card).
- Wiring (new optional keyword ``wire_name: Callable[[str], str] | None = None``; None = names
  unchanged, so every existing test keeps passing):
  - ``Pipeline(..., wire_name=...)``: applied to ``process`` / ``process_chain`` in the payload
    and to the identity inside the canary and taint evidence details, BEFORE the detail is
    formatted and cut to 120 characters.
  - ``LineageDetector(cfg, model, *, root_of=None, wire_name=None)``: applied to both names
    of every edge before the detail is formatted (parent bucket and child name).
  - ``default_detectors(config_dir, *, root_of=None, wire_name=None)`` passes it on to lineage.
  - ``replaying.replay_pipeline(config_dir=None, wire_name=None)`` passes it to ``Pipeline``.
  - Local state keeps plain names: tree identities, ``Pipeline.snapshot()`` node identities,
    ``root.identity`` and ``root.chain``, and the lineage model.
- Settings: new field ``Settings.id_key_file: Path | None = None`` (CLI ``--id-key-file``,
  env ``SENTINEL_EDR_ID_KEY_FILE``, ``sensor.toml`` key ``id_key_file``). There is NO
  ``id_key`` field and NO ``--id-key`` flag.
- ``python -m sentinel_edr run`` (``__main__._cmd_run``) builds ``wire_name`` as
  ``pseudonymise`` with ``load_key(os.environ, settings.id_key_file)`` and
  ``load_known(settings.config_dir)`` and passes it to ``Pipeline`` (so ``--dry-run`` prints
  the wire form):
  - key refused (``ValueError`` from ``load_key``): live mode returns exit code 2 with one
    ``error: ...`` line on stderr and never calls ``runner.run``; ``--dry-run`` logs one
    WARNING and continues WITHOUT a key (``<interpreter>:?`` / ``?``).
  - no key at all: one WARNING whose message contains ``SENTINEL_EDR_ID_KEY``, then runs
    with the no-key behaviour (live and dry-run alike).

Token vector (item 2), computed once with the standard library::

    key = b"0123456789abcdef0123456789abcdef"
    hmac.new(key, b"python3:acme_billing", hashlib.sha256).hexdigest()[:16]  # af941faffd624286
    hmac.new(key, b"acme-build", hashlib.sha256).hexdigest()[:16]            # c508537d5d238907
"""

from __future__ import annotations

import json
import logging
import dataclasses
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from sentinel_edr.detectors.agent_loop import AgentLoopDetector, load_agent_loop_config
from sentinel_edr.detectors.base import Finding
from sentinel_edr.detectors.lineage import LineageConfig, LineageDetector, LineageModel
from sentinel_edr.events import ProcKey
from sentinel_edr.pipeline import Pipeline
from sentinel_edr.reader import replay
from sentinel_edr.replaying import iter_replay, replay_pipeline
from sentinel_edr.settings import add_settings_arguments, load_settings
from sentinel_edr.tree import ProcessTree
from tests.factories import connect, dns_answer, exec_, fork, open_

EDR_ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = EDR_ROOT / "schema"
BASE = "https://sentinel-edr.example/schema/"
GIF_SAMPLE = EDR_ROOT.parent / "eval" / "edr" / "samples" / "claude-gif-sample.ndjson"

AGENT_ID = "c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e"
SEC = 10**9

KEY = b"0123456789abcdef0123456789abcdef"  # 32 bytes
OTHER_KEY = b"fedcba9876543210fedcba9876543210"
LONG_KEY_TEXT = "sentinel-test-key-do-not-leak-0123456789"  # 40 bytes, distinctive for leak checks

SCRIPT = "python3:acme_billing"  # a developer's own script: the project name must not leak
BINARY = "acme-build"  # a developer's own binary
SCRIPT_TOKEN = "python3:h_af941faffd624286"
BINARY_TOKEN = "h_c508537d5d238907"
TOKEN_RE = re.compile(r"^(?:[^:]+:)?h_[0-9a-f]{16}$")

# Explicit, so these tests do not depend on the shipped list.
KNOWN = frozenset({"bash", "cat", "ls", "node:claude", "python3", "python3:agent", "shell", "other"})


def _validator() -> Draft202012Validator:
    resources = [
        (BASE + p.name, Resource.from_contents(json.loads(p.read_text(encoding="utf-8"))))
        for p in SCHEMAS.glob("*.schema.json")
    ]
    registry = Registry().with_resources(resources)
    return Draft202012Validator(
        {"$ref": BASE + "event.schema.json#"},
        registry=registry,
        format_checker=FormatChecker(),
    )


VALIDATOR = _validator()


def _pseudonymise() -> Any:
    from sentinel_edr.wire_names import pseudonymise

    return pseudonymise


def _wire(key: bytes | None = KEY, known: frozenset[str] = KNOWN) -> Any:
    pseudonymise = _pseudonymise()
    return lambda name: pseudonymise(name, key, known)


def _pipeline(wire_name: Any = None, *, detectors: Any = (), **kwargs: Any) -> Pipeline:
    return Pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        detectors=detectors,
        wire_name=wire_name,
        **kwargs,
    )


# --- scenarios through the real Pipeline ------------------------------------------------------

AGENT_BIN = "/usr/bin/python3"


def _enroll(pipeline: Pipeline, root: ProcKey, t: int, *, argv: list[str]) -> None:
    pipeline.feed(exec_(t=t, proc=root, path=AGENT_BIN, argv=argv))
    pipeline.feed(dns_answer(t + 1, root, "api.openai.com", "1.2.3.4"))
    pipeline.feed(connect(t=t + 2, proc=root, addr="1.2.3.4", port=443))


def _taint(pipeline: Pipeline, *, agent_argv: list[str], child_path: str) -> dict:
    """An enrolled agent whose child reads customers.csv; return the one taint_flow payload."""
    root = ProcKey(100, 1)
    child = ProcKey(200, 20)
    _enroll(pipeline, root, 10, argv=agent_argv)
    pipeline.feed(fork(t=20, parent=root, child=child))
    pipeline.feed(exec_(t=21, proc=child, path=child_path, argv=[child_path]))
    payloads = pipeline.feed(open_(t=22, proc=child, path="/home/dev/work/customers.csv"))
    assert [p["event_type"] for p in payloads] == ["taint_flow"]
    return payloads[0]


def _canary(pipeline: Pipeline, *, path: str) -> dict:
    """An unenrolled process opens a canary decoy; return the one canary_touch payload."""
    proc = ProcKey(300, 30)
    pipeline.feed(exec_(t=30, proc=proc, path=path, argv=[path]))
    payloads = pipeline.feed(open_(t=31, proc=proc, path="/home/dev/.aws/credentials.old"))
    assert [p["event_type"] for p in payloads] == ["canary_touch"]
    return payloads[0]


def _agent_detected(pipeline: Pipeline, *, agent_argv: list[str], reader_path: str) -> list[dict]:
    """Enrolled agent: one child reads customers.csv, then two windows of 6 ``ls`` children.

    Returns every payload; the list holds exactly one ``agent_detected`` (like
    ``test_pipeline_agent_detected_payload_validates`` in test_pipeline.py).
    """
    parent = ProcKey(50, 1)
    root = ProcKey(100, 2 * SEC)
    payloads: list[dict] = []
    payloads += pipeline.feed(exec_(t=1 * SEC, proc=parent, path="/usr/bin/bash", argv=["bash"]))
    payloads += pipeline.feed(fork(t=2 * SEC, parent=parent, child=root))
    payloads += pipeline.feed(exec_(t=3 * SEC, proc=root, path=AGENT_BIN, argv=agent_argv))
    payloads += pipeline.feed(dns_answer(4 * SEC, root, "api.anthropic.com", "1.2.3.4"))
    payloads += pipeline.feed(connect(t=5 * SEC, proc=root, addr="1.2.3.4", port=443))
    reader = ProcKey(900, 5 * SEC + 1)
    payloads += pipeline.feed(fork(t=reader.start_ns, parent=root, child=reader))
    payloads += pipeline.feed(exec_(t=reader.start_ns + 1, proc=reader, path=reader_path, argv=[reader_path]))
    payloads += pipeline.feed(open_(t=reader.start_ns + 2, proc=reader, path="/home/dev/work/customers.csv"))
    next_pid = 1000
    for w in range(2):
        base_t = (5 + w * 5) * SEC + 100_000_000
        for j in range(6):
            child = ProcKey(next_pid, base_t + j * 10_000_000)
            next_pid += 1
            payloads += pipeline.feed(fork(t=child.start_ns, parent=root, child=child))
            payloads += pipeline.feed(exec_(t=child.start_ns + 1, proc=child, path="/usr/bin/ls", argv=["ls"]))
    payloads += pipeline.tick(16 * SEC)
    assert sum(p["event_type"] == "agent_detected" for p in payloads) == 1
    return payloads


def _by_type(payloads: list[dict], event_type: str) -> dict:
    return next(p for p in payloads if p["event_type"] == event_type)


def _detail_text(payload: dict) -> str:
    return " | ".join(item["detail"] for item in payload["evidence"])


# --- item 1 -----------------------------------------------------------------------------------


@pytest.mark.parametrize("identity", ["node:claude", "git", "unknown"])
def test_known_identity_is_unchanged(identity: str) -> None:
    known = frozenset({"node:claude", "git"})  # "unknown" is known even when not listed
    assert _pseudonymise()(identity, KEY, known) == identity


def test_unknown_identity_with_interpreter_keeps_the_interpreter() -> None:
    out = _pseudonymise()(SCRIPT, KEY, KNOWN)
    assert re.fullmatch(r"python3:h_[0-9a-f]{16}", out)
    assert "acme" not in out


def test_unknown_bare_identity_becomes_a_bare_token() -> None:
    out = _pseudonymise()(BINARY, KEY, KNOWN)
    assert re.fullmatch(r"h_[0-9a-f]{16}", out)
    assert "acme" not in out


def test_token_digits_constant_is_16() -> None:
    from sentinel_edr.wire_names import TOKEN_HEX_DIGITS

    assert TOKEN_HEX_DIGITS == 16


# --- item 2 -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("identity", "expected"),
    [(SCRIPT, "python3:h_af941faffd624286"), (BINARY, "h_c508537d5d238907")],
)
def test_pinned_token_vector(identity: str, expected: str) -> None:
    """token = hmac.new(KEY, identity.encode(), hashlib.sha256).hexdigest()[:16], KEY = 0123456789abcdef x2.

    The interpreter prefix (before the first ":") stays readable; the rest becomes ``h_`` + token.
    """
    assert _pseudonymise()(identity, KEY, KNOWN) == expected


# --- item 3 -----------------------------------------------------------------------------------


def test_same_key_gives_same_token_from_independent_instances() -> None:
    first = _pseudonymise()(SCRIPT, bytes(KEY), KNOWN)
    second = _pseudonymise()(SCRIPT, bytes(bytearray(KEY)), frozenset(KNOWN))
    assert first == second


def test_different_key_gives_different_token() -> None:
    assert _pseudonymise()(SCRIPT, KEY, KNOWN) != _pseudonymise()(SCRIPT, OTHER_KEY, KNOWN)


def test_same_name_under_different_interpreters_gives_different_tokens() -> None:
    a = _pseudonymise()("python3:a", KEY, KNOWN)
    b = _pseudonymise()("node:a", KEY, KNOWN)
    assert a.split("h_")[1] != b.split("h_")[1]  # the hash covers the whole identity, not the script


# --- item 4 -----------------------------------------------------------------------------------


def test_taint_flow_hides_the_plain_names_and_chain_matches_detail() -> None:
    payload = _taint(_pipeline(_wire()), agent_argv=["python3", "acme_billing.py"], child_path="/home/dev/acme/acme-build")

    assert "acme" not in json.dumps(payload)
    assert payload["process"] == BINARY_TOKEN
    assert payload["process_chain"] == [SCRIPT_TOKEN, BINARY_TOKEN]
    assert payload["evidence"][0]["detail"] == f"customer export → {BINARY_TOKEN} → api.openai.com"
    assert payload["process_chain"][-1] in payload["evidence"][0]["detail"]


def test_canary_touch_hides_the_plain_name_and_chain_matches_detail() -> None:
    payload = _canary(_pipeline(_wire()), path="/home/dev/acme/acme-build")

    assert "acme" not in json.dumps(payload)
    assert payload["process"] == BINARY_TOKEN
    assert payload["process_chain"] == [BINARY_TOKEN]
    assert payload["evidence"][0]["detail"] == f"canary aws_credentials_backup opened by {BINARY_TOKEN}"
    assert payload["process_chain"][-1] in payload["evidence"][0]["detail"]


def test_agent_detected_hides_the_plain_names() -> None:
    pipeline = _pipeline(_wire(), detectors=[AgentLoopDetector(load_agent_loop_config())])
    payloads = _agent_detected(
        pipeline, agent_argv=["python3", "acme_billing.py"], reader_path="/home/dev/acme/acme-build"
    )
    payload = _by_type(payloads, "agent_detected")

    assert "acme" not in json.dumps(payload)
    assert payload["process"] == SCRIPT_TOKEN
    assert payload["process_chain"] == ["bash", SCRIPT_TOKEN]
    # The taint evidence kept in the ledger names the reader: it is the same token as on the wire.
    assert BINARY_TOKEN in _detail_text(payload)


# --- item 5 -----------------------------------------------------------------------------------


def _lineage_setup(wire_name: Any, names: list[str], *, min_edges: int) -> tuple[LineageModel, list[Finding]]:
    """Shell under node:claude starts each of ``names``; every edge is surprising (unseen)."""
    vocab = frozenset({"node:claude", "shell", *names})
    model = LineageModel(
        vocab=vocab,
        n1={("node:claude", "shell"): 20, ("shell", "git"): 20},
        n0={("node:claude", "shell"): 10, ("shell", "git"): 10},
        alpha=5.0,
    )
    det = LineageDetector(
        LineageConfig(tau=3.0, min_edges=min_edges, weight=2.0), model, wire_name=wire_name
    )
    tree = ProcessTree()
    root = ProcKey(100, 1)
    ev = exec_(t=1 * SEC, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"])
    assert tree.apply(ev) is not None
    shell = ProcKey(101, 2 * SEC)
    for event in (fork(t=2 * SEC, parent=root, child=shell),
                  exec_(t=2 * SEC + 1, proc=shell, path="/usr/bin/bash", argv=["bash"])):
        node = tree.apply(event)
        assert node is not None
        det.observe(event, node, root)
    findings: list[Finding] = []
    for idx, name in enumerate(names):
        t = (3 + idx) * SEC
        child = ProcKey(700 + idx, t)
        for event in (fork(t=t, parent=shell, child=child),
                      exec_(t=t + 1, proc=child, path=f"/opt/tools/{name}", argv=[name])):
            node = tree.apply(event)
            assert node is not None
            findings += det.observe(event, node, root)
    return model, findings


def test_lineage_detail_is_cut_to_120_chars_with_tokens_not_names() -> None:
    names = [f"acme-build-{tag}" for tag in "abcde"]
    _model, findings = _lineage_setup(_wire(), names, min_edges=5)

    assert len(findings) == 1
    detail = findings[0].detail
    assert len(detail) <= 120
    assert re.search(r", \+\d+ more$", detail)  # five 24-char edges cannot all fit: cut + "+N more"
    assert "acme" not in detail
    listed = re.findall(r"shell→(\S+?)(?:,|$)", detail)
    assert listed
    assert all(re.fullmatch(r"h_[0-9a-f]{16}", item) for item in listed)
    pseudonymise = _pseudonymise()
    assert listed[0] == pseudonymise(names[0], KEY, KNOWN)


def test_lineage_detail_without_cut_lists_every_token() -> None:
    names = ["acme-build-a", "acme-build-b"]
    _model, findings = _lineage_setup(_wire(), names, min_edges=2)

    detail = findings[0].detail
    pseudonymise = _pseudonymise()
    assert detail.endswith(", ".join(f"shell→{pseudonymise(n, KEY, KNOWN)}" for n in names))
    assert "acme" not in detail


# --- item 6 -----------------------------------------------------------------------------------


def test_known_names_stay_readable_in_taint_flow() -> None:
    payload = _taint(_pipeline(_wire()), agent_argv=["python3", "agent.py"], child_path="/usr/bin/cat")
    assert payload["process"] == "cat"
    assert payload["process_chain"] == ["python3:agent", "cat"]
    assert payload["evidence"][0]["detail"] == "customer export → cat → api.openai.com"


def test_known_names_stay_readable_in_canary_touch() -> None:
    payload = _canary(_pipeline(_wire()), path="/usr/bin/cat")
    assert payload["process"] == "cat"
    assert payload["process_chain"] == ["cat"]
    assert payload["evidence"][0]["detail"] == "canary aws_credentials_backup opened by cat"


def test_known_names_stay_readable_in_agent_detected() -> None:
    pipeline = _pipeline(_wire(), detectors=[AgentLoopDetector(load_agent_loop_config())])
    payloads = _agent_detected(pipeline, agent_argv=["python3", "agent.py"], reader_path="/usr/bin/cat")
    payload = _by_type(payloads, "agent_detected")
    assert payload["process"] == "python3:agent"
    assert payload["process_chain"] == ["bash", "python3:agent"]
    assert "customer export → cat → api.anthropic.com" in _detail_text(payload)


def test_known_names_stay_readable_in_lineage_detail() -> None:
    names = ["grep", "sed", "awk"]
    known = KNOWN | frozenset(names)
    _model, findings = _lineage_setup(_wire(known=known), names, min_edges=3)
    assert findings[0].detail.endswith("shell→grep, shell→sed, shell→awk")


# --- item 7 -----------------------------------------------------------------------------------


def test_no_key_gives_interpreter_and_question_mark() -> None:
    pseudonymise = _pseudonymise()
    assert pseudonymise(SCRIPT, None, KNOWN) == "python3:?"
    assert pseudonymise(BINARY, None, KNOWN) == "?"
    assert pseudonymise("git", None, frozenset({"git"})) == "git"


def test_no_key_events_still_validate_and_hide_names() -> None:
    wire = _wire(key=None)
    for payload in (
        _taint(_pipeline(wire), agent_argv=["python3", "acme_billing.py"], child_path="/home/dev/acme/acme-build"),
        _canary(_pipeline(wire), path="/home/dev/acme/acme-build"),
    ):
        VALIDATOR.validate(payload)
        assert "acme" not in json.dumps(payload)
    taint = _taint(_pipeline(wire), agent_argv=["python3", "acme_billing.py"], child_path="/home/dev/acme/acme-build")
    assert taint["process_chain"] == ["python3:?", "?"]
    assert taint["evidence"][0]["detail"] == "customer export → ? → api.openai.com"


# --- helpers for the CLI items (7 startup warning, 8, 9, 11) ----------------------------------


@pytest.fixture
def cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Run ``main(["run", ...])`` on the GIF sample, instantly (no 1x replay clock), no server."""
    import sentinel_edr.__main__ as main_mod

    for var in ("SENTINEL_EDR_ID_KEY", "SENTINEL_EDR_ID_KEY_FILE", "SENTINEL_EDR_CONFIG",
                "SENTINEL_EDR_CONFIG_DIR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(main_mod, "replay_source", lambda paths, **kw: iter(replay(paths[0])))
    calls: list[Any] = []
    real_run = main_mod.runner.run

    def spy_run(*args: Any, **kwargs: Any) -> int:
        calls.append(args)
        if not args[0].dry_run:  # never register with a server from a test (no network)
            return 0
        return real_run(*args, **kwargs)

    monkeypatch.setattr(main_mod.runner, "run", spy_run)

    def run(*extra: str, dry_run: bool = True) -> int:
        argv = ["run", "--source", "replay", "--input", str(GIF_SAMPLE),
                "--state-dir", str(tmp_path / "state"), *extra]
        if dry_run:
            argv.append("--dry-run")
        try:
            return main_mod.main(argv)
        except SystemExit as exc:
            return exc.code if isinstance(exc.code, int) else 1

    run.calls = calls  # type: ignore[attr-defined]
    return run


def _stdout_payloads(capsys: pytest.CaptureFixture[str]) -> list[dict]:
    out = capsys.readouterr().out
    return [json.loads(line) for line in out.splitlines() if line.startswith("{")]


def _key_file(tmp_path: Path, content: bytes, mode: int = 0o600, name: str = "id.key") -> Path:
    path = tmp_path / name
    path.write_bytes(content)
    path.chmod(mode)
    return path


def test_no_key_logs_exactly_one_startup_warning_and_still_runs(
    cli: Any, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        rc = cli()

    assert rc == 0
    warnings = [r for r in caplog.records
                if r.levelno == logging.WARNING and "SENTINEL_EDR_ID_KEY" in r.getMessage()]
    assert len(warnings) == 1
    payloads = _stdout_payloads(capsys)
    assert payloads
    assert "bash:?" in payloads[0]["process_chain"]
    assert "run-task" not in json.dumps(payloads)
    for payload in payloads:
        VALIDATOR.validate(payload)


# --- item 8 -----------------------------------------------------------------------------------


def test_env_key_beats_key_file(tmp_path: Path) -> None:
    from sentinel_edr.wire_names import load_key

    key_file = _key_file(tmp_path, OTHER_KEY)
    assert load_key({"SENTINEL_EDR_ID_KEY": KEY.decode()}, key_file) == KEY


def test_key_file_is_raw_bytes_with_one_trailing_newline_stripped(tmp_path: Path) -> None:
    from sentinel_edr.wire_names import load_key

    assert load_key({}, _key_file(tmp_path, KEY + b"\n")) == KEY
    assert load_key({}, _key_file(tmp_path, KEY, name="no-newline.key")) == KEY


def test_no_key_source_gives_none() -> None:
    from sentinel_edr.wire_names import load_key

    assert load_key({}, None) is None


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o660, 0o666, 0o607])
def test_key_file_with_group_or_other_bits_is_refused(tmp_path: Path, mode: int) -> None:
    from sentinel_edr.wire_names import load_key

    path = _key_file(tmp_path, LONG_KEY_TEXT.encode(), mode)
    with pytest.raises(ValueError) as exc_info:
        load_key({}, path)
    assert LONG_KEY_TEXT not in str(exc_info.value)


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_key_file_with_owner_only_bits_is_accepted(tmp_path: Path, mode: int) -> None:
    from sentinel_edr.wire_names import load_key

    assert load_key({}, _key_file(tmp_path, KEY, mode)) == KEY


def test_short_env_key_is_refused_without_echoing_it() -> None:
    from sentinel_edr.wire_names import load_key

    short = "short-secret-31-bytes-xxxxxxxxx"[:31]
    assert len(short.encode()) == 31
    with pytest.raises(ValueError) as exc_info:
        load_key({"SENTINEL_EDR_ID_KEY": short}, None)
    assert short not in str(exc_info.value)
    assert load_key({"SENTINEL_EDR_ID_KEY": "k" * 32}, None) == b"k" * 32  # 32 bytes is the minimum


def test_short_key_file_is_refused_without_echoing_it(tmp_path: Path) -> None:
    from sentinel_edr.wire_names import load_key

    short = b"short-file-secret-0123456789"
    assert len(short) < 32
    with pytest.raises(ValueError) as exc_info:
        load_key({}, _key_file(tmp_path, short + b"\n"))
    assert short.decode() not in str(exc_info.value)


def test_live_mode_refuses_a_short_key(
    cli: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SENTINEL_EDR_ID_KEY", "too-short-secret")
    rc = cli(dry_run=False)

    assert rc == 2
    assert cli.calls == []  # runner.run was never reached
    err = capsys.readouterr().err
    assert "too-short-secret" not in err
    assert len([line for line in err.splitlines() if line.strip()]) == 1


def test_live_mode_refuses_a_key_file_readable_by_others(
    cli: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key_file = _key_file(tmp_path, LONG_KEY_TEXT.encode(), 0o644)
    rc = cli("--id-key-file", str(key_file), dry_run=False)

    assert rc == 2
    assert cli.calls == []
    err = capsys.readouterr().err
    assert LONG_KEY_TEXT not in err
    assert len([line for line in err.splitlines() if line.strip()]) == 1


def test_dry_run_with_a_refused_key_warns_and_runs_without_a_key(
    cli: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv("SENTINEL_EDR_ID_KEY", "too-short-secret")
    with caplog.at_level(logging.WARNING):
        rc = cli()

    assert rc == 0
    assert len(cli.calls) == 1
    assert "too-short-secret" not in caplog.text
    assert any(r.levelno == logging.WARNING and "SENTINEL_EDR_ID_KEY" in r.getMessage()
               for r in caplog.records)
    out = capsys.readouterr().out
    assert "bash:?" in out and "run-task" not in out


def test_dry_run_with_a_key_file_readable_by_others_runs_without_a_key(
    cli: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key_file = _key_file(tmp_path, LONG_KEY_TEXT.encode(), 0o644)
    assert cli("--id-key-file", str(key_file)) == 0
    out = capsys.readouterr().out
    assert "bash:?" in out and "run-task" not in out


def test_settings_have_id_key_file_from_cli_env_and_toml(tmp_path: Path) -> None:
    path = tmp_path / "id.key"
    toml = tmp_path / "sensor.toml"
    toml.write_text(f'id_key_file = "{tmp_path / "from-toml.key"}"\n', encoding="utf-8")

    assert load_settings([], {}, None).id_key_file is None
    assert load_settings(["--id-key-file", str(path)], {}, None).id_key_file == path
    assert load_settings([], {"SENTINEL_EDR_ID_KEY_FILE": str(path)}, None).id_key_file == path
    assert load_settings([], {}, toml).id_key_file == tmp_path / "from-toml.key"
    assert load_settings(["--id-key-file", str(path)], {"SENTINEL_EDR_ID_KEY_FILE": "/x"}, toml).id_key_file == path


# --- item 9 -----------------------------------------------------------------------------------


def test_key_never_appears_in_logs_output_or_events(
    cli: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv("SENTINEL_EDR_ID_KEY", LONG_KEY_TEXT)
    with caplog.at_level(logging.DEBUG):
        assert cli() == 0

    captured = capsys.readouterr()
    assert LONG_KEY_TEXT not in caplog.text
    assert LONG_KEY_TEXT not in captured.out
    assert LONG_KEY_TEXT not in captured.err
    assert LONG_KEY_TEXT.encode().hex() not in captured.out
    assert "bash:h_" in captured.out  # the key really was used, so this is not a vacuous check


def test_key_file_content_never_appears_in_logs_output_or_events(
    cli: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    key_file = _key_file(tmp_path, LONG_KEY_TEXT.encode() + b"\n")
    with caplog.at_level(logging.DEBUG):
        assert cli("--id-key-file", str(key_file)) == 0

    captured = capsys.readouterr()
    assert LONG_KEY_TEXT not in caplog.text + captured.out + captured.err
    assert "bash:h_" in captured.out  # the key file really was used


def test_repr_of_settings_has_no_key_material(tmp_path: Path) -> None:
    from dataclasses import fields

    env = {"SENTINEL_EDR_ID_KEY": LONG_KEY_TEXT}
    settings = load_settings(["--id-key-file", str(tmp_path / "id.key")], env, None)

    assert LONG_KEY_TEXT not in repr(settings)
    assert "id_key" not in {f.name for f in fields(settings)} - {"id_key_file"}


def test_id_key_is_not_a_cli_flag() -> None:
    import argparse

    parser = argparse.ArgumentParser()
    add_settings_arguments(parser)
    # _option_string_actions is private argparse API, but it is the exact list of accepted flags
    # (an abbreviation like "--id-key" for "--id-key-file" would not be listed).
    flags = set(parser._option_string_actions)
    assert "--id-key-file" in flags
    assert "--id-key" not in flags


def test_error_message_for_a_refused_key_does_not_contain_the_key(tmp_path: Path) -> None:
    from sentinel_edr.wire_names import load_key

    secret = "abcdefghij-0123456789-short"  # under 32 bytes
    with pytest.raises(ValueError) as exc_info:
        load_key({"SENTINEL_EDR_ID_KEY": secret}, None)
    assert secret not in str(exc_info.value)
    assert secret not in repr(exc_info.value)


# --- item 10 ----------------------------------------------------------------------------------


def test_load_known_reads_the_package_config() -> None:
    from sentinel_edr.wire_names import load_known

    known = load_known()
    assert isinstance(known, frozenset)
    assert {"bash", "git", "grep", "node:claude"} <= known
    assert (EDR_ROOT / "config" / "wire_identities.toml").is_file()


def test_load_known_with_config_dir_replaces_the_package_list(tmp_path: Path) -> None:
    from sentinel_edr.wire_names import load_known

    (tmp_path / "wire_identities.toml").write_text(
        'ai_tools = ["node:myagent"]\ntools = ["mytool"]\n', encoding="utf-8"
    )
    known = load_known(tmp_path)

    assert {"node:myagent", "mytool"} <= known
    assert "bash" not in known and "node:claude" not in known


def test_load_known_skips_malformed_entries_with_one_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from sentinel_edr.wire_names import load_known

    (tmp_path / "wire_identities.toml").write_text(
        'ai_tools = ["node:myagent", 42]\ntools = ["mytool", "", 7]\n', encoding="utf-8"
    )
    with caplog.at_level(logging.WARNING):
        known = load_known(tmp_path)

    assert {"node:myagent", "mytool"} <= known
    assert 42 not in known and "" not in known and 7 not in known
    assert len([r for r in caplog.records if r.levelno == logging.WARNING]) == 1


def test_load_known_clean_file_logs_no_warning(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    from sentinel_edr.wire_names import load_known

    (tmp_path / "wire_identities.toml").write_text('ai_tools = ["node:a"]\ntools = ["b"]\n', encoding="utf-8")
    with caplog.at_level(logging.WARNING):
        load_known(tmp_path)
    assert [r for r in caplog.records if r.levelno == logging.WARNING] == []


# --- item 11 ----------------------------------------------------------------------------------


def test_dry_run_prints_the_wire_form(
    cli: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SENTINEL_EDR_ID_KEY", KEY.decode())
    assert cli() == 0

    payloads = _stdout_payloads(capsys)
    assert [p["event_type"] for p in payloads] == ["taint_flow", "agent_detected"]
    # The CLI uses the shipped allowlist, where `bash` is known (P5b: its prefix is kept) but
    # `bash:run-task` is not, so the script name is tokenised.
    from sentinel_edr.wire_names import load_known

    expected = _pseudonymise()("bash:run-task", KEY, load_known())
    assert expected.startswith("bash:h_")
    assert TOKEN_RE.fullmatch(expected)
    for payload in payloads:
        assert expected in payload["process_chain"]
        VALIDATOR.validate(payload)
    assert "run-task" not in json.dumps(payloads)
    # AI tools stay readable (card: "AI tools always stay readable"; the identity here is `claude`).
    assert payloads[1]["process"] == "claude"


# --- item 12 ----------------------------------------------------------------------------------


def test_events_with_tokens_validate_against_the_event_schema() -> None:
    wire = _wire()
    taint = _taint(_pipeline(wire), agent_argv=["python3", "acme_billing.py"], child_path="/home/dev/acme/acme-build")
    canary = _canary(_pipeline(wire), path="/home/dev/acme/acme-build")
    detected_pipeline = _pipeline(wire, detectors=[AgentLoopDetector(load_agent_loop_config())])
    detected = _by_type(
        _agent_detected(detected_pipeline, agent_argv=["python3", "acme_billing.py"],
                        reader_path="/home/dev/acme/acme-build"),
        "agent_detected",
    )
    for payload in (taint, canary, detected):
        VALIDATOR.validate(payload)
        assert all(1 <= len(entry) <= 128 for entry in payload["process_chain"])
        assert all(len(item["detail"]) <= 120 for item in payload["evidence"])


@pytest.mark.parametrize("identity", ["x" * 128, "p" * 100 + ":" + "s" * 27, "i" * 120 + ":s"])
def test_token_never_exceeds_the_chain_entry_limit(identity: str) -> None:
    """An identity within the 128-char chain limit must not become a token over it."""
    assert len(identity) <= 128
    out = _pseudonymise()(identity, KEY, KNOWN)
    assert 1 <= len(out) <= 128
    assert out != identity


# --- item 13 ----------------------------------------------------------------------------------


def test_tree_and_snapshot_keep_plain_names() -> None:
    pipeline = _pipeline(_wire())
    payload = _taint(pipeline, agent_argv=["python3", "acme_billing.py"], child_path="/home/dev/acme/acme-build")
    assert payload["process"] == BINARY_TOKEN  # the wire is tokenised ...

    root, child = ProcKey(100, 1), ProcKey(200, 20)
    assert pipeline.tree.get(root).identity == SCRIPT  # ... local state is not
    assert pipeline.tree.get(child).identity == BINARY
    assert pipeline.tree.chain(child) == [SCRIPT, BINARY]

    snap = pipeline.snapshot(30)
    assert len(snap.roots) == 1
    root_snap = snap.roots[0]
    assert root_snap.identity == SCRIPT
    assert tuple(root_snap.chain) == (SCRIPT,)
    assert {n.identity for n in root_snap.nodes} == {SCRIPT, BINARY}


def test_lineage_model_and_alarm_are_unchanged_by_pseudonymisation() -> None:
    names = [f"acme-build-{tag}" for tag in "abc"]
    plain_model, plain = _lineage_setup(None, names, min_edges=3)
    keyed_model, keyed = _lineage_setup(_wire(), names, min_edges=3)

    assert len(plain) == len(keyed) == 1  # same alarm at the same moment
    assert (plain[0].ts_ns, plain[0].bits) == (keyed[0].ts_ns, keyed[0].bits)
    assert "acme" in plain[0].detail and "acme" not in keyed[0].detail
    # The model still speaks plain names: it buckets the plain identity, never a token.
    assert keyed_model.vocab == plain_model.vocab
    assert all(keyed_model.bucket(n) == n for n in names)
    assert all(keyed_model.edge_bits("shell", n) == plain_model.edge_bits("shell", n) for n in names)


# --- item 14 ----------------------------------------------------------------------------------

GIF_KNOWN = frozenset({"sudo", "timeout", "bash", "cat", "claude"})


def _gif_payloads(wire_name: Any) -> list[dict]:
    pipeline = replay_pipeline(wire_name=wire_name)
    out: list[dict] = []
    for _ts, _ev, payloads in iter_replay(replay(GIF_SAMPLE), pipeline):
        out.extend(payloads)
    return out


def test_gif_sample_replay_with_a_key_changes_only_names() -> None:
    plain = _gif_payloads(None)
    keyed = _gif_payloads(_wire(known=GIF_KNOWN))

    assert [p["event_type"] for p in plain] == ["taint_flow", "agent_detected"]
    assert [p["event_type"] for p in keyed] == [p["event_type"] for p in plain]
    assert [p["occurred_at"] for p in keyed] == [p["occurred_at"] for p in plain]

    def strip_names(payload: dict) -> dict:
        out = {k: v for k, v in payload.items() if k not in ("event_id", "process", "process_chain")}
        out["evidence"] = [{k: v for k, v in item.items() if k != "detail"} for item in payload["evidence"]]
        return out

    assert [strip_names(p) for p in keyed] == [strip_names(p) for p in plain]

    for before, after in zip(plain, keyed):
        assert len(after["process_chain"]) == len(before["process_chain"])
        for old, new in zip(before["process_chain"], after["process_chain"]):
            assert new == old or (old not in GIF_KNOWN and TOKEN_RE.fullmatch(new)), (old, new)
        assert after["process"] == after["process_chain"][-1] or after["process"] in GIF_KNOWN
        VALIDATOR.validate(after)

    wire_text = json.dumps(keyed)
    assert "run-task" not in wire_text  # the one script name in the sample
    assert _pseudonymise()("bash:run-task", KEY, GIF_KNOWN) in keyed[0]["process_chain"]
    assert "claude" in keyed[1]["process_chain"]  # known names are untouched


# --- P5b: keep "<prefix>:" only when the prefix itself is a known name -------------------------


def test_unknown_prefix_is_not_kept() -> None:
    """P5b row 15: `acme:deploy` is a bare token with a key, `?` without; `acme` never appears."""
    pseudonymise = _pseudonymise()
    keyed = pseudonymise("acme:deploy", KEY, KNOWN)
    assert re.fullmatch(r"h_[0-9a-f]{16}", keyed), keyed
    assert "acme" not in keyed
    unkeyed = pseudonymise("acme:deploy", None, KNOWN)
    assert unkeyed == "?"
    assert "acme" not in unkeyed


def test_known_prefix_is_still_kept() -> None:
    """P5b row 16: `python3:acme_billing` keeps `python3:`; with no key `bash:run-task` is `bash:?`."""
    pseudonymise = _pseudonymise()
    assert "python3" in KNOWN
    assert re.fullmatch(r"python3:h_[0-9a-f]{16}", pseudonymise("python3:acme_billing", KEY, KNOWN))
    assert pseudonymise("bash:run-task", None, KNOWN) == "bash:?"


def test_known_non_interpreter_prefix_is_kept() -> None:
    """P5b row 17: the rule is "prefix in known", not "is an interpreter": `git:foo` -> `git:h_...`."""
    out = _pseudonymise()("git:foo", KEY, KNOWN | {"git"})
    assert re.fullmatch(r"git:h_[0-9a-f]{16}", out), out


def test_orphan_comm_with_unknown_prefix_does_not_leak_in_canary_touch() -> None:
    """P5b row 18: an orphan named by its comm `acme:deploy` (E35 (3)) touches a canary; no `acme` leaves."""
    pipeline = _pipeline(_wire())
    proc = ProcKey(400, 40)
    event = dataclasses.replace(
        open_(t=41, proc=proc, path="/home/dev/.aws/credentials.old"), comm="acme:deploy"
    )
    payloads = pipeline.feed(event)
    assert [p["event_type"] for p in payloads] == ["canary_touch"]
    payload = payloads[0]
    VALIDATOR.validate(payload)
    assert "acme" not in json.dumps(payload)
