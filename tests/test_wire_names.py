"""Tests for locard.wire_names pseudonymisation, allowlist loading, and deployment keys."""

from __future__ import annotations

import hashlib
import hmac
import logging
from pathlib import Path

import pytest

from locard.events import ProcKey
from locard.pipeline import Pipeline
from locard.report import MAX_CHAIN_ENTRY_CHARS
from locard.wire_names import (
    KEY_ENV,
    TOKEN_HEX_DIGITS,
    load_key,
    load_known,
    pseudonymise,
)
from tests._support import AGENT_ID, BASE_TS, SEC
from tests.factories import connect, dns_answer, exec_, fork, open_

KEY_A = b"a" * 32
KEY_B = b"b" * 32
KNOWN = frozenset({"bash", "python3", "node", "claude", "node:claude"})


@pytest.mark.parametrize(
    ("identity", "key", "expected_prefix"),
    [
        ("bash", KEY_A, "bash"),
        ("node:claude", KEY_A, "node:claude"),
        ("unknown", KEY_A, "unknown"),
        ("unknown", None, "unknown"),
        ("my-secret-tool", None, "?"),
        ("python3:secret_script", None, "python3:?"),
        ("unlisted_interp:secret_script", None, "?"),
        ("python3:secret_script", KEY_A, "python3:h_"),
        ("unlisted_interp:secret_script", KEY_A, "h_"),
        ("my-secret-tool", KEY_A, "h_"),
    ],
)
def test_pseudonymise_modes(identity: str, key: bytes | None, expected_prefix: str) -> None:
    out = pseudonymise(identity, key, KNOWN)
    assert out.startswith(expected_prefix), (identity, out)
    if key is not None and identity not in KNOWN and identity != "unknown":
        digest = hmac.new(key, identity.encode("utf-8"), hashlib.sha256).hexdigest()[:TOKEN_HEX_DIGITS]
        assert out.endswith(f"h_{digest}")
    assert len(out) <= MAX_CHAIN_ENTRY_CHARS


def test_pseudonymise_differs_across_keys_and_prefixes() -> None:
    h_a = pseudonymise("python3:internal", KEY_A, KNOWN)
    h_b = pseudonymise("python3:internal", KEY_B, KNOWN)
    h_node = pseudonymise("node:internal", KEY_A, KNOWN)
    assert h_a != h_b
    # Full identity is hashed, so the hash suffix differs under different prefixes.
    assert h_a.split(":", 1)[1] != h_node.split(":", 1)[1]


def test_pseudonymise_drops_prefix_when_result_exceeds_max_chars() -> None:
    long_prefix = "p" * (MAX_CHAIN_ENTRY_CHARS - 5)
    known = frozenset({long_prefix})
    out = pseudonymise(f"{long_prefix}:secret", KEY_A, known)
    assert not out.startswith(long_prefix)
    assert out.startswith("h_")
    assert len(out) <= MAX_CHAIN_ENTRY_CHARS


def test_load_known_reads_shipped_config_and_skips_malformed_entries(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    shipped = load_known()
    assert {"python3", "node", "bash", "claude"} <= shipped

    (tmp_path / "wire_identities.toml").write_text(
        'ai_tools = ["claude", "", 123]\ntools = "not-a-list"\n',
        encoding="utf-8",
    )
    with caplog.at_level(logging.WARNING, logger="locard.wire_names"):
        loaded = load_known(tmp_path)
    assert loaded == frozenset({"claude"})
    assert any("malformed" in r.getMessage() for r in caplog.records)


def test_load_key_env_and_file_validation(tmp_path: Path) -> None:
    assert load_key({}, None) is None

    # Env takes precedence over key file.
    key_file = tmp_path / "id.key"
    key_file.write_bytes(KEY_B + b"\n")
    key_file.chmod(0o600)
    assert load_key({KEY_ENV: KEY_A.decode()}, key_file) == KEY_A
    assert load_key({}, key_file) == KEY_B

    # Group/world readable key file is rejected.
    key_file.chmod(0o640)
    with pytest.raises(ValueError, match="permissions"):
        load_key({}, key_file)

    # Missing file is rejected without leaking paths or secrets.
    with pytest.raises(ValueError, match="cannot read"):
        load_key({}, tmp_path / "missing.key")

    # Too-short key is rejected without echoing the secret.
    secret = "too-short-secret-value"
    with pytest.raises(ValueError, match="at least 32") as exc:
        load_key({KEY_ENV: secret}, None)
    assert secret not in str(exc.value)


def test_pipeline_pseudonymises_outgoing_process_names_and_chains() -> None:
    root = ProcKey(100, BASE_TS)
    child = ProcKey(200, BASE_TS + SEC)
    pipeline = Pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        wire_name=lambda n: pseudonymise(n, KEY_A, KNOWN),
    )
    secret_name = "secret_corp_script"
    pipeline.feed(exec_(BASE_TS, root, "/usr/bin/python3", ["python3", f"/opt/{secret_name}.py"]))
    pipeline.feed(dns_answer(BASE_TS + 1, root, "api.anthropic.com", "1.2.3.4"))
    pipeline.feed(connect(BASE_TS + 2, root, "1.2.3.4", 443))
    pipeline.feed(fork(BASE_TS + SEC, root, child))
    pipeline.feed(exec_(BASE_TS + SEC + 1, child, "/usr/bin/cat", ["cat", "/home/dev/.ssh/id_rsa"]))
    payloads = pipeline.feed(open_(BASE_TS + SEC + 2, child, "/home/dev/.ssh/id_rsa", "O_RDONLY"))

    assert payloads
    wire = str(payloads)
    assert secret_name not in wire
    assert "python3:h_" in wire
