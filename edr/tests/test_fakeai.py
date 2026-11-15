"""Tests for tools.fakeai (T11c: fake AI endpoint and DNS config renderers)."""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import random
import threading
import tomllib
from contextlib import contextmanager
from pathlib import Path

import pytest

from tools.fakeai import load_domains, make_server, render_dnsmasq, render_resolved_dropin

EDR_ROOT = Path(__file__).resolve().parents[1]
DOMAINS_PATH = EDR_ROOT / "config" / "ai_domains.toml"
RESPONSES_DIR = EDR_ROOT / "tools" / "fakeai_responses"

SAMPLE_DOMAINS = {
    "api.openai.com": "127.10.0.1",
    "api.anthropic.com": "127.10.0.2",
    "generativelanguage.googleapis.com": "127.10.0.3",
}


@contextmanager
def _running_server(rng: random.Random | None = None, sleep=None):
    srv = make_server(
        "127.0.0.1",
        0,
        RESPONSES_DIR,
        random.Random(0) if rng is None else rng,
        (lambda _s: None) if sleep is None else sleep,
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def _request(port: int, method: str, path: str, body: bytes | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def _load_latency_bounds(responses_dir: Path) -> tuple[float, float]:
    cfg = tomllib.loads((responses_dir / "latency.toml").read_text(encoding="utf-8"))
    section = cfg["latency"] if isinstance(cfg.get("latency"), dict) else cfg
    return float(section["min_s"]), float(section["max_s"])


def test_openai_shaped_reply():
    body = json.dumps({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}).encode()
    with _running_server() as port:
        status, data = _request(port, "POST", "/v1/chat/completions", body)
    assert status == 200
    assert isinstance(data["choices"][0]["message"]["content"], str)


def test_anthropic_shaped_reply():
    body = json.dumps({"model": "claude-3", "messages": [{"role": "user", "content": "hi"}]}).encode()
    with _running_server() as port:
        status, data = _request(port, "POST", "/v1/messages", body)
    assert status == 200
    assert isinstance(data["content"][0]["text"], str)


def test_gemini_shaped_reply():
    body = json.dumps({"contents": [{"parts": [{"text": "hi"}]}]}).encode()
    with _running_server() as port:
        status, data = _request(port, "POST", "/v1beta/models/x:generateContent", body)
    assert status == 200
    assert isinstance(data["candidates"][0]["content"]["parts"][0]["text"], str)


def test_unknown_path_is_404_json():
    with _running_server() as port:
        status, data = _request(port, "GET", "/nope")
    assert status == 404
    assert isinstance(data, dict) and isinstance(data.get("error"), str) and data["error"]


def test_latency_from_config_and_reproducible():
    low, high = _load_latency_bounds(RESPONSES_DIR)
    assert 0 <= low <= high
    body = b"{}"
    delays_a: list[float] = []
    delays_b: list[float] = []

    with _running_server(rng=random.Random(42), sleep=delays_a.append) as port_a:
        for path in ("/v1/chat/completions", "/v1/messages", "/v1beta/models/x:generateContent") * 2:
            status, _ = _request(port_a, "POST", path, body)
            assert status == 200

    with _running_server(rng=random.Random(42), sleep=delays_b.append) as port_b:
        for path in ("/v1/chat/completions", "/v1/messages", "/v1beta/models/x:generateContent") * 2:
            status, _ = _request(port_b, "POST", path, body)
            assert status == 200

    assert len(delays_a) == 6
    assert delays_a == delays_b
    assert all(low <= d <= high for d in delays_a)


def test_request_body_never_logged(caplog):
    marker = "SENSITIVE_PROMPT_MARKER_8f3a1c"
    body = json.dumps({"model": "gpt-4o", "messages": [{"role": "user", "content": marker}]}).encode()
    with caplog.at_level(logging.DEBUG):
        with _running_server() as port:
            status, _ = _request(port, "POST", "/v1/chat/completions", body)
    assert status == 200
    assert "/v1/chat/completions" in caplog.text
    assert marker not in caplog.text


def test_every_domain_maps_inside_127_10():
    domains = load_domains(DOMAINS_PATH)
    assert domains
    net = ipaddress.ip_network("127.10.0.0/16")
    for domain, addr in domains.items():
        ip = ipaddress.ip_address(addr)
        assert ip in net, f"{domain} -> {addr} is outside {net}"


def test_every_domain_entry_has_a_source():
    domains = load_domains(DOMAINS_PATH)
    raw = tomllib.loads(DOMAINS_PATH.read_text(encoding="utf-8"))
    entries = raw["domains"]
    # E51: load_domains returns only addressed domains; unaddressed real-agent entries stay in raw.
    assert set(domains.keys()) <= set(entries.keys())
    for domain, entry in entries.items():
        source = entry.get("source")
        assert isinstance(source, str) and source.strip(), f"{domain} missing non-empty 'source'"


def test_dnsmasq_config_one_line_per_domain():
    cfg = render_dnsmasq(SAMPLE_DOMAINS)
    lines = [ln.strip() for ln in cfg.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    address_lines = [ln for ln in lines if ln.startswith("address=")]
    assert len(address_lines) == 3
    for domain, ip in SAMPLE_DOMAINS.items():
        assert f"address=/{domain}/{ip}" in address_lines
    assert "listen-address=127.10.0.53" in lines
    forbidden_prefixes = ("server=", "host-record=", "cname=", "addn-hosts=", "local=")
    assert not any(ln.startswith(forbidden_prefixes) for ln in lines)


def test_resolved_dropin_routes_only_ai_domains():
    cfg = render_resolved_dropin(SAMPLE_DOMAINS)
    lines = [ln.strip() for ln in cfg.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    assert "[Resolve]" in lines
    assert "DNS=127.10.0.53" in lines
    domain_lines = [ln for ln in lines if ln.startswith("Domains=")]
    assert len(domain_lines) == 1
    tokens = domain_lines[0].split("=", 1)[1].split()
    assert "~." not in tokens
    assert set(tokens) == {f"~{d}" for d in SAMPLE_DOMAINS}


def test_dns_listener_address_reserved(tmp_path):
    bad = tmp_path / "ai_domains.toml"
    bad.write_text(
        '[domains."api.openai.com"]\n'
        'address = "127.10.0.53"\n'
        'source = "test fixture"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_domains(bad)
