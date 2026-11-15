"""Tests for sentinel_edr.netmap (T5: IP -> domain map from DNS responses)."""

from __future__ import annotations

import logging
import time
import tomllib
from dataclasses import replace
from pathlib import Path

import pytest

from sentinel_edr.events import Connect, Dns, DnsAnswer
from sentinel_edr.netmap import NetMap
from sentinel_edr.reader import replay
from tests.factories import dns_answer

PROC = (1000, 1)
HOLD_NS = 15 * 60 * 10**9  # E33: 15 minutes in nanoseconds

EDR_ROOT = Path(__file__).resolve().parents[1]
DOMAINS_PATH = EDR_ROOT / "config" / "ai_domains.toml"
FAKEAI_DNS = EDR_ROOT / "recordings" / "fakeai-dns.ndjson"


def test_a_record_maps_ip_to_name():
    nm = NetMap()
    nm.apply(dns_answer(100, PROC, "api.openai.com", "1.2.3.4"))
    assert nm.names_for("1.2.3.4", 100) == frozenset({"api.openai.com"})


def test_questions_are_ignored():
    nm = NetMap()
    question = replace(dns_answer(100, PROC, "api.openai.com", "1.2.3.4"), is_response=False)
    nm.apply(question)
    assert nm.names_for("1.2.3.4", 100) == frozenset()


def test_cname_chain_maps_to_asked_name():
    nm = NetMap()
    ev = replace(
        dns_answer(100, PROC, "api.x.com"),
        questions=("api.x.com",),
        answers=(
            DnsAnswer("api.x.com", "CNAME", "edge.cdn.net"),
            DnsAnswer("edge.cdn.net", "A", "1.2.3.4"),
        ),
    )
    nm.apply(ev)
    assert nm.names_for("1.2.3.4", 100) == frozenset({"api.x.com", "edge.cdn.net"})


def test_aaaa_record():
    nm = NetMap()
    nm.apply(dns_answer(100, PROC, "api.openai.com", "2001:db8::1"))
    assert nm.names_for("2001:db8::1", 100) == frozenset({"api.openai.com"})


def test_ipv4_mapped_ipv6_same_key():
    nm = NetMap()
    nm.apply(dns_answer(100, PROC, "api.openai.com", "1.2.3.4"))
    assert nm.names_for("::ffff:1.2.3.4", 100) == frozenset({"api.openai.com"})


def test_names_normalized():
    nm = NetMap()
    nm.apply(dns_answer(100, PROC, "API.OpenAI.com.", "1.2.3.4"))
    assert nm.names_for("1.2.3.4", 100) == frozenset({"api.openai.com"})


def test_shared_ip_keeps_all_names():
    nm = NetMap()
    nm.apply(dns_answer(100, PROC, "api.openai.com", "1.2.3.4"))
    nm.apply(dns_answer(101, PROC, "cdn.example.com", "1.2.3.4"))
    assert nm.names_for("1.2.3.4", 101) == frozenset({"api.openai.com", "cdn.example.com"})


def test_entry_expires_after_hold():
    nm = NetMap(hold_ns=HOLD_NS)
    t = 100
    nm.apply(dns_answer(t, PROC, "api.openai.com", "1.2.3.4"))
    assert nm.names_for("1.2.3.4", t + HOLD_NS + 1) == frozenset()


def test_new_answer_refreshes_entry():
    nm = NetMap(hold_ns=HOLD_NS)
    t = 100
    nm.apply(dns_answer(t, PROC, "api.openai.com", "1.2.3.4"))
    nm.apply(dns_answer(t + HOLD_NS - 1, PROC, "api.openai.com", "1.2.3.4"))
    assert nm.names_for("1.2.3.4", t + HOLD_NS + 1) == frozenset({"api.openai.com"})


def test_max_entries_drops_oldest():
    nm = NetMap(max_entries=2)
    nm.apply(dns_answer(10, PROC, "a.example.com", "1.1.1.1"))
    nm.apply(dns_answer(20, PROC, "b.example.com", "2.2.2.2"))
    nm.apply(dns_answer(30, PROC, "c.example.com", "3.3.3.3"))
    assert nm.names_for("1.1.1.1", 30) == frozenset()
    assert nm.names_for("2.2.2.2", 30) == frozenset({"b.example.com"})
    assert nm.names_for("3.3.3.3", 30) == frozenset({"c.example.com"})


def test_protected_entry_survives_flood():
    nm = NetMap(protect=lambda name: name == "api.openai.com", max_entries=100)
    nm.apply(dns_answer(1, PROC, "api.openai.com", "1.2.3.4"))
    for i in range(5000):
        nm.apply(dns_answer(2 + i, PROC, f"junk-{i}.example.com", f"10.0.{i // 256}.{i % 256}"))
    assert nm.names_for("1.2.3.4", 5002) == frozenset({"api.openai.com"})


def test_protected_entry_still_expires():
    nm = NetMap(protect=lambda name: name == "api.openai.com", hold_ns=HOLD_NS)
    t = 100
    nm.apply(dns_answer(t, PROC, "api.openai.com", "1.2.3.4"))
    assert nm.names_for("1.2.3.4", t + HOLD_NS + 1) == frozenset()


def test_unknown_ip_returns_empty():
    nm = NetMap()
    assert nm.names_for("1.2.3.4", 100) == frozenset()


@pytest.mark.skipif(not FAKEAI_DNS.exists(), reason="needs edr/recordings/fakeai-dns.ndjson")
def test_replay_fakeai_dns_recording():
    cfg = tomllib.loads(DOMAINS_PATH.read_text(encoding="utf-8"))
    addr_to_domain = {
        entry["address"]: domain
        for domain, entry in cfg["domains"].items()
        if "address" in entry  # E51: address is optional for real-agent domains
    }

    nm = NetMap(protect=lambda name: name in cfg["domains"])
    seen_addrs: set[str] = set()
    for ev in replay(FAKEAI_DNS):
        if isinstance(ev, Dns):
            nm.apply(ev)
        elif isinstance(ev, Connect) and ev.addr in addr_to_domain:
            seen_addrs.add(ev.addr)
            assert nm.names_for(ev.addr, ev.ts_ns) == frozenset({addr_to_domain[ev.addr]})

    assert {"127.10.0.1", "127.10.0.2"} <= seen_addrs


def test_cname_fan_in_keeps_both_names():
    nm = NetMap()
    ev = replace(
        dns_answer(100, PROC, "api.openai.com"),
        questions=("api.openai.com", "other.example.com"),
        answers=(
            DnsAnswer("api.openai.com", "CNAME", "edge.cdn.net"),
            DnsAnswer("other.example.com", "CNAME", "edge.cdn.net"),
            DnsAnswer("edge.cdn.net", "A", "1.2.3.4"),
        ),
    )
    nm.apply(ev)
    assert {"api.openai.com", "other.example.com"} <= nm.names_for("1.2.3.4", 100)


def test_long_cname_chain():
    nm = NetMap()
    names = ["api.openai.com", *(f"hop{i}.cdn.net" for i in range(1, 21))]
    answers = tuple(DnsAnswer(names[i], "CNAME", names[i + 1]) for i in range(20)) + (
        DnsAnswer(names[-1], "A", "1.2.3.4"),
    )
    ev = replace(dns_answer(100, PROC, "api.openai.com"), questions=("api.openai.com",), answers=answers)
    nm.apply(ev)
    assert "api.openai.com" in nm.names_for("1.2.3.4", 100)


def test_cname_loop_does_not_hang():
    nm = NetMap()
    ev = replace(
        dns_answer(100, PROC, "a.example.com"),
        questions=("a.example.com",),
        answers=(
            DnsAnswer("a.example.com", "CNAME", "b.example.com"),
            DnsAnswer("b.example.com", "CNAME", "a.example.com"),
            DnsAnswer("b.example.com", "A", "1.2.3.4"),
        ),
    )
    nm.apply(ev)
    nm.names_for("1.2.3.4", 100)


def test_unsolicited_records_ignored():
    nm = NetMap()
    ev = replace(
        dns_answer(100, PROC, "junk.evil.com"),
        questions=("junk.evil.com",),
        answers=(
            DnsAnswer("api.openai.com", "CNAME", "junk.evil.com"),
            DnsAnswer("junk.evil.com", "A", "1.2.3.4"),
        ),
    )
    nm.apply(ev)
    assert nm.names_for("1.2.3.4", 100) == frozenset({"junk.evil.com"})


def test_expired_protected_name_does_not_protect():
    nm = NetMap(protect=lambda name: name == "api.openai.com", hold_ns=100, max_entries=1)
    nm.apply(dns_answer(0, PROC, "api.openai.com", "1.1.1.1"))
    nm.apply(dns_answer(50, PROC, "junk.com", "1.1.1.1"))
    nm.apply(dns_answer(120, PROC, "other.com", "2.2.2.2"))
    assert nm.names_for("2.2.2.2", 120) == frozenset({"other.com"})
    assert nm.names_for("1.1.1.1", 120) == frozenset()


def test_flood_stays_fast():
    nm = NetMap(protect=lambda name: name.endswith(".ai.example"), max_entries=4096)
    t0 = time.perf_counter()
    for i in range(4095):
        nm.apply(dns_answer(i, PROC, f"p{i}.ai.example", f"10.1.{i // 256}.{i % 256}"))
    for i in range(4096):
        nm.apply(dns_answer(10_000 + i, PROC, f"u{i}.example.com", f"10.2.{i // 256}.{i % 256}"))
    assert time.perf_counter() - t0 < 2.0


def test_full_of_protected_drops_oldest_protected(caplog):
    nm = NetMap(protect=lambda name: name.endswith(".ai.example"), max_entries=2)
    with caplog.at_level(logging.WARNING):
        nm.apply(dns_answer(10, PROC, "one.ai.example", "1.1.1.1"))
        nm.apply(dns_answer(20, PROC, "two.ai.example", "2.2.2.2"))
        nm.apply(dns_answer(30, PROC, "three.ai.example", "3.3.3.3"))
    assert nm.names_for("1.1.1.1", 30) == frozenset()
    assert nm.names_for("2.2.2.2", 30) == frozenset({"two.ai.example"})
    assert nm.names_for("3.3.3.3", 30) == frozenset({"three.ai.example"})
    assert any(r.levelno >= logging.WARNING for r in caplog.records)
