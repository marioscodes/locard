"""Tests for locard.netmap (T5: IP -> domain map from DNS responses)."""

from __future__ import annotations

import logging
import time
import tomllib
from dataclasses import replace
from pathlib import Path

import pytest

from locard.events import Connect, Dns, DnsAnswer, ProcKey
from locard.netmap import NetMap
from locard.reader import replay
from locard.tree import ProcessTree
from tests.factories import dns_answer

PROC = ProcKey(1000, 1)
HOLD_NS = 15 * 60 * 10**9  # E33: 15 minutes in nanoseconds

EDR_ROOT = Path(__file__).resolve().parents[1]
DOMAINS_PATH = EDR_ROOT / "config" / "ai_domains.toml"
FAKEAI_DNS = EDR_ROOT / "recordings" / "fakeai-dns.ndjson"


def test_a_record_maps_ip_to_name():
    nm = NetMap()
    nm.apply(dns_answer(100, PROC, "api.openai.com", "1.2.3.4"), PROC)
    assert nm.names_for("1.2.3.4", 100, PROC) == frozenset({"api.openai.com"})


def test_questions_are_ignored():
    nm = NetMap()
    question = replace(dns_answer(100, PROC, "api.openai.com", "1.2.3.4"), is_response=False)
    nm.apply(question, PROC)
    assert nm.names_for("1.2.3.4", 100, PROC) == frozenset()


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
    nm.apply(ev, PROC)
    assert nm.names_for("1.2.3.4", 100, PROC) == frozenset({"api.x.com", "edge.cdn.net"})


def test_aaaa_record():
    nm = NetMap()
    nm.apply(dns_answer(100, PROC, "api.openai.com", "2001:db8::1"), PROC)
    assert nm.names_for("2001:db8::1", 100, PROC) == frozenset({"api.openai.com"})


def test_ipv4_mapped_ipv6_same_key():
    nm = NetMap()
    nm.apply(dns_answer(100, PROC, "api.openai.com", "1.2.3.4"), PROC)
    assert nm.names_for("::ffff:1.2.3.4", 100, PROC) == frozenset({"api.openai.com"})


def test_names_normalized():
    nm = NetMap()
    nm.apply(dns_answer(100, PROC, "API.OpenAI.com.", "1.2.3.4"), PROC)
    assert nm.names_for("1.2.3.4", 100, PROC) == frozenset({"api.openai.com"})


def test_shared_ip_keeps_all_names():
    nm = NetMap()
    nm.apply(dns_answer(100, PROC, "api.openai.com", "1.2.3.4"), PROC)
    nm.apply(dns_answer(101, PROC, "cdn.example.com", "1.2.3.4"), PROC)
    assert nm.names_for("1.2.3.4", 101, PROC) == frozenset({"api.openai.com", "cdn.example.com"})


def test_entry_expires_after_hold():
    nm = NetMap(hold_ns=HOLD_NS)
    t = 100
    nm.apply(dns_answer(t, PROC, "api.openai.com", "1.2.3.4"), PROC)
    assert nm.names_for("1.2.3.4", t + HOLD_NS + 1, PROC) == frozenset()


def test_new_answer_refreshes_entry():
    nm = NetMap(hold_ns=HOLD_NS)
    t = 100
    nm.apply(dns_answer(t, PROC, "api.openai.com", "1.2.3.4"), PROC)
    nm.apply(dns_answer(t + HOLD_NS - 1, PROC, "api.openai.com", "1.2.3.4"), PROC)
    assert nm.names_for("1.2.3.4", t + HOLD_NS + 1, PROC) == frozenset({"api.openai.com"})


def test_max_entries_drops_oldest():
    nm = NetMap(max_entries=2)
    nm.apply(dns_answer(10, PROC, "a.example.com", "1.1.1.1"), PROC)
    nm.apply(dns_answer(20, PROC, "b.example.com", "2.2.2.2"), PROC)
    nm.apply(dns_answer(30, PROC, "c.example.com", "3.3.3.3"), PROC)
    assert nm.names_for("1.1.1.1", 30, PROC) == frozenset()
    assert nm.names_for("2.2.2.2", 30, PROC) == frozenset({"b.example.com"})
    assert nm.names_for("3.3.3.3", 30, PROC) == frozenset({"c.example.com"})


def test_protected_entry_survives_flood():
    nm = NetMap(protect=lambda name: name == "api.openai.com", max_entries=100)
    nm.apply(dns_answer(1, PROC, "api.openai.com", "1.2.3.4"), PROC)
    for i in range(5000):
        nm.apply(dns_answer(2 + i, PROC, f"junk-{i}.example.com", f"10.0.{i // 256}.{i % 256}"), PROC)
    assert nm.names_for("1.2.3.4", 5002, PROC) == frozenset({"api.openai.com"})


def test_protected_entry_still_expires():
    nm = NetMap(protect=lambda name: name == "api.openai.com", hold_ns=HOLD_NS)
    t = 100
    nm.apply(dns_answer(t, PROC, "api.openai.com", "1.2.3.4"), PROC)
    assert nm.names_for("1.2.3.4", t + HOLD_NS + 1, PROC) == frozenset()


def test_unknown_ip_returns_empty():
    nm = NetMap()
    assert nm.names_for("1.2.3.4", 100, PROC) == frozenset()


@pytest.mark.skipif(not FAKEAI_DNS.exists(), reason="needs edr/recordings/fakeai-dns.ndjson")
def test_replay_fakeai_dns_recording():
    cfg = tomllib.loads(DOMAINS_PATH.read_text(encoding="utf-8"))
    addr_to_domain = {
        entry["address"]: domain
        for domain, entry in cfg["domains"].items()
        if "address" in entry  # E51: address is optional for real-agent domains
    }

    tree = ProcessTree()
    nm = NetMap(protect=lambda name: name in cfg["domains"])
    seen_addrs: set[str] = set()
    for ev in replay(FAKEAI_DNS):
        node = tree.apply(ev)
        if node is None:
            continue
        if isinstance(ev, Dns):
            nm.apply(ev, node.key)
        elif isinstance(ev, Connect) and ev.addr in addr_to_domain:
            seen_addrs.add(ev.addr)
            assert nm.names_for(ev.addr, ev.ts_ns, node.key) == frozenset({addr_to_domain[ev.addr]})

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
    nm.apply(ev, PROC)
    assert {"api.openai.com", "other.example.com"} <= nm.names_for("1.2.3.4", 100, PROC)


def test_long_cname_chain():
    nm = NetMap()
    names = ["api.openai.com", *(f"hop{i}.cdn.net" for i in range(1, 21))]
    answers = tuple(DnsAnswer(names[i], "CNAME", names[i + 1]) for i in range(20)) + (
        DnsAnswer(names[-1], "A", "1.2.3.4"),
    )
    ev = replace(dns_answer(100, PROC, "api.openai.com"), questions=("api.openai.com",), answers=answers)
    nm.apply(ev, PROC)
    assert "api.openai.com" in nm.names_for("1.2.3.4", 100, PROC)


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
    nm.apply(ev, PROC)
    nm.names_for("1.2.3.4", 100, PROC)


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
    nm.apply(ev, PROC)
    assert nm.names_for("1.2.3.4", 100, PROC) == frozenset({"junk.evil.com"})


def test_expired_protected_name_does_not_protect():
    nm = NetMap(protect=lambda name: name == "api.openai.com", hold_ns=100, max_entries=1)
    nm.apply(dns_answer(0, PROC, "api.openai.com", "1.1.1.1"), PROC)
    nm.apply(dns_answer(50, PROC, "junk.com", "1.1.1.1"), PROC)
    nm.apply(dns_answer(120, PROC, "other.com", "2.2.2.2"), PROC)
    assert nm.names_for("2.2.2.2", 120, PROC) == frozenset({"other.com"})
    assert nm.names_for("1.1.1.1", 120, PROC) == frozenset()


def test_flood_stays_fast():
    nm = NetMap(protect=lambda name: name.endswith(".ai.example"), max_entries=4096)
    t0 = time.perf_counter()
    for i in range(4095):
        nm.apply(dns_answer(i, PROC, f"p{i}.ai.example", f"10.1.{i // 256}.{i % 256}"), PROC)
    for i in range(4096):
        nm.apply(dns_answer(10_000 + i, PROC, f"u{i}.example.com", f"10.2.{i // 256}.{i % 256}"), PROC)
    assert time.perf_counter() - t0 < 2.0


def test_full_of_protected_drops_oldest_protected(caplog):
    nm = NetMap(protect=lambda name: name.endswith(".ai.example"), max_entries=2)
    with caplog.at_level(logging.WARNING):
        nm.apply(dns_answer(10, PROC, "one.ai.example", "1.1.1.1"), PROC)
        nm.apply(dns_answer(20, PROC, "two.ai.example", "2.2.2.2"), PROC)
        nm.apply(dns_answer(30, PROC, "three.ai.example", "3.3.3.3"), PROC)
    assert nm.names_for("1.1.1.1", 30, PROC) == frozenset()
    assert nm.names_for("2.2.2.2", 30, PROC) == frozenset({"two.ai.example"})
    assert nm.names_for("3.3.3.3", 30, PROC) == frozenset({"three.ai.example"})
    assert any(r.levelno >= logging.WARNING for r in caplog.records)


def test_names_only_for_asker():
    nm = NetMap()
    proc_a = ProcKey(100, 1)
    proc_b = ProcKey(200, 2)
    nm.apply(dns_answer(100, proc_a, "api.openai.com", "1.2.3.4"), proc_a)
    assert nm.names_for("1.2.3.4", 100, proc_a) == frozenset({"api.openai.com"})
    assert nm.names_for("1.2.3.4", 100, proc_b) == frozenset()


def test_shared_ip_split_by_asker():
    nm = NetMap()
    proc_a = ProcKey(100, 1)
    proc_b = ProcKey(200, 2)
    shared_ip = "142.250.180.10"
    nm.apply(dns_answer(100, proc_a, "generativelanguage.googleapis.com", shared_ip), proc_a)
    nm.apply(dns_answer(101, proc_b, "www.googleapis.com", shared_ip), proc_b)
    assert nm.names_for(shared_ip, 101, proc_a) == frozenset({"generativelanguage.googleapis.com"})
    assert nm.names_for(shared_ip, 101, proc_b) == frozenset({"www.googleapis.com"})


def test_same_pid_new_start_is_another_asker():
    nm = NetMap()
    old_proc = ProcKey(100, 1)
    new_proc = ProcKey(100, 2)
    nm.apply(dns_answer(100, old_proc, "api.openai.com", "1.2.3.4"), old_proc)
    assert nm.names_for("1.2.3.4", 100, old_proc) == frozenset({"api.openai.com"})
    assert nm.names_for("1.2.3.4", 100, new_proc) == frozenset()


def test_unknown_asker_not_stored():
    nm = NetMap()
    proc = ProcKey(100, 1)
    nm.apply(dns_answer(100, proc, "api.openai.com", "1.2.3.4"), None)
    assert nm.names_for("1.2.3.4", 100, proc) == frozenset()
    assert nm.names_for("1.2.3.4", 100, ProcKey(200, 2)) == frozenset()


def test_asker_expires_after_hold():
    nm = NetMap(hold_ns=HOLD_NS)
    proc_a = ProcKey(100, 1)
    proc_b = ProcKey(200, 2)
    t = 100
    sixteen_min_ns = 16 * 60 * 10**9
    nm.apply(dns_answer(t, proc_a, "api.openai.com", "1.2.3.4"), proc_a)
    nm.apply(dns_answer(t + HOLD_NS, proc_b, "api.openai.com", "1.2.3.4"), proc_b)
    assert nm.names_for("1.2.3.4", t + sixteen_min_ns, proc_a) == frozenset()
    assert nm.names_for("1.2.3.4", t + sixteen_min_ns, proc_b) == frozenset({"api.openai.com"})


def test_protection_unchanged_with_askers(caplog):
    proc_a = ProcKey(100, 1)
    proc_b = ProcKey(200, 2)
    proc_c = ProcKey(300, 3)

    # E33: protected entry survives flood from another process.
    nm_flood = NetMap(protect=lambda name: name == "api.openai.com", max_entries=100)
    nm_flood.apply(dns_answer(1, proc_a, "api.openai.com", "1.2.3.4"), proc_a)
    for i in range(5000):
        nm_flood.apply(dns_answer(2 + i, proc_b, f"junk-{i}.example.com", f"10.0.{i // 256}.{i % 256}"), proc_b)
    assert nm_flood.names_for("1.2.3.4", 5002, proc_a) == frozenset({"api.openai.com"})

    # E33: once protected name expires, unprotected name added by another asker does not protect it.
    nm_demote = NetMap(protect=lambda name: name == "api.openai.com", hold_ns=100, max_entries=1)
    nm_demote.apply(dns_answer(0, proc_a, "api.openai.com", "1.1.1.1"), proc_a)
    nm_demote.apply(dns_answer(50, proc_b, "junk.com", "1.1.1.1"), proc_b)
    nm_demote.apply(dns_answer(120, proc_b, "other.com", "2.2.2.2"), proc_b)
    assert nm_demote.names_for("2.2.2.2", 120, proc_b) == frozenset({"other.com"})
    assert nm_demote.names_for("1.1.1.1", 120, proc_b) == frozenset()

    # E37: when full of live protected entries across askers, oldest protected is dropped and warned.
    nm_full = NetMap(protect=lambda name: name.endswith(".ai.example"), max_entries=2)
    with caplog.at_level(logging.WARNING):
        nm_full.apply(dns_answer(10, proc_a, "one.ai.example", "1.1.1.1"), proc_a)
        nm_full.apply(dns_answer(20, proc_b, "two.ai.example", "2.2.2.2"), proc_b)
        nm_full.apply(dns_answer(30, proc_c, "three.ai.example", "3.3.3.3"), proc_c)
    assert nm_full.names_for("1.1.1.1", 30, proc_a) == frozenset()
    assert nm_full.names_for("2.2.2.2", 30, proc_b) == frozenset({"two.ai.example"})
    assert nm_full.names_for("3.3.3.3", 30, proc_c) == frozenset({"three.ai.example"})
    assert any(r.levelno >= logging.WARNING for r in caplog.records)


# --- T30 fix round (docs/TASKS.md "Fix round"; review of d204082 in docs/REVIEW-latest.md) ---


def test_seed_requires_resolved_by_sensor():
    nm = NetMap()
    with pytest.raises(ValueError):
        nm.seed("mock-ai", ["10.0.0.5"], 100, resolved_by_sensor=False)
    # and nothing was stored on the way out
    assert nm.names_for("10.0.0.5", 100, PROC) == frozenset()


def test_names_for_asker_is_required():
    # T33's interface (E89): names_for(addr, now_ns, asker). A default would let a caller
    # forget the asker and silently get no per-process names.
    nm = NetMap()
    nm.apply(dns_answer(100, PROC, "api.openai.com", "1.2.3.4"), PROC)
    with pytest.raises(TypeError):
        nm.names_for("1.2.3.4", 100)
    assert nm.names_for("1.2.3.4", 100, PROC) == frozenset({"api.openai.com"})


# --- P14: seeded names match address + port (audit A4-1, decision D3) ---


def test_seed_matches_only_its_port():
    """P14 item 1: a 443 seed answers port 443 only, not another port and not port=None."""
    nm = NetMap()
    nm.seed("api.openai.com", ["127.0.0.1"], 100)
    assert nm.names_for("127.0.0.1", 100, PROC, port=443) == frozenset({"api.openai.com"})
    assert nm.names_for("127.0.0.1", 100, PROC, port=5173) == frozenset()
    assert nm.names_for("127.0.0.1", 100, PROC, port=None) == frozenset()
    assert nm.names_for("127.0.0.1", 100, PROC) == frozenset()


def test_seed_with_two_ports_matches_both_and_nothing_else():
    """P14 item 2: ports=(443, 8443) matches those two ports only."""
    nm = NetMap()
    nm.seed("api.openai.com", ["127.0.0.1"], 100, ports=(443, 8443))
    assert nm.names_for("127.0.0.1", 100, PROC, port=443) == frozenset({"api.openai.com"})
    assert nm.names_for("127.0.0.1", 100, PROC, port=8443) == frozenset({"api.openai.com"})
    assert nm.names_for("127.0.0.1", 100, PROC, port=80) == frozenset()


def test_seeded_name_matches_any_asker_and_never_expires():
    """P14 item 3: seeds ignore the asker (E102) and the hold time, once the port matches."""
    nm = NetMap()
    nm.seed("api.openai.com", ["10.0.0.5"], 100)
    later = 100 + 10 * HOLD_NS
    assert nm.names_for("10.0.0.5", later, ProcKey(1, 1), port=443) == frozenset({"api.openai.com"})
    assert nm.names_for("10.0.0.5", later, ProcKey(2, 2), port=443) == frozenset({"api.openai.com"})


def test_dns_learned_name_ignores_port():
    """P14 item 4 (regression guard): DNS-learned names match any port and port=None (E89)."""
    nm = NetMap()
    nm.apply(dns_answer(100, PROC, "api.openai.com", "1.2.3.4"), PROC)
    expected = frozenset({"api.openai.com"})
    assert nm.names_for("1.2.3.4", 100, PROC, port=443) == expected
    assert nm.names_for("1.2.3.4", 100, PROC, port=5173) == expected
    assert nm.names_for("1.2.3.4", 100, PROC, port=None) == expected


def test_seed_ipv4_mapped_ipv6_with_port_matches_ipv4_seed():
    """P14 item 5: address normalisation is unchanged; ::ffff:a.b.c.d plus the port matches."""
    nm = NetMap()
    nm.seed("api.openai.com", ["1.2.3.4"], 100)
    assert nm.names_for("::ffff:1.2.3.4", 100, PROC, port=443) == frozenset({"api.openai.com"})
    assert nm.names_for("::ffff:1.2.3.4", 100, PROC, port=80) == frozenset()


@pytest.mark.parametrize("bad_ports", [(0,), (70000,)])
def test_seed_rejects_ports_outside_1_to_65535(bad_ports):
    """P14 item 6: out-of-range ports raise ValueError and store nothing."""
    nm = NetMap()
    with pytest.raises(ValueError):
        nm.seed("api.openai.com", ["10.0.0.5"], 100, ports=bad_ports)
    assert nm.names_for("10.0.0.5", 100, PROC, port=443) == frozenset()


# --- P16 / D5: shared IP and domain helpers ---


def test_netmap_parse_ip_and_match_domain():
    import ipaddress

    from locard.netmap import match_domain, normalize_domain, parse_ip

    assert parse_ip("::ffff:127.0.0.1") == ipaddress.IPv4Address("127.0.0.1")
    assert parse_ip("10.0.0.1") == ipaddress.IPv4Address("10.0.0.1")
    assert parse_ip("::1") == ipaddress.IPv6Address("::1")
    assert parse_ip("not-an-ip") is None

    assert normalize_domain("API.OpenAI.COM.") == "api.openai.com"
    assert normalize_domain("example.com...") == "example.com"

    domains = ("api.openai.com", "api.anthropic.com")
    assert match_domain("API.OpenAI.COM.", domains) == "api.openai.com"
    assert match_domain("eu.api.openai.com", domains) == "api.openai.com"
    assert match_domain("evilapi.openai.com", domains) is None
    assert match_domain("api.openai.com.evil.net", domains) is None

