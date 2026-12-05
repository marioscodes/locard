"""Tests for L5: the live activity feed of an enrolled tree (revised test list, items 1-9, 11, 12).

Card: planning/L5-activity-feed.md ("Revised test list" and decisions D1-D4, approved by Marios).
The frame codec (item 10) is in ``tests/test_activity_frame.py``.

Public interface these tests pin (the implementer builds against it and never edits the tests):

- ``locard/snapshot.py`` gains
  - ``ActivityItem(ts_ns, kind, key, identity, text, label)``: frozen dataclass.
    ``ts_ns`` int, ``kind`` one of ``ACTIVITY_KINDS``, ``key`` the ``ProcKey`` of the process that
    did it (never a thread), ``identity`` the process's RAW local identity (never the wire
    pseudonym), ``text`` the display text, ``label`` a str or ``None``.
  - ``RootSnapshot.activity: tuple[ActivityItem, ...] = ()``, oldest first, newest last.
  - constants ``ACTIVITY_KINDS == ("exec", "connect", "open")``, ``MAX_ACTIVITY_ITEMS == 20`` (D3:
    ring size and snapshot size are the same number) and ``MAX_ACTIVITY_CHARS == 120``.
  - ``sanitise_activity_text(text, *, limit=MAX_ACTIVITY_CHARS) -> str``: pure; D1 escaping first,
    then truncation. Escaping: ``\\n`` ``\\r`` ``\\t`` as those two characters; every other C0
    control, DEL and C1 control (U+0000-U+001F, U+007F-U+009F) as ``\\xNN`` (lower-case hex);
    a lone surrogate U+DC80-U+DCFF (what ``os.fsdecode`` makes of a byte 0x80-0xFF) as ``\\xNN`` of
    the original byte; any other lone surrogate as ``\\uNNNN``. Then ``len(text) <= limit`` is kept
    as is and longer text becomes its first ``limit - 1`` characters plus ``"…"``.
- Item texts (kind -> ``text``, ``label``):
  - ``exec``: the argv joined with single spaces; label ``None``.
  - ``connect``: ``name:port`` (the name is the process's own DNS answer or a seed), else
    ``addr:port``, an IPv6 address as ``[addr]:port``; label ``"AI"`` when the name is in the AI
    domain list or the port is a ``local_ai`` port on loopback (D2), else ``None``.
  - ``open``: the path; label the sensitive label or the canary label (canary wins, E84).
- Items go through ``sanitise_activity_text`` whatever their kind: ``text`` AND ``label`` (labels
  come from TOML files that nothing checks for control characters). ``Pipeline.snapshot`` fills
  ``RootSnapshot.activity``; nothing else in the pipeline's behaviour changes.
"""

from __future__ import annotations

import contextlib
import dataclasses
import gc
import json
import logging
import os
import shutil
import tracemalloc
from pathlib import Path
from typing import Any

import pytest

from locard.canary import kernel_dev
from locard.detectors.agent_loop import AgentLoopDetector, load_agent_loop_config
from locard.events import AnyEvent, ProcKey
from locard.pipeline import Pipeline
from locard.reader import replay
from locard.replaying import REPLAY_AGENT_ID, REPLAY_POLICY_VERSION, iter_replay
from locard.snapshot import (
    ACTIVITY_KINDS,
    MAX_ACTIVITY_CHARS,
    MAX_ACTIVITY_ITEMS,
    ActivityItem,
    RootSnapshot,
    sanitise_activity_text,
)
from tests.factories import connect, dns_answer, exec_, exit_, fork, open_

EDR_ROOT = Path(__file__).resolve().parents[1]
SAMPLES = EDR_ROOT.parent / "eval" / "edr" / "samples"
GIF_SAMPLE = SAMPLES / "claude-gif-sample.ndjson"
TAINT_SAMPLE = SAMPLES / "claude-taint-sample.ndjson"

AGENT_ID = "c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e"
SEC = 10**9

ROOT = ProcKey(100, 1 * SEC)
CHILD = ProcKey(200, 2 * SEC)


# --- helpers -------------------------------------------------------------------------------------


class World:
    """A pipeline plus the clock of the last event, so snapshots are taken at the right time."""

    def __init__(self, pipeline: Pipeline | None = None, **kw: Any) -> None:
        self.p = pipeline or Pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, **kw)
        self.now = 0
        self.payloads: list[dict] = []

    def feed(self, *events: AnyEvent) -> None:
        for ev in events:
            self.now = max(self.now, ev.ts_ns)
            self.payloads.extend(self.p.feed(ev))

    def snap(self):
        return self.p.snapshot(self.now)

    def root(self, key: ProcKey = ROOT) -> RootSnapshot | None:
        return next((r for r in self.snap().roots if r.key == key), None)

    def activity(self, key: ProcKey = ROOT) -> tuple[ActivityItem, ...]:
        root = self.root(key)
        assert root is not None, f"{key} is not an enrolled root"
        return root.activity

    def texts(self, key: ProcKey = ROOT) -> list[str]:
        return [item.text for item in self.activity(key)]


def enroll(w: World, root: ProcKey = ROOT, t: int = 1 * SEC, ip: str = "1.2.3.4") -> int:
    """The root runs, resolves api.anthropic.com itself and connects: the connect enrolls it.

    Returns the time of that connect (the enrolling event). The exec and the DNS answer happen
    before enrollment, so they must not be in the feed.
    """
    w.feed(
        exec_(t, root, "/usr/bin/node", ["node", "/usr/local/bin/claude"]),
        dns_answer(t + 1, root, "api.anthropic.com", ip),
        connect(t + 2, root, addr=ip, port=443),
    )
    return t + 2


def spawn(t: int, parent: ProcKey, child: ProcKey, path: str, argv: list[str]) -> list[AnyEvent]:
    return [fork(t, parent, child), exec_(t + 1, child, path, argv)]


def run_git(w: World, t: int, argv: list[str] | None = None, child: ProcKey = CHILD) -> None:
    w.feed(*spawn(t, ROOT, child, "/usr/bin/git", argv or ["git", "status"]))


def enrolled_world(**kw: Any) -> World:
    w = World(**kw)
    enroll(w)
    return w


@contextlib.contextmanager
def tracing():
    """Start tracemalloc, and stop it only if this block started it (CI may set PYTHONTRACEMALLOC)."""
    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()
    try:
        yield
    finally:
        if not was_tracing:
            tracemalloc.stop()


def retained_since(before: tracemalloc.Snapshot) -> int:
    """Bytes allocated since ``before`` that are still alive, minus interpreter-internal noise.

    ``pathlib`` calls ``sys.intern`` for every path part ``identity()`` parses; when the
    interpreter's interned-string table happens to be resized during a run, that one 1-2 MB block
    is charged to pathlib.py:71. It depends on what ran earlier in the process, so it is left out:
    what is measured is memory held by the feed (the rings), not the interpreter's tables.
    """
    noise = [tracemalloc.Filter(False, "*/pathlib.py"), tracemalloc.Filter(False, "<frozen *>")]
    after = tracemalloc.take_snapshot().filter_traces(noise)
    return sum(stat.size_diff for stat in after.compare_to(before.filter_traces(noise), "filename"))


def config_copy(tmp_path: Path, name: str = "config") -> Path:
    """A private copy of ``config/``: tests that edit rules never touch the shipped files."""
    cfg = tmp_path / name
    shutil.copytree(EDR_ROOT / "config", cfg)
    return cfg


def append(path: Path, text: str) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(text)


def clean(text: str) -> bool:
    """No C0 control, DEL, C1 control or surrogate: nothing a terminal could act on."""
    return all(ord(c) >= 32 and not 0x7F <= ord(c) <= 0x9F and not 0xD800 <= ord(c) <= 0xDFFF for c in text)


def as_unix_connect(ev, **over):
    return dataclasses.replace(ev, family="AF_UNIX", addr="", port=0, unix_path="/run/zqsock", **over)


# --- the pinned API ------------------------------------------------------------------------------


def test_constants_follow_the_card() -> None:
    assert ACTIVITY_KINDS == ("exec", "connect", "open")
    assert MAX_ACTIVITY_ITEMS == 20  # D3: the ring is as long as the snapshot, nothing reads more
    assert MAX_ACTIVITY_CHARS == 120


def test_activity_item_is_a_frozen_dataclass_with_the_six_card_fields() -> None:
    item = ActivityItem(5, "exec", ROOT, "git", "git status", None)
    assert [f.name for f in dataclasses.fields(ActivityItem)] == [
        "ts_ns", "kind", "key", "identity", "text", "label",
    ]
    with pytest.raises(dataclasses.FrozenInstanceError):
        item.text = "other"  # type: ignore[misc]


def test_root_snapshot_activity_defaults_to_empty_so_old_callers_keep_working() -> None:
    root = RootSnapshot(
        key=ROOT, identity="claude", chain=("claude",), ai_tool=None, total_bits=0.0,
        threshold_bits=10.0, evidence=(), loop=None, nodes=(),
    )
    assert root.activity == ()


# --- 1. exec -------------------------------------------------------------------------------------


def test_exec_in_enrolled_tree_adds_an_item_with_identity_and_joined_argv() -> None:
    w = enrolled_world()
    run_git(w, 10 * SEC, ["git", "commit", "-m", "two words"])
    last = w.activity()[-1]
    assert last == ActivityItem(
        ts_ns=10 * SEC + 1, kind="exec", key=CHILD, identity="git",
        text="git commit -m two words", label=None,
    )


def test_exec_item_is_attributed_to_the_process_not_to_the_root() -> None:
    w = enrolled_world()
    run_git(w, 10 * SEC)
    assert w.activity()[-1].key == CHILD
    assert w.root().key == ROOT


def test_exec_with_empty_argv_does_not_crash() -> None:
    w = enrolled_world()
    w.feed(fork(10 * SEC, ROOT, CHILD))
    w.feed(dataclasses.replace(exec_(10 * SEC + 1, CHILD, "/usr/bin/git", ["git"]), argv=()))
    w.feed(*spawn(11 * SEC, ROOT, ProcKey(201, 11 * SEC), "/usr/bin/cat", ["cat", "after"]))
    assert w.texts()[-1] == "cat after"  # the pipeline kept going
    assert all(isinstance(i.text, str) and len(i.text) <= MAX_ACTIVITY_CHARS for i in w.activity())


def test_exec_identity_is_the_raw_local_name_even_with_wire_pseudonyms() -> None:
    w = enrolled_world(wire_name=lambda name: "pseudo-" + name)
    run_git(w, 10 * SEC)
    item = w.activity()[-1]
    assert item.identity == "git"
    assert "pseudo-" not in item.identity + item.text


def test_exec_outside_any_enrolled_tree_adds_nothing() -> None:
    w = enrolled_world()
    before = w.activity()
    other = ProcKey(900, 3 * SEC)
    w.feed(exec_(20 * SEC, other, "/usr/bin/cat", ["cat", "unenrolled"]))
    w.feed(*spawn(21 * SEC, other, ProcKey(901, 21 * SEC), "/usr/bin/git", ["git", "unenrolled"]))
    assert w.activity() == before
    assert [r.key for r in w.snap().roots] == [ROOT]


def test_a_pipeline_with_no_enrolled_tree_has_no_activity_anywhere() -> None:
    w = World()
    w.feed(exec_(1 * SEC, ROOT, "/usr/bin/cat", ["cat"]), connect(2 * SEC, ROOT, "8.8.8.8", 53))
    assert w.snap().roots == ()


# --- 2. connect ----------------------------------------------------------------------------------


def last_connect(w: World, key: ProcKey = ROOT) -> ActivityItem:
    items = [i for i in w.activity(key) if i.kind == "connect"]
    assert items, "no connect item recorded"
    return items[-1]


def test_enrolling_connect_names_the_ai_domain_and_is_flagged_ai() -> None:
    w = World()
    t = enroll(w)
    item = w.activity()[0]
    assert (item.ts_ns, item.kind, item.key) == (t, "connect", ROOT)
    assert (item.text, item.label) == ("api.anthropic.com:443", "AI")


def test_connect_uses_the_domain_from_the_processs_own_dns_answer() -> None:
    w = enrolled_world()
    w.feed(dns_answer(10 * SEC, ROOT, "example.org", "93.184.216.34"))
    w.feed(connect(11 * SEC, ROOT, "93.184.216.34", 8443))
    item = last_connect(w)
    assert (item.text, item.label) == ("example.org:8443", None)


def test_connect_without_a_name_uses_addr_port() -> None:
    w = enrolled_world()
    w.feed(connect(10 * SEC, ROOT, "203.0.113.9", 80))
    item = last_connect(w)
    assert (item.text, item.label, item.kind) == ("203.0.113.9:80", None, "connect")


def test_connect_ipv6_address_is_bracketed() -> None:
    w = enrolled_world()
    w.feed(connect(10 * SEC, ROOT, "2001:db8::9", 8443))
    assert last_connect(w).text == "[2001:db8::9]:8443"


def test_connect_ipv6_with_a_dns_name_uses_the_name() -> None:
    w = enrolled_world()
    w.feed(dns_answer(10 * SEC, ROOT, "v6.example.net", "2001:db8::5"))
    w.feed(connect(11 * SEC, ROOT, "2001:db8::5", 443))
    assert last_connect(w).text == "v6.example.net:443"


def test_connect_before_the_dns_answer_falls_back_to_the_address() -> None:
    w = enrolled_world()
    w.feed(connect(10 * SEC, ROOT, "198.51.100.7", 443))
    assert last_connect(w).text == "198.51.100.7:443"
    w.feed(dns_answer(11 * SEC, ROOT, "late.example.org", "198.51.100.7"))
    w.feed(connect(12 * SEC, ROOT, "198.51.100.7", 443))
    assert last_connect(w).text == "late.example.org:443"  # control: a later connect gets the name


def test_connect_after_dns_by_another_process_falls_back_to_the_address_e89() -> None:
    w = enrolled_world()
    w.feed(*spawn(10 * SEC, ROOT, CHILD, "/usr/bin/curl", ["curl", "x"]))
    w.feed(dns_answer(11 * SEC, ROOT, "shared.example.org", "198.51.100.8"))
    w.feed(connect(12 * SEC, CHILD, "198.51.100.8", 443))  # the child never resolved it
    item = last_connect(w)
    assert (item.key, item.text) == (CHILD, "198.51.100.8:443")
    w.feed(connect(13 * SEC, ROOT, "198.51.100.8", 443))  # control: the resolver itself gets the name
    assert last_connect(w).text == "shared.example.org:443"


@pytest.mark.parametrize("ai_first", [True, False])
@pytest.mark.parametrize(
    "other",
    # One name sorts before "api.openai.com" and one after it, so a plain min() or max() over the
    # names cannot pass this test without really preferring the AI domain.
    ["a.cdn.example.net", "zz.cdn.example.net"],
)
def test_several_names_on_one_address_prefer_the_ai_domain_in_any_answer_order(
    ai_first: bool, other: str
) -> None:
    assert (other < "api.openai.com") == (other == "a.cdn.example.net")  # the premise of the test
    w = enrolled_world()
    answers = [
        dns_answer(10 * SEC, ROOT, "api.openai.com", "9.9.9.9"),
        dns_answer(10 * SEC + 1, ROOT, other, "9.9.9.9"),
    ]
    w.feed(*(answers if ai_first else reversed(answers)))
    w.feed(connect(11 * SEC, ROOT, "9.9.9.9", 443))
    item = last_connect(w)
    assert (item.text, item.label) == ("api.openai.com:443", "AI")


def test_several_non_ai_names_on_one_address_pick_the_same_one_in_any_order() -> None:
    picked = []
    for names in (("a.example.net", "b.example.net"), ("b.example.net", "a.example.net")):
        w = enrolled_world()
        for i, name in enumerate(names):
            w.feed(dns_answer(10 * SEC + i, ROOT, name, "9.9.9.8"))
        w.feed(connect(11 * SEC, ROOT, "9.9.9.8", 443))
        item = last_connect(w)
        assert item.label is None
        picked.append(item.text)
    assert picked[0] == picked[1]
    assert picked[0] in ("a.example.net:443", "b.example.net:443")


def test_seeded_name_is_used_for_its_address_and_port_e102() -> None:
    w = enrolled_world()
    w.p.netmap.seed("api.openai.com", ["10.9.8.7"], 0, ports=[8443])
    w.p.netmap.seed("internal.corp.test", ["10.9.8.8"], 0, ports=[9000])
    w.feed(connect(10 * SEC, ROOT, "10.9.8.7", 8443))
    assert (last_connect(w).text, last_connect(w).label) == ("api.openai.com:8443", "AI")
    w.feed(connect(11 * SEC, ROOT, "10.9.8.8", 9000))
    assert (last_connect(w).text, last_connect(w).label) == ("internal.corp.test:9000", None)
    w.feed(connect(12 * SEC, ROOT, "10.9.8.8", 9001))  # same address, another port: no seed
    assert last_connect(w).text == "10.9.8.8:9001"


def test_loopback_local_ai_port_is_flagged_ai() -> None:
    w = enrolled_world()
    w.feed(connect(10 * SEC, ROOT, "127.0.0.1", 11434))
    item = last_connect(w)
    assert (item.text, item.label) == ("127.0.0.1:11434", "AI")


def test_local_ai_port_on_a_non_loopback_address_is_not_flagged() -> None:
    w = enrolled_world()
    w.feed(connect(10 * SEC, ROOT, "203.0.113.9", 11434))
    item = last_connect(w)
    assert (item.text, item.label) == ("203.0.113.9:11434", None)


def test_ipv6_loopback_local_ai_port_is_flagged_ai() -> None:
    w = enrolled_world()
    w.feed(connect(10 * SEC, ROOT, "::1", 11434))
    item = last_connect(w)
    assert (item.text, item.label) == ("[::1]:11434", "AI")


def test_subdomain_of_a_listed_ai_domain_is_flagged_ai() -> None:
    w = enrolled_world()
    w.feed(dns_answer(10 * SEC, ROOT, "eu.api.openai.com", "9.9.9.7"))
    w.feed(connect(11 * SEC, ROOT, "9.9.9.7", 443))
    item = last_connect(w)
    assert (item.text, item.label) == ("eu.api.openai.com:443", "AI")


def test_a_look_alike_of_an_ai_domain_is_not_flagged() -> None:
    w = enrolled_world()
    w.feed(dns_answer(10 * SEC, ROOT, "api.openai.com.evil.net", "9.9.9.6"))
    w.feed(connect(11 * SEC, ROOT, "9.9.9.6", 443))
    item = last_connect(w)
    assert (item.text, item.label) == ("api.openai.com.evil.net:443", None)


# Owner decision (Sun 6 Dec): every destination on the AI-domain list gets "AI", including entries
# with enroll = false; policy domains (Pipeline.set_policy_domains) do not, unless also on the list.
NON_ENROLLING_AI = "daily-cloudcode-pa.googleapis.com"  # enroll = false in config/ai_domains.toml


def test_non_enrolling_ai_destination_is_flagged_ai() -> None:
    w = enrolled_world()  # enrolled by api.anthropic.com, not by the domain under test
    w.feed(dns_answer(10 * SEC, ROOT, NON_ENROLLING_AI, "9.9.9.5"))
    w.feed(connect(11 * SEC, ROOT, "9.9.9.5", 443))
    item = last_connect(w)
    assert (item.text, item.label) == (NON_ENROLLING_AI + ":443", "AI")


def test_subdomain_of_a_non_enrolling_ai_destination_is_flagged_ai() -> None:
    w = enrolled_world()
    w.feed(dns_answer(10 * SEC, ROOT, "eu." + NON_ENROLLING_AI, "9.9.9.4"))
    w.feed(connect(11 * SEC, ROOT, "9.9.9.4", 443))
    assert last_connect(w).label == "AI"


def test_non_enrolling_ai_destination_does_not_enroll_a_tree_by_itself() -> None:
    w = World()
    w.feed(exec_(1 * SEC, ROOT, "/usr/bin/curl", ["curl", "x"]))
    w.feed(dns_answer(2 * SEC, ROOT, NON_ENROLLING_AI, "9.9.9.5"))
    w.feed(connect(3 * SEC, ROOT, "9.9.9.5", 443))
    assert w.p.root_of(ROOT) is None  # control for the test above: the flag is not an enrollment
    assert w.snap().roots == ()


def test_policy_only_domain_is_not_flagged_ai() -> None:
    w = enrolled_world()
    w.p.set_policy_domains({"PolicyTool": ["tool.policy-only.example"]})
    w.feed(dns_answer(10 * SEC, ROOT, "tool.policy-only.example", "9.9.9.3"))
    w.feed(connect(11 * SEC, ROOT, "9.9.9.3", 443))
    item = last_connect(w)
    assert (item.text, item.label) == ("tool.policy-only.example:443", None)


def test_domain_on_both_the_ai_list_and_the_policy_is_flagged_ai() -> None:
    w = enrolled_world()
    w.p.set_policy_domains({"Google": [NON_ENROLLING_AI], "OpenAI": ["api.openai.com"]})
    w.feed(dns_answer(10 * SEC, ROOT, NON_ENROLLING_AI, "9.9.9.2"))
    w.feed(connect(11 * SEC, ROOT, "9.9.9.2", 443))
    assert last_connect(w).label == "AI"
    w.feed(dns_answer(12 * SEC, ROOT, "api.openai.com", "9.9.9.1"))
    w.feed(connect(13 * SEC, ROOT, "9.9.9.1", 443))
    assert last_connect(w).label == "AI"


def test_ordinary_loopback_port_is_not_flagged() -> None:
    w = enrolled_world()
    w.feed(connect(10 * SEC, ROOT, "127.0.0.1", 5432))
    item = last_connect(w)
    assert (item.text, item.label) == ("127.0.0.1:5432", None)


def test_unix_socket_and_empty_address_connects_add_nothing() -> None:
    w = enrolled_world()
    before = w.activity()
    w.feed(as_unix_connect(connect(10 * SEC, ROOT, "1.1.1.1", 1)))
    w.feed(dataclasses.replace(connect(11 * SEC, ROOT, "1.1.1.1", 443), addr=""))
    assert w.activity() == before
    assert "zqsock" not in " ".join(i.text for i in w.activity())
    w.feed(connect(12 * SEC, ROOT, "1.1.1.1", 443))  # control: a normal connect still lands
    assert last_connect(w).text == "1.1.1.1:443"


def test_connect_outside_any_enrolled_tree_adds_nothing() -> None:
    w = enrolled_world()
    before = w.activity()
    w.feed(exec_(10 * SEC, ProcKey(900, 3 * SEC), "/usr/bin/curl", ["curl"]))
    w.feed(connect(11 * SEC, ProcKey(900, 3 * SEC), "1.1.1.1", 443))
    assert w.activity() == before


# --- 3. open -------------------------------------------------------------------------------------

SENSITIVE = "/home/dev/data/customers.csv"


def opens(w: World, key: ProcKey = ROOT) -> list[ActivityItem]:
    return [i for i in w.activity(key) if i.kind == "open"]


def test_sensitive_read_adds_the_path_and_its_label() -> None:
    w = enrolled_world()
    w.feed(open_(10 * SEC, ROOT, SENSITIVE))
    assert [(i.ts_ns, i.key, i.text, i.label) for i in opens(w)] == [
        (10 * SEC, ROOT, SENSITIVE, "customer export")
    ]


def test_sensitive_read_by_a_child_is_attributed_to_the_child() -> None:
    w = enrolled_world()
    w.feed(*spawn(10 * SEC, ROOT, CHILD, "/usr/bin/cat", ["cat", "x"]))
    w.feed(open_(11 * SEC, CHILD, "/home/dev/app/.env"))
    [item] = opens(w)
    assert (item.key, item.identity, item.label) == (CHILD, "cat", "env file")


@pytest.mark.parametrize(
    ("path", "flags"),
    [
        ("/home/dev/app/.env.example", "O_RDONLY"),  # excluded from "env file"
        (SENSITIVE, "O_RDONLY|O_DIRECTORY"),  # a directory open reads no bytes
        ("/home/dev/src/main.py", "O_RDONLY"),  # ordinary
        ("/usr/lib/libc.so.6", "O_RDONLY|O_CLOEXEC"),  # ordinary, the 76 % of all events
        (SENSITIVE, "O_WRONLY"),  # taint reads only count O_RDONLY and O_RDWR opens
        (SENSITIVE, "O_WRONLY|O_CREAT|O_TRUNC"),
    ],
)
def test_excluded_directory_and_ordinary_opens_add_nothing(path: str, flags: str) -> None:
    w = enrolled_world()
    w.feed(open_(10 * SEC, ROOT, SENSITIVE))  # control: a sensitive read does land
    w.feed(open_(11 * SEC, ROOT, path, flags=flags))
    assert [i.text for i in opens(w)] == [SENSITIVE]


@pytest.mark.parametrize("flags", ["O_RDONLY|O_CLOEXEC", "O_RDWR", "O_RDWR|O_CLOEXEC"])
def test_sensitive_read_with_other_real_flag_combinations_is_recorded(flags: str) -> None:
    """Tracee reports flag strings like O_RDONLY|O_CLOEXEC; O_RDWR can read too."""
    w = enrolled_world()
    w.feed(open_(10 * SEC, ROOT, SENSITIVE, flags=flags))
    assert [(i.text, i.label) for i in opens(w)] == [(SENSITIVE, "customer export")]


def test_sensitive_read_is_recorded_in_a_tree_enrolled_without_an_ai_connection() -> None:
    """The feed is not tied to taint flows: a local_ai (loopback) enrollment has no AI-domain connect."""
    w = World()
    w.feed(exec_(1 * SEC, ROOT, "/usr/bin/ollama", ["ollama", "serve"]))
    w.feed(connect(2 * SEC, ROOT, "127.0.0.1", 11434))  # enrolls by the local_ai signal
    w.feed(open_(3 * SEC, ROOT, SENSITIVE))
    assert w.p.root_of(ROOT) == ROOT
    assert [(i.text, i.label) for i in opens(w)] == [(SENSITIVE, "customer export")]
    assert not any(p["event_type"] == "taint_flow" for p in w.payloads)  # no flow, still recorded


def test_canary_opened_twice_a_second_apart_is_recorded_twice() -> None:
    """The feed is not deduplicated like findings (canary dedupe is 600 s)."""
    w = enrolled_world()
    canary = "/home/dev/.aws/credentials.old"
    w.feed(open_(10 * SEC, ROOT, canary), open_(11 * SEC, ROOT, canary))
    assert [(i.ts_ns, i.text, i.label) for i in opens(w)] == [
        (10 * SEC, canary, "aws_credentials_backup"),
        (11 * SEC, canary, "aws_credentials_backup"),
    ]
    assert sum(p["event_type"] == "canary_touch" for p in w.payloads) == 1  # control: the finding is deduped


def inode_canary_pipeline(tmp_path: Path, label: str = "decoy_vault") -> tuple[Pipeline, int, int]:
    """A live-mode pipeline whose only canary is a real file in tmp_path, matched by (dev, inode).

    Returns the pipeline and the (dev, inode) Tracee would report. Only a file made here is stat-ed.
    """
    cfg = config_copy(tmp_path)
    decoy = tmp_path / "decoy.txt"
    decoy.write_text("decoy", encoding="utf-8")
    st = os.stat(decoy)
    dev = kernel_dev(st.st_dev)
    append(cfg / "canaries.toml", f'\n[[canary]]\nlabel = "{label}"\npath = "{decoy}"\nsource = "test decoy"\n')
    manifest = tmp_path / "canaries.json"
    manifest.write_text(
        json.dumps({"canaries": [{"label": label, "path": str(decoy), "dev": dev, "inode": st.st_ino}]}),
        encoding="utf-8",
    )
    pipeline = Pipeline(
        agent_id=AGENT_ID, policy_version=lambda: 1, config_dir=cfg, manifest_path=manifest
    )
    return pipeline, dev, st.st_ino


def test_a_renamed_canary_matched_by_inode_is_recorded_with_the_canary_label(tmp_path: Path) -> None:
    pipeline, dev, inode = inode_canary_pipeline(tmp_path)
    w = World(pipeline)
    enroll(w)
    renamed = dataclasses.replace(open_(10 * SEC, ROOT, "/tmp/renamed-away.txt"), dev=dev, inode=inode)
    w.feed(renamed)
    assert [(i.text, i.label) for i in opens(w)] == [("/tmp/renamed-away.txt", "decoy_vault")]
    w.feed(open_(11 * SEC, ROOT, "/tmp/other.txt"))  # control: another file with inode 0 is ordinary
    assert len(opens(w)) == 1


def test_canary_open_adds_the_path_with_the_canary_label() -> None:
    w = enrolled_world()
    w.feed(open_(10 * SEC, ROOT, "/home/dev/.aws/credentials.old"))
    assert [(i.text, i.label) for i in opens(w)] == [
        ("/home/dev/.aws/credentials.old", "aws_credentials_backup")
    ]


def test_path_matching_canary_and_sensitive_rules_is_one_item_with_the_canary_label_e84() -> None:
    w = enrolled_world()
    # ~/.ssh/id_ed25519_backup is a canary AND matches the "ssh key" rule ~/.ssh/id_*.
    w.feed(open_(10 * SEC, ROOT, "/home/dev/.ssh/id_ed25519_backup"))
    assert [(i.text, i.label) for i in opens(w)] == [
        ("/home/dev/.ssh/id_ed25519_backup", "ssh_key_backup")
    ]


def test_opens_outside_any_enrolled_tree_add_nothing_e40() -> None:
    w = enrolled_world()
    stranger = ProcKey(900, 3 * SEC)
    w.feed(exec_(10 * SEC, stranger, "/usr/bin/cat", ["cat"]))
    w.feed(open_(11 * SEC, stranger, "/home/dev/.aws/credentials.old"))  # the canary alarms (E40)...
    w.feed(open_(12 * SEC, stranger, SENSITIVE))
    assert opens(w) == []  # ...but no enrolled root has an activity item for it
    assert [r.key for r in w.snap().roots] == [ROOT]


# --- 4. sanitising and truncation ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("plain text", "plain text"),
        ("", ""),
        ("héllo → 日本 😀", "héllo → 日本 😀"),  # printable non-ASCII is kept
        ("\x1b[31mred\x1b[0m", "\\x1b[31mred\\x1b[0m"),
        ("a\rb", "a\\rb"),
        ("a\nb", "a\\nb"),
        ("a\tb", "a\\tb"),
        ("\x00", "\\x00"),
        ("\x07bell", "\\x07bell"),
        ("\x7f", "\\x7f"),
        ("\x9b31m", "\\x9b31m"),  # C1 CSI: some terminals treat it like ESC [
        ("x\udcff", "x\\xff"),  # a lone surrogate from a byte 0xff in a path
        ("\udc80", "\\x80"),
        ("\ud800", "\\ud800"),
        # the edges of the surrogate range: only U+DC80-U+DCFF are "a byte 0x80-0xFF"
        ("\udbff", "\\udbff"),
        ("\udc00", "\\udc00"),
        ("\udc7f", "\\udc7f"),
        ("\udd00", "\\udd00"),
        ("\udfff", "\\udfff"),
    ],
)
def test_sanitise_escapes_controls_and_lone_surrogates_visibly(raw: str, shown: str) -> None:
    assert sanitise_activity_text(raw) == shown


def test_sanitised_text_has_no_control_character_and_encodes_strictly() -> None:
    nasty = "".join(chr(c) for c in [*range(0, 32), 0x7F, *range(0x80, 0xA0), 0xD800, 0xDC80, 0xDCFF])
    shown = sanitise_activity_text(nasty, limit=10_000)
    assert all(ord(c) >= 32 and not 0x7F <= ord(c) <= 0x9F and not 0xD800 <= ord(c) <= 0xDFFF for c in shown)
    shown.encode("utf-8")  # strict: raises on a surrogate


def test_text_of_exactly_120_characters_is_kept_and_121_is_cut_to_119_plus_ellipsis() -> None:
    assert sanitise_activity_text("a" * 120) == "a" * 120
    cut = sanitise_activity_text("a" * 121)
    assert cut == "a" * 119 + "…" and len(cut) == 120
    assert sanitise_activity_text("a" * 10, limit=5) == "aaaa…"


@pytest.mark.parametrize("char", ["é", "日", "😀"])
def test_multibyte_text_is_cut_on_character_boundaries(char: str) -> None:
    assert sanitise_activity_text(char * 120) == char * 120
    cut = sanitise_activity_text(char * 200)
    assert cut == char * 119 + "…"
    cut.encode("utf-8")  # valid UTF-8, no half character


def test_escaping_comes_before_truncation() -> None:
    # 119 plain characters plus one ESC is 123 characters once escaped; the cut keeps the first 119.
    assert sanitise_activity_text("a" * 119 + "\x1b") == "a" * 119 + "…"
    # The pinned rule is "first limit - 1 characters of the escaped text": it may cut an escape
    # in half. That is safe (only printable ASCII is left) and simple to explain.
    assert sanitise_activity_text("a" * 118 + "\x1b") == "a" * 118 + "\\…"
    # 40 ESC are 160 characters once escaped; the result is still at most 120 characters.
    cut = sanitise_activity_text("\x1b" * 40)
    assert len(cut) == 120 and cut.endswith("…") and "\x1b" not in cut


def test_exec_text_is_cut_at_120_through_the_pipeline() -> None:
    w = enrolled_world()
    exact = ["git", "x" * 116]  # "git " + 116 = 120 characters
    over = ["git", "y" * 117]  # 121 characters
    w.feed(*spawn(10 * SEC, ROOT, CHILD, "/usr/bin/git", exact))
    w.feed(*spawn(11 * SEC, ROOT, ProcKey(201, 11 * SEC), "/usr/bin/git", over))
    exact_item, over_item = w.activity()[-2:]
    assert exact_item.text == " ".join(exact) and len(exact_item.text) == 120
    assert over_item.text == " ".join(over)[:119] + "…"


@pytest.mark.parametrize(
    ("argv", "shown"),
    [
        (["a" * 118, "b"], "a" * 118 + " b"),  # exactly 120: kept
        (["a" * 119, "b"], "a" * 119 + "…"),  # 121: cut
        (["a" * 120, "b"], "a" * 119 + "…"),  # the first argument alone fills the limit
        (["a" * 120], "a" * 120),
        (["a" * 121], "a" * 119 + "…"),
    ],
)
def test_argv_join_is_cut_exactly_at_the_limit(argv: list[str], shown: str) -> None:
    w = enrolled_world()
    w.feed(*spawn(10 * SEC, ROOT, CHILD, "/usr/bin/git", argv))
    assert w.activity()[-1].text == shown


def test_multibyte_argv_is_cut_on_characters_through_the_pipeline() -> None:
    w = enrolled_world()
    w.feed(*spawn(10 * SEC, ROOT, CHILD, "/usr/bin/echo", ["echo", "é" * 130]))
    text = w.activity()[-1].text
    assert text == ("echo " + "é" * 130)[:119] + "…"
    text.encode("utf-8")


def test_long_open_path_is_cut_at_120_but_still_matched_and_labelled() -> None:
    w = enrolled_world()
    path = "/home/dev/" + "d" * 200 + "/customers.csv"
    w.feed(open_(10 * SEC, ROOT, path))
    [item] = opens(w)
    assert item.text == path[:119] + "…"
    assert item.label == "customer export"


def test_long_dns_name_is_cut_at_120_in_a_connect_item() -> None:
    w = enrolled_world()
    name = ".".join(["a" * 50] * 3) + ".example.net"
    w.feed(dns_answer(10 * SEC, ROOT, name, "198.51.100.20"))
    w.feed(connect(11 * SEC, ROOT, "198.51.100.20", 443))
    text = last_connect(w).text
    assert len(text) == 120 and text == (name + ":443")[:119] + "…"


def test_control_characters_in_argv_are_shown_escaped_never_passed_on() -> None:
    w = enrolled_world()
    w.feed(*spawn(10 * SEC, ROOT, CHILD, "/usr/bin/echo", ["echo", "\x1b[2Jboom\r\n"]))
    text = w.activity()[-1].text
    assert text == "echo \\x1b[2Jboom\\r\\n"
    assert "\x1b" not in text and "\r" not in text and "\n" not in text


def test_lone_surrogate_in_argv_is_shown_as_its_byte_and_text_encodes() -> None:
    w = enrolled_world()
    w.feed(*spawn(10 * SEC, ROOT, CHILD, "/usr/bin/cat", ["cat", "bad\udcffname"]))
    text = w.activity()[-1].text
    assert text == "cat bad\\xffname"
    text.encode("utf-8")


def test_control_and_surrogate_characters_in_a_sensitive_path_are_shown_escaped() -> None:
    w = enrolled_world()
    w.feed(open_(10 * SEC, ROOT, "/home/dev/data\x1b/customers.csv"))
    w.feed(open_(11 * SEC, ROOT, "/home/dev/\udcffdata/customers.csv"))
    first, second = opens(w)
    assert first.text == "/home/dev/data\\x1b/customers.csv"
    assert second.text == "/home/dev/\\xffdata/customers.csv"
    for item in (first, second):
        assert item.label == "customer export"
        item.text.encode("utf-8")


HOSTILE_NAMES = [
    ("evil\x1b]52;c;x\x07.example.net", "evil\\x1b]52;c;x\\x07.example.net"),  # OSC 52 clipboard write
    ("c1\x9b2j.example.net", "c1\\x9b2j.example.net"),  # C1 CSI
    ("cr\r\nlf.example.net", "cr\\r\\nlf.example.net"),
    ("bad\udcffname.example.net", "bad\\xffname.example.net"),  # a lone surrogate from a byte 0xff
]


@pytest.mark.parametrize(("name", "shown"), HOSTILE_NAMES)
def test_hostile_dns_name_is_shown_escaped_in_a_connect_item(name: str, shown: str) -> None:
    w = enrolled_world()
    w.feed(dns_answer(10 * SEC, ROOT, name, "198.51.100.30"))
    w.feed(connect(11 * SEC, ROOT, "198.51.100.30", 443))
    item = last_connect(w)
    assert item.text == shown + ":443"
    assert clean(item.text)
    item.text.encode("utf-8")


def test_malformed_connect_address_is_shown_escaped() -> None:
    w = enrolled_world()
    w.feed(connect(10 * SEC, ROOT, "1.2.3.4\x1b[2J\udcff", 443))
    item = last_connect(w)
    assert clean(item.text) and item.text.startswith("1.2.3.4\\x1b[2J\\xff")
    item.text.encode("utf-8")


def test_hostile_path_matched_as_a_canary_is_recorded_without_raw_control_characters() -> None:
    w = enrolled_world()
    # normpath folds "x<ESC>/.." away, so this still matches the aws canary; the raw pathname
    # (or its normalised form) is shown, and either way nothing raw may reach the item.
    w.feed(open_(10 * SEC, ROOT, "/home/dev/x\x1b\udcff/../.aws/credentials.old"))
    [item] = opens(w)
    assert item.label == "aws_credentials_backup"
    assert clean(item.text)
    item.text.encode("utf-8")


def test_hostile_path_of_an_inode_matched_canary_is_escaped(tmp_path: Path) -> None:
    pipeline, dev, inode = inode_canary_pipeline(tmp_path)
    w = World(pipeline)
    enroll(w)
    hostile = dataclasses.replace(open_(10 * SEC, ROOT, "/tmp/ren\x1b]0;x\x07\x9bamed\udcff.txt"), dev=dev, inode=inode)
    w.feed(hostile)
    [item] = opens(w)
    assert item.label == "decoy_vault"
    assert item.text == "/tmp/ren\\x1b]0;x\\x07\\x9bamed\\xff.txt"
    item.text.encode("utf-8")


def test_control_characters_in_a_configured_label_are_shown_escaped(tmp_path: Path) -> None:
    """Labels come from TOML files that nothing validates for control characters."""
    cfg = config_copy(tmp_path)
    append(cfg / "canaries.toml", '\n[[canary]]\nlabel = "bad\\u001b[2Jcanary"\npath = "~/zqlabel/notes.txt"\nsource = "t"\n')
    append(cfg / "sensitive.toml", '\n[sensitive."bad\\u009bsens"]\npaths = ["**/zqlabel.csv"]\nsource = "t"\n')
    w = World(Pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, config_dir=cfg))
    enroll(w)
    w.feed(open_(10 * SEC, ROOT, "/home/dev/zqlabel/notes.txt"), open_(11 * SEC, ROOT, "/home/dev/zqlabel.csv"))
    canary_item, sens_item = opens(w)
    assert canary_item.label == "bad\\x1b[2Jcanary"
    assert sens_item.label == "bad\\x9bsens"
    for item in (canary_item, sens_item):
        assert clean(item.label)
        item.label.encode("utf-8")


# --- 5. ring -------------------------------------------------------------------------------------


def test_sixty_items_leave_the_newest_twenty_in_time_order() -> None:
    w = enrolled_world()
    for i in range(60):
        w.feed(exec_((10 + i) * SEC, ROOT, "/usr/bin/cmd", ["cmd", str(i)]))
    items = w.activity()
    assert len(items) == MAX_ACTIVITY_ITEMS == 20
    assert [i.text for i in items] == [f"cmd {n}" for n in range(40, 60)]
    assert [i.ts_ns for i in items] == sorted(i.ts_ns for i in items)


def test_fewer_items_than_the_cap_are_all_shown_oldest_first() -> None:
    w = enrolled_world()
    for i in range(3):
        w.feed(exec_((10 + i) * SEC, ROOT, "/usr/bin/cmd", ["cmd", str(i)]))
    assert w.texts() == ["api.anthropic.com:443", "cmd 0", "cmd 1", "cmd 2"]


def test_exactly_twenty_items_are_all_kept() -> None:
    w = enrolled_world()  # one item (the enrolling connect)
    for i in range(19):
        w.feed(exec_((10 + i) * SEC, ROOT, "/usr/bin/cmd", ["cmd", str(i)]))
    assert len(w.activity()) == 20
    assert w.texts()[0] == "api.anthropic.com:443"


def test_a_later_feed_never_changes_an_earlier_snapshot() -> None:
    w = enrolled_world()
    for i in range(25):
        w.feed(exec_((10 + i) * SEC, ROOT, "/usr/bin/cmd", ["cmd", str(i)]))
    first = w.snap()
    saved = first.roots[0].activity
    assert isinstance(saved, tuple)
    for i in range(25, 60):
        w.feed(exec_((10 + i) * SEC, ROOT, "/usr/bin/cmd", ["cmd", str(i)]))
    assert first.roots[0].activity == saved
    assert w.activity() != saved  # control: the live feed did move on


# --- 6. enrollment and attribution ---------------------------------------------------------------


def test_nothing_before_enrollment_but_the_enrolling_event_is_recorded() -> None:
    w = World()
    w.feed(
        exec_(1 * SEC, ROOT, "/usr/bin/node", ["node", "/usr/local/bin/claude", "zq-early-root"]),
        open_(2 * SEC, ROOT, SENSITIVE),
        open_(3 * SEC, ROOT, "/home/dev/.aws/credentials.old"),
        connect(4 * SEC, ROOT, "203.0.113.50", 443),
    )
    w.feed(*spawn(5 * SEC, ROOT, CHILD, "/usr/bin/git", ["git", "zq-early-child"]))
    assert w.snap().roots == ()
    enroll_t = enroll(w, t=10 * SEC)
    items = w.activity()
    assert [(i.ts_ns, i.kind, i.text) for i in items] == [(enroll_t, "connect", "api.anthropic.com:443")]
    w.feed(exec_(20 * SEC, CHILD, "/usr/bin/git", ["git", "zq-after"]))
    assert w.texts()[-1] == "git zq-after"
    assert not any("zq-early" in i.text for i in w.activity())


def test_children_grandchildren_and_threads_go_to_their_own_root() -> None:
    w = enrolled_world()
    grand = ProcKey(300, 4 * SEC)
    w.feed(*spawn(10 * SEC, ROOT, CHILD, "/usr/bin/bash", ["bash", "-c", "child"]))
    w.feed(*spawn(11 * SEC, CHILD, grand, "/usr/bin/cat", ["cat", "grandchild"]))

    def on_thread(ev, n: int):
        return dataclasses.replace(ev, tid=grand.pid + n, thread_start_ns=5 * SEC + n)

    # Node and Tokio resolve on one worker thread and connect on another: the DNS name belongs to
    # the process, so the connect must still be named (and flagged) from the other thread.
    w.feed(
        on_thread(open_(12 * SEC, grand, SENSITIVE), 7),
        on_thread(dns_answer(13 * SEC, grand, "api.openai.com", "203.0.113.60"), 3),
        on_thread(connect(14 * SEC, grand, "203.0.113.60", 443), 7),
    )
    by_text = {i.text: i for i in w.activity()}
    assert by_text["bash -c child"].key == CHILD
    assert by_text["cat grandchild"].key == grand
    assert by_text[SENSITIVE].key == grand  # the process, not the thread
    assert by_text["api.openai.com:443"].key == grand
    assert by_text["api.openai.com:443"].label == "AI"
    assert [r.key for r in w.snap().roots] == [ROOT]


def test_a_new_thread_adds_no_item() -> None:
    w = enrolled_world()
    before = w.activity()
    w.feed(fork(10 * SEC, ROOT, ProcKey(ROOT.pid, 10 * SEC), thread=True))
    assert w.activity() == before


def test_two_roots_never_mix_their_items() -> None:
    w = World()
    other = ProcKey(500, 1 * SEC)
    enroll(w, ROOT, t=1 * SEC, ip="1.2.3.4")
    enroll(w, other, t=1 * SEC + 5, ip="1.2.3.5")
    for i in range(5):
        w.feed(exec_((10 + i) * SEC, ROOT, "/usr/bin/cmd", ["cmd", f"a{i}"]))
        w.feed(*spawn((10 + i) * SEC + 10, other, ProcKey(501 + i, (10 + i) * SEC), "/usr/bin/cmd", ["cmd", f"b{i}"]))
    texts_a = w.texts(ROOT)
    texts_b = w.texts(other)
    assert [t for t in texts_a if t.startswith("cmd")] == [f"cmd a{i}" for i in range(5)]
    assert [t for t in texts_b if t.startswith("cmd")] == [f"cmd b{i}" for i in range(5)]
    assert {i.key.pid for i in w.activity(other)} <= {other.pid, *range(501, 506)}
    assert {i.key.pid for i in w.activity(ROOT)} == {ROOT.pid}


def behaviour_pipeline(tmp_path: Path) -> World:
    cfg = tmp_path / "config"
    shutil.copytree(EDR_ROOT / "config", cfg)
    (cfg / "behaviour.toml").write_text("enabled = true\n", encoding="utf-8")
    return World(Pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, config_dir=cfg, detectors=None))


def test_behavioural_enrollment_records_the_enrolling_event_but_not_the_replayed_prefix(tmp_path: Path) -> None:
    """B25y: 8 source reads, then 3 exec branches inside 30 s enroll the root (as in test_behaviour)."""
    w = behaviour_pipeline(tmp_path)
    t0 = 1 * SEC
    w.feed(exec_(t0, ROOT, "/usr/bin/python3", ["python3", "/home/dev/work/agent.py", "zq-root"]))
    for i in range(8):
        w.feed(open_(t0 + SEC // 2 + i * SEC // 10, ROOT, f"/home/dev/work/repo/src/m{i}.py"))
    for i in range(3):
        t = t0 + 2 * SEC + i * SEC // 10
        child = ProcKey(1000 + i, t)
        w.feed(fork(t, ROOT, child), exec_(t + 1_000_000, child, "/usr/bin/git", ["git", "status", f"zq-branch-{i}"]))
    assert w.p.root_of(ROOT) == ROOT  # the third branch enrolled the root
    w.feed(*spawn(10 * SEC, ROOT, ProcKey(2000, 10 * SEC), "/usr/bin/git", ["git", "status", "zq-after"]))
    assert w.texts() == ["git status zq-branch-2", "git status zq-after"]


# --- 7. E39 merge --------------------------------------------------------------------------------

PARENT = ProcKey(100, 1 * SEC)
LOWER = ProcKey(200, 2 * SEC)


def lower_root_with_items(w: World, n_execs: int) -> None:
    """LOWER (a child of PARENT) enrolls first and does ``n_execs`` execs; PARENT is not enrolled."""
    w.feed(exec_(1 * SEC, PARENT, "/usr/bin/bash", ["bash"]))
    w.feed(fork(2 * SEC, PARENT, LOWER), exec_(3 * SEC, LOWER, "/usr/bin/node", ["node", "/opt/codex"]))
    w.feed(dns_answer(4 * SEC, LOWER, "api.openai.com", "5.5.5.5"), connect(5 * SEC, LOWER, "5.5.5.5", 443))
    for i in range(n_execs):
        w.feed(exec_((6 + i) * SEC, LOWER, "/usr/bin/cmd", ["cmd", f"low{i}"]))


def enroll_parent(w: World, t: int) -> None:
    w.feed(dns_answer(t, PARENT, "api.anthropic.com", "6.6.6.6"), connect(t + 1, PARENT, "6.6.6.6", 443))


def test_merge_moves_the_lower_roots_items_into_the_new_top_root_in_time_order() -> None:
    w = World()
    lower_root_with_items(w, 2)
    assert [r.key for r in w.snap().roots] == [LOWER]
    enroll_parent(w, 20 * SEC)
    assert [r.key for r in w.snap().roots] == [PARENT]  # the lower ring is gone at once
    items = w.activity(PARENT)
    assert [i.text for i in items] == ["api.openai.com:443", "cmd low0", "cmd low1", "api.anthropic.com:443"]
    assert [i.ts_ns for i in items] == sorted(i.ts_ns for i in items)
    assert [i.key for i in items] == [LOWER, LOWER, LOWER, PARENT]  # whose item it was is kept


def test_after_a_merge_new_activity_in_the_lower_process_goes_to_the_top_root_once() -> None:
    w = World()
    lower_root_with_items(w, 1)
    enroll_parent(w, 20 * SEC)
    w.feed(exec_(30 * SEC, LOWER, "/usr/bin/cmd", ["cmd", "post-merge"]))
    texts = w.texts(PARENT)
    assert texts.count("cmd post-merge") == 1
    assert texts.count("cmd low0") == 1  # moved, not copied


def test_merged_items_are_capped_at_twenty_keeping_the_newest() -> None:
    w = World()
    lower_root_with_items(w, 19)  # the lower ring is full: connect + 19 execs = 20 items
    assert len(w.activity(LOWER)) == 20
    enroll_parent(w, 40 * SEC)  # the enrolling connect makes 21
    items = w.activity(PARENT)
    assert len(items) == 20
    assert "api.openai.com:443" not in [i.text for i in items]  # the oldest was dropped
    assert items[0].text == "cmd low0" and items[-1].text == "api.anthropic.com:443"
    assert [i.ts_ns for i in items] == sorted(i.ts_ns for i in items)


def test_two_sibling_lower_roots_merge_into_one_time_ordered_ring() -> None:
    other = ProcKey(210, 2 * SEC + 5)
    w = World()
    w.feed(exec_(1 * SEC, PARENT, "/usr/bin/bash", ["bash"]))
    w.feed(fork(2 * SEC, PARENT, LOWER), exec_(3 * SEC, LOWER, "/usr/bin/node", ["node", "/opt/codex"]))
    w.feed(fork(2 * SEC + 5, PARENT, other), exec_(3 * SEC + 5, other, "/usr/bin/node", ["node", "/opt/codex"]))
    w.feed(dns_answer(4 * SEC, LOWER, "api.openai.com", "5.5.5.5"), connect(5 * SEC, LOWER, "5.5.5.5", 443))
    w.feed(dns_answer(5 * SEC + 5, other, "api.openai.com", "5.5.5.6"), connect(6 * SEC, other, "5.5.5.6", 443))
    w.feed(exec_(8 * SEC, LOWER, "/usr/bin/cmd", ["cmd", "a-late"]))
    w.feed(exec_(9 * SEC, other, "/usr/bin/cmd", ["cmd", "b-late"]))
    assert sorted(r.key for r in w.snap().roots) == sorted([LOWER, other])
    enroll_parent(w, 20 * SEC)
    assert [r.key for r in w.snap().roots] == [PARENT]
    items = w.activity(PARENT)
    assert [i.text for i in items] == [
        "api.openai.com:443", "api.openai.com:443", "cmd a-late", "cmd b-late", "api.anthropic.com:443",
    ]
    assert [i.key for i in items] == [LOWER, other, LOWER, other, PARENT]
    assert [i.ts_ns for i in items] == sorted(i.ts_ns for i in items)


def test_a_merged_tree_leaves_no_ring_state_when_it_is_pruned() -> None:
    w = World()
    lower_root_with_items(w, 3)
    enroll_parent(w, 20 * SEC)
    w.feed(exit_(30 * SEC, LOWER), exit_(31 * SEC, PARENT))
    w.p.tick(31 * SEC + 200 * SEC)
    assert w.p.snapshot(231 * SEC).roots == ()


# --- 8. prune and memory -------------------------------------------------------------------------


def test_pruning_a_child_keeps_the_roots_items() -> None:
    w = enrolled_world()
    run_git(w, 10 * SEC, ["git", "zq-kept"])
    w.feed(exit_(12 * SEC, CHILD))
    w.p.tick(12 * SEC + 100 * SEC)  # past the 60 s grace: the child's node is pruned
    assert w.p.tree.get(CHILD) is None  # control: it really was pruned
    snap = w.p.snapshot(112 * SEC)
    [root] = snap.roots
    assert "git zq-kept" in [i.text for i in root.activity]


def test_pruning_the_root_removes_it_and_its_items() -> None:
    w = enrolled_world()
    run_git(w, 10 * SEC)
    w.feed(exit_(12 * SEC, CHILD), exit_(13 * SEC, ROOT))
    w.p.tick(13 * SEC + 100 * SEC)
    assert w.p.snapshot(113 * SEC).roots == ()


def _enrolled_and_pruned_wave(p: Pipeline, wave: int, n_roots: int, clock: int) -> int:
    """``n_roots`` roots enroll at once (every other one by merging a lower root), do 20 long
    execs each, then exit and are pruned. Returns the new clock. Each absorbed lower root has a full
    ring of long items before it merges, so a ring left behind by the merge is visible in memory."""
    long_arg = "z" * 100
    keys = [ProcKey(10_000 + i, clock + i) for i in range(n_roots)]  # the same pids every wave
    lowers: list[ProcKey] = []
    t = clock + n_roots
    for i, key in enumerate(keys):
        p.feed(exec_(t, key, "/usr/bin/bash", ["bash"]))
        t += 1
        if i % 2:  # a lower root enrolls first and is merged later
            lower = ProcKey(20_000 + i, t)
            lowers.append(lower)
            p.feed(fork(t, key, lower))
            p.feed(exec_(t + 1, lower, "/usr/bin/cmd", ["cmd"]))
            p.feed(connect(t + 2, lower, "127.0.0.1", 11434))
            t += 3
            for n in range(MAX_ACTIVITY_ITEMS):  # a full ring of long items that the merge moves
                p.feed(exec_(t, lower, "/usr/bin/cmd", ["cmd", long_arg, "lower", str(n)]))
                t += 1
    for i, key in enumerate(keys):
        p.feed(connect(t, key, "127.0.0.1", 11434))  # enrolls the root (and merges its lower root)
        t += 1
    for n in range(20):
        for key in keys:
            p.feed(exec_(t, key, "/usr/bin/cmd", ["cmd", long_arg, str(wave), str(n)]))
            t += 1
    assert len(p.snapshot(t).roots) == n_roots  # more than the 64-root frame cap
    assert all(len(r.activity) == MAX_ACTIVITY_ITEMS for r in p.snapshot(t).roots)
    for key in [*keys, *lowers]:
        p.feed(exit_(t, key))
        t += 1
    t += 200 * SEC
    p.tick(t)
    assert p.snapshot(t).roots == ()
    return t + SEC


def test_pruning_roots_frees_their_rings_in_a_churn_run() -> None:
    p = Pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    clock = 1 * SEC
    clock = _enrolled_and_pruned_wave(p, 0, 100, clock)  # warm up: caches, dict growth
    gc.collect()
    with tracing():
        before = tracemalloc.take_snapshot()
        for wave in range(1, 4):
            clock = _enrolled_and_pruned_wave(p, wave, 100, clock)
        gc.collect()
        grown = retained_since(before)
    # A ring kept per pruned root would add 300 roots x 20 items x ~350 bytes = about 2 MB; a ring
    # left behind for each of the 150 absorbed lower roots alone adds about 1 MB.
    assert grown < 400_000, f"{grown} bytes retained after pruning 300 roots"


# --- 9. privacy (E34) ----------------------------------------------------------------------------

TOKEN = "7f3a"
ARGV_SENTINEL = f"zqargv{TOKEN}"
SENSITIVE_SENTINEL = f"/home/dev/zqsens{TOKEN}/customers.csv"
CANARY_SENTINEL = f"/srv/zqcanary{TOKEN}/vault.txt"
MODEL_SENTINEL = f"/home/dev/zqmodel{TOKEN}/weights.gguf"
SENTINEL_PARTS = [f"zqargv{TOKEN}", f"zqsens{TOKEN}", f"zqcanary{TOKEN}", f"zqmodel{TOKEN}"]

P = ProcKey(100, 1 * SEC)
C = ProcKey(200, 3 * SEC)


def privacy_config(tmp_path: Path) -> Path:
    cfg = config_copy(tmp_path)
    append(cfg / "canaries.toml", f'\n[[canary]]\nlabel = "decoy_vault"\npath = "{CANARY_SENTINEL}"\nsource = "test decoy"\n')
    return cfg


def privacy_events() -> list[AnyEvent]:
    """Drives all four payload types: local_model, taint_flow, canary_touch and agent_detected."""
    return [
        exec_(1 * SEC, P, "/usr/bin/python3", ["python3", "/home/dev/work/agent.py"]),
        open_(2 * SEC, P, MODEL_SENTINEL),  # a .gguf open enrolls P (model_file) and sends local_model
        fork(3 * SEC, P, C),
        exec_(4 * SEC, C, "/usr/bin/bash", ["bash", "-c", f"echo {ARGV_SENTINEL}"]),
        open_(5 * SEC, C, SENSITIVE_SENTINEL),
        dns_answer(6 * SEC, P, "api.anthropic.com", "1.2.3.4"),
        connect(7 * SEC, P, "1.2.3.4", 443),  # AI connect after the sensitive read: taint_flow
        open_(8 * SEC, C, CANARY_SENTINEL),  # canary_touch, then the fused agent_detected
    ]


ALL_TYPES = {"local_model", "taint_flow", "canary_touch", "agent_detected"}


def test_sentinels_are_in_the_activity_and_nowhere_else(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    # The default detectors (agent_loop, and lineage when a model exists) run too, and tick()
    # prunes the exited trees: their log lines are checked as well.
    w = World(
        Pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, config_dir=privacy_config(tmp_path), detectors=None)
    )
    w.feed(*privacy_events())
    w.p.tick(9 * SEC)

    assert ALL_TYPES <= {p["event_type"] for p in w.payloads}

    texts = w.texts(P)
    assert f"bash -c echo {ARGV_SENTINEL}" in texts
    labelled = {i.text: i.label for i in w.activity(P)}
    assert labelled[SENSITIVE_SENTINEL] == "customer export"
    assert labelled[CANARY_SENTINEL] == "decoy_vault"
    assert not any(MODEL_SENTINEL in i.text for i in w.activity(P))  # an ordinary open: not in the feed

    w.feed(exit_(20 * SEC, C), exit_(21 * SEC, P))
    w.payloads.extend(w.p.tick(21 * SEC + 200 * SEC))
    assert w.p.snapshot(221 * SEC).roots == ()

    wire = json.dumps(w.payloads)
    logged = "\n".join(r.getMessage() for r in caplog.records)
    for part in SENTINEL_PARTS:
        assert part not in wire, f"{part} leaked into a wire payload"
        assert part not in logged, f"{part} leaked into a log record"
        assert part not in caplog.text, f"{part} leaked into the log text (tracebacks included)"
    assert caplog.records  # control: DEBUG capture really was on


class _Clock:
    """A clock that moves a millisecond per call, so loops that read it always end."""

    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        self.now += 0.001
        return self.now


def test_dry_run_output_has_no_sentinel(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from locard.client import EventQueue
    from locard.runner import run
    from locard.settings import Settings

    class NoNetwork:
        def __getattr__(self, name: str):
            raise AssertionError(f"a dry run must not call the server ({name})")

    cfg = privacy_config(tmp_path)
    settings = Settings(
        server_url="http://server:8080", state_dir=tmp_path / "state", config_dir=None,
        source="replay", input_path=None, dry_run=True,
    )
    rc = run(
        settings,
        iter(privacy_events()),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1, config_dir=cfg),
        NoNetwork(),  # type: ignore[arg-type]
        EventQueue(),
        clock=_Clock(),
        stop=lambda: False,
    )
    out = capsys.readouterr()
    assert rc == 0
    types = {json.loads(line)["event_type"] for line in out.out.splitlines() if line.strip()}
    assert ALL_TYPES <= types
    for part in SENTINEL_PARTS:
        assert part not in out.out and part not in out.err


def test_events_sent_to_the_server_and_the_logs_of_a_real_run_have_no_sentinel(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from locard.client import BatchResult, EventQueue, Registration
    from locard.runner import run
    from locard.settings import Settings

    class RecordingClient:
        def __init__(self) -> None:
            self.sent: list[dict] = []

        def ensure_registered(self, info: dict) -> Registration:
            return Registration(agent_id=AGENT_ID, token="stk_test_token", hash_key="00" * 32, policy_version=1)

        def heartbeat(self, queue_depth: int, **health: int) -> int:
            return 1

        def policy(self) -> dict:
            return {"policy_version": 1}

        def ready(self) -> bool:
            return True

        def send(self, events: list[dict]) -> BatchResult:
            self.sent.extend(events)
            return BatchResult(delivered=len(events))

    caplog.set_level(logging.DEBUG)
    cfg = privacy_config(tmp_path)
    client = RecordingClient()
    settings = Settings(
        server_url="http://server:8080", state_dir=tmp_path / "state", config_dir=None,
        source="replay", input_path=None,
    )
    rc = run(
        settings,
        iter(privacy_events()),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1, config_dir=cfg),
        client,  # type: ignore[arg-type]
        EventQueue(),
        clock=_Clock(),
        stop=lambda: False,
    )
    assert rc == 0
    assert ALL_TYPES <= {e["event_type"] for e in client.sent}
    sent = json.dumps(client.sent)
    for part in SENTINEL_PARTS:
        assert part not in sent, f"{part} was sent to the server"
        assert part not in caplog.text, f"{part} leaked into the log text"


EXPECTED_SAMPLE_PAYLOAD_DIGESTS = {
    # sha256 of json.dumps(payloads without event_id, sort_keys=True) from today's code (before L5).
    "claude-gif-sample": "fa8090a2537772e317723da3414a45bfa947af927ac024d1007865b34524c554",
    "claude-taint-sample": "8f58a200c39bc66e98cd9246d2b1e72d512cd4391c8dd688ad1987be49eae832",
}


def sample_pipeline() -> Pipeline:
    """The shipped config and the agent_loop detector, named explicitly: nothing from LOCARD_CONFIG
    or from a locally fitted lineage_model.json can change the payloads these tests compare."""
    cfg = EDR_ROOT / "config"
    return Pipeline(
        agent_id=REPLAY_AGENT_ID,
        policy_version=lambda: REPLAY_POLICY_VERSION,
        config_dir=cfg,
        detectors=(AgentLoopDetector(load_agent_loop_config(cfg / "agent_loop.toml")),),
    )


def _replay_sample(path: Path):
    assert path.exists(), f"committed sample recording is missing: {path}"
    events = replay(path)
    pipeline = sample_pipeline()
    payloads: list[dict] = []
    for _ts, _ev, out in iter_replay(events, pipeline):
        payloads.extend(out)
    return pipeline, payloads, events[-1].ts_ns


@pytest.mark.parametrize("name", sorted(EXPECTED_SAMPLE_PAYLOAD_DIGESTS))
def test_committed_sample_payloads_are_unchanged(name: str) -> None:
    import hashlib

    _pipeline, payloads, _last = _replay_sample(SAMPLES / f"{name}.ndjson")
    stable = json.dumps([{k: v for k, v in p.items() if k != "event_id"} for p in payloads], sort_keys=True)
    assert hashlib.sha256(stable.encode("utf-8")).hexdigest() == EXPECTED_SAMPLE_PAYLOAD_DIGESTS[name]


# --- 11. replay determinism ----------------------------------------------------------------------


@pytest.mark.parametrize("path", [GIF_SAMPLE, TAINT_SAMPLE], ids=lambda p: p.stem)
def test_two_replays_give_equal_non_empty_activity(path: Path) -> None:
    runs = []
    for _ in range(2):
        pipeline, _payloads, last = _replay_sample(path)
        runs.append({r.key: r.activity for r in pipeline.snapshot(last).roots})
    assert runs[0] == runs[1]
    assert runs[0] and all(runs[0].values())
    for activity in runs[0].values():
        assert len(activity) <= MAX_ACTIVITY_ITEMS
        for item in activity:
            assert item.kind in ACTIVITY_KINDS
            assert len(item.text) <= MAX_ACTIVITY_CHARS
            assert clean(item.text) and clean(item.identity) and (item.label is None or clean(item.label))
        assert [i.ts_ns for i in activity] == sorted(i.ts_ns for i in activity)


# --- 12. cost bound (counts and memory, no wall clock) -------------------------------------------


def _storm(w: World, n_unenrolled: int, n_enrolled: int, argv_chars: int, start: int) -> int:
    """10,000-style storm: unenrolled traffic over a few pids, then big-argv execs in the tree."""
    t = start
    stray = [ProcKey(5_000 + i, start + i) for i in range(10)]
    for n in range(n_unenrolled):
        key = stray[n % 10]
        t += 1
        kind = n % 3
        if kind == 0:
            w.feed(exec_(t, key, "/usr/bin/cat", ["cat", "x" * 50]))
        elif kind == 1:
            w.feed(open_(t, key, "/home/dev/src/m.py"))  # ordinary: taint keeps sensitive reads, not ours
        else:
            w.feed(connect(t, key, "203.0.113.77", 443))
    big = "q" * argv_chars
    kids = [ProcKey(6_000 + i, start + 100 + i) for i in range(10)]
    for k in kids:
        w.feed(fork(t, ROOT, k))
    for n in range(n_enrolled):
        t += 1
        w.feed(exec_(t, kids[n % 10], "/usr/bin/git", ["git", big]))
    return t


def test_event_storm_keeps_ring_memory_bounded() -> None:
    w = World()
    enroll(w)
    _storm(w, n_unenrolled=300, n_enrolled=300, argv_chars=20_000, start=10 * SEC)  # warm up
    gc.collect()
    with tracing():
        before = tracemalloc.take_snapshot()
        _storm(w, n_unenrolled=10_000, n_enrolled=5_000, argv_chars=20_000, start=100 * SEC)
        gc.collect()
        grown = retained_since(before)
    items = w.activity()
    assert len(items) == MAX_ACTIVITY_ITEMS
    assert all(len(i.text) <= MAX_ACTIVITY_CHARS for i in items)
    assert all(i.kind == "exec" for i in items[-5:])
    assert [r.key for r in w.snap().roots] == [ROOT]  # the stray traffic never became a feed
    # Keeping every 20 KB argv would be 100 MB; keeping every cut text about 1.5 MB.
    assert grown < 300_000, f"{grown} bytes retained by the storm"


HUGE_ARGVS = {
    "20,000 arguments of 250 characters": ("git", *["w" * 250] * 20_000),
    "one argument of 5 million characters": ("git", "w" * 5_000_000),
}


@pytest.mark.parametrize("name", HUGE_ARGVS)
def test_cutting_a_huge_argv_does_not_copy_it(name: str) -> None:
    argv = HUGE_ARGVS[name]
    w = enrolled_world()
    w.feed(fork(9 * SEC, ROOT, CHILD))
    ev = dataclasses.replace(exec_(10 * SEC, CHILD, "/usr/bin/git", ["git"]), argv=argv)
    gc.collect()
    with tracing():
        before = tracemalloc.get_traced_memory()[0]
        tracemalloc.reset_peak()
        w.feed(ev)
        extra_peak = tracemalloc.get_traced_memory()[1] - before
    assert w.activity()[-1].text == (" ".join(argv[:2]))[:119] + "…"
    # Joining all of it first would allocate the 5 MB; cutting as it goes needs only ~120 characters.
    assert extra_peak < 1_000_000, f"{extra_peak} bytes allocated while cutting a 5 MB argv"


def test_sanitising_a_huge_text_does_not_copy_it() -> None:
    huge = "w\x1b" * 2_500_000  # 5 million characters, every second one needs escaping
    gc.collect()
    with tracing():
        before = tracemalloc.get_traced_memory()[0]
        tracemalloc.reset_peak()
        shown = sanitise_activity_text(huge)
        extra_peak = tracemalloc.get_traced_memory()[1] - before
    assert len(shown) == MAX_ACTIVITY_CHARS and shown.endswith("…") and clean(shown)
    assert extra_peak < 1_000_000, f"{extra_peak} bytes allocated while cutting a 5 MB text"
