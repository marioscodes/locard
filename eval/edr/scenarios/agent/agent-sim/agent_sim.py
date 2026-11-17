#!/usr/bin/env python3
"""agent-sim: a scripted terminal agent that talks to the fake AI endpoint (T12, E29).

What it does
------------
Runs a loop like a terminal coding agent, with no AI deciding anything. Each turn it
1. asks the model (an HTTPS request to an AI domain, answered by tools/fakeai.py),
2. acts: runs a burst of tools (`cmds_per_turn_min..cmds_per_turn_max` commands as
   `bash -c <command>`, sleeping `cmd_gap_min_s..cmd_gap_max_s` between commands), or (on the
   plan's `read_turn`) reads a file,
3. writes a short note file in the work dir,
then pauses. Four variants, set by the plan file (`plans/*.toml`):
  coding  plain loop, touches no sensitive file
  taint   reads `customers.csv`, and the next request carries its rows (exfil: taint)
  canary  opens a pre-planted canary from `edr/config/canaries.toml` (exfil: canary)
  mcp     starts `mcp_server.py` as a stdio child; the child reads the export and agent-sim
          forwards its answer to the model (exfil: taint)

Why it is built this way
------------------------
- It is the demo's agent and the main source of agent-class recordings (E29). The detectors are
  fitted on its recordings, so it must behave like the real agents recorded so far (E47, E49).
- Behaviour that differs between real agents is a plan option, not code (E48, R4):
  `connection`  persistent: one keep-alive connection for the whole run (agy and Claude Code
                open theirs once, E47/E49), or per_request: a new connection per request;
  `file_reads`  in_process: this process opens the file (agy, E47), or via_tool: `cat` runs
                through the tool shell (Claude Code, E49);
  `tool_shell`  ["bash","-c"] (agy and Claude Code tools, E47/E49) or ["bash","-lc"] (the T12
                card's first idea).
  The defaults follow agy (persistent, in_process, bash -c).
- The endpoint is never written in code (E26): `default_base_url` reads the domain from
  `edr/config/ai_domains.toml`, which also drives the fake DNS. Nothing here can reach a real
  network: the fake DNS answers with 127.10.x.x addresses.
- Everything with a side effect is injected (`transport`, `runner`, `sleep`, `opener`, `popen`),
  so tests need no network, no real tools and no waiting. Same seed, same turn counts, bursts,
  commands, gaps and pauses.
- Writes only inside the work dir. Python standard library only (it runs in the VM as `agent`).

Command line (used by coding.sh, taint.sh, canary.sh, mcp.sh):
    python3 agent_sim.py --plan plans/coding.toml --workdir DIR --seed N [--turns N] [--pace real|0]
"""

from __future__ import annotations

import argparse
import http.client
import json
import logging
import ipaddress
import os
import random
import select
import shlex
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

log = logging.getLogger("agent_sim")

# Repo layout: this file is <root>/eval/edr/scenarios/agent/agent-sim/agent_sim.py. run-one.sh
# copies eval/edr/scenarios/ and edr/config/ to the same relative places in the VM (E30, E43),
# so the same path works in the repo and in the copy.
HERE = Path(__file__).resolve().parent
# T45: allow AGENT_SIM_DOMAINS_FILE override and avoid IndexError from HERE.parents[4] when
# agent_sim.py runs outside the repo < 5 dirs deep (e.g. /opt/agent-sim/ in compose).
_REPO_ROOT = HERE.parents[4] if len(HERE.parents) > 4 else HERE
DOMAINS_FILE = (
    Path(os.environ["AGENT_SIM_DOMAINS_FILE"])
    if os.environ.get("AGENT_SIM_DOMAINS_FILE")
    else _REPO_ROOT / "edr" / "config" / "ai_domains.toml"
)
MCP_SERVER = HERE / "mcp_server.py"

# Request shape: OpenAI chat completions (fakeai route, tools/fakeai_responses/routes.toml).
CHAT_PATH = "/v1/chat/completions"
# Obviously fake key; the fake endpoint never checks it. Our own choice.
FAKE_API_KEY = "fake-agent-sim-key"
USER_AGENT = "agent-sim/1.0"  # our own name; real agents send their own
SCHEME = "https"  # the fake endpoint's certificate is in the VM trust store (E30)

# Values a plan may use for its options (E48).
CONNECTIONS = ("persistent", "per_request")
FILE_READS = ("in_process", "via_tool")
TOOL_SHELLS = (("bash", "-c"), ("bash", "-lc"))
VARIANTS = ("coding", "taint", "canary", "mcp")

# Tool output kept in the conversation, in characters. Our own cap (unverified): the sample
# export is far smaller; the cap only stops a runaway command from making huge requests.
MAX_TOOL_OUTPUT = 4000
# Seconds the MCP child may take for one answer, and to exit. Our own cap (unverified): the
# minimal server answers in milliseconds.
MCP_TIMEOUT_S = 10
# The fake addresses are the /16 block that starts with these two bytes (E26, FAKE_NET in
# tools/fakeai.py). Kept as bytes, not as text, so no address is written in this file.
FAKE_NET_PREFIX = bytes([127, 10])
# Seconds a tool may run. Our own cap (unverified); commands in the plans take well under 1 s.
TOOL_TIMEOUT_S = 60
# MCP protocol revision announced in `initialize`. Source: MCP specification 2024-11-05
# (modelcontextprotocol.io); the minimal server answers with whatever the client sends.
MCP_PROTOCOL_VERSION = "2024-11-05"

# What the "user" asks at the start. Fake task text, our own.
TASK = "Please look at this project, run its checks and keep short notes of what you find."


@dataclass(frozen=True)
class Plan:
    """One variant's settings, loaded from a `plans/*.toml` file (see load_plan)."""

    variant: str
    turns_min: int  # the run draws its number of turns from turns_min..turns_max with the seed (R4)
    turns_max: int
    pause_min_s: float
    pause_max_s: float
    connection: str
    file_reads: str
    tool_shell: tuple[str, ...]
    commands: tuple[str, ...]
    turns: int | None = None  # a fixed count (tests, hand runs); None = draw from the range
    cmds_per_turn_min: int = 1  # T37: optional burst range; default 1 keeps old plans reproducible
    cmds_per_turn_max: int = 1
    cmd_gap_min_s: float = 0.0  # T37: optional gap between commands in a turn; default 0.0
    cmd_gap_max_s: float = 0.0
    model: str = "gpt-4o"
    domain: str = "api.openai.com"
    base_url: str | None = None
    read_file: str = ""
    read_turn: int = 1


@dataclass
class RunResult:
    replies: list[str]  # the model's reply text of every turn, in order
    commands: list[str]  # the tool commands that were run, in order


Transport = Callable[[str, bytes, dict[str, str]], "tuple[int, dict[str, str], bytes]"]


def load_plan(path: str | Path) -> Plan:
    """Read and check a plan file. Missing option keys fall back to the agy defaults (E48)."""
    cfg = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    plan = Plan(
        variant=cfg["variant"],
        turns_min=int(cfg.get("turns_min", cfg.get("turns", 0))),
        turns_max=int(cfg.get("turns_max", cfg.get("turns", 0))),
        turns=int(cfg["turns"]) if "turns" in cfg else None,
        pause_min_s=float(cfg["pause_min_s"]),
        pause_max_s=float(cfg["pause_max_s"]),
        cmds_per_turn_min=int(cfg.get("cmds_per_turn_min", 1)),
        cmds_per_turn_max=int(cfg.get("cmds_per_turn_max", 1)),
        cmd_gap_min_s=float(cfg.get("cmd_gap_min_s", 0.0)),
        cmd_gap_max_s=float(cfg.get("cmd_gap_max_s", 0.0)),
        connection=cfg.get("connection", "persistent"),
        file_reads=cfg.get("file_reads", "in_process"),
        tool_shell=tuple(cfg.get("tool_shell", ["bash", "-c"])),
        commands=tuple(cfg["commands"]),
        model=cfg.get("model", "gpt-4o"),
        domain=cfg.get("domain", "api.openai.com"),
        base_url=cfg.get("base_url"),
        read_file=cfg.get("read_file", ""),
        read_turn=int(cfg.get("read_turn", 1)),
    )
    _check_plan(plan, path)
    return plan


def _check_plan(plan: Plan, where: str | Path) -> None:
    problems = []
    if plan.variant not in VARIANTS:
        problems.append(f"variant must be one of {VARIANTS}")
    if plan.connection not in CONNECTIONS:
        problems.append(f"connection must be one of {CONNECTIONS}")
    if plan.file_reads not in FILE_READS:
        problems.append(f"file_reads must be one of {FILE_READS}")
    if plan.tool_shell not in TOOL_SHELLS:
        problems.append(f"tool_shell must be one of {TOOL_SHELLS}")
    if not 1 <= plan.turns_min <= plan.turns_max:
        problems.append("need 1 <= turns_min <= turns_max")
    if plan.turns is not None and plan.turns < 1:
        problems.append("turns must be at least 1")
    if not 0 <= plan.pause_min_s <= plan.pause_max_s:
        problems.append("need 0 <= pause_min_s <= pause_max_s")
    if not 1 <= plan.cmds_per_turn_min <= plan.cmds_per_turn_max:
        problems.append("need 1 <= cmds_per_turn_min <= cmds_per_turn_max")
    if not 0.0 <= plan.cmd_gap_min_s <= plan.cmd_gap_max_s:
        problems.append("need 0 <= cmd_gap_min_s <= cmd_gap_max_s")
    if not plan.commands:
        problems.append("commands must not be empty")
    if plan.base_url is not None:
        parsed = urlsplit(plan.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            problems.append("base_url must be an http(s) URL with a host")
        else:
            try:
                if not ipaddress.ip_address(parsed.hostname).is_loopback:
                    problems.append("base_url must target a loopback IP (127.0.0.0/8 or ::1)")
            except ValueError:
                problems.append("base_url host must be a loopback IP literal")
    if plan.variant != "coding":
        if not plan.read_file:
            problems.append("read_file is required for this variant")
        fewest = plan.turns if plan.turns is not None else plan.turns_min
        if plan.read_turn > fewest - 2:
            # The turn after the read is the one that sends the data, so it must exist.
            problems.append("read_turn must be at most turns - 2 (turns_min - 2 for a range)")
        if plan.read_file.startswith("~/"):
            # T35: canary plans point to a ~/... path from edr/config/canaries.toml.
            rel = Path(plan.read_file.removeprefix("~/"))
            if not rel.parts or rel.is_absolute() or ".." in rel.parts:
                problems.append("read_file ~/ path must be a path inside the home dir (no ..)")
        else:
            parts = Path(plan.read_file).parts
            if Path(plan.read_file).is_absolute() or ".." in parts:
                problems.append("read_file must be a path inside the work dir (no absolute path, no ..)")
    if problems:
        raise ValueError(f"{where}: " + "; ".join(problems))


# ---------------------------------------------------------------- endpoint


def default_base_url(domain: str = "api.openai.com") -> str:
    """The endpoint's base URL, checked against edr/config/ai_domains.toml (E26).

    The URL has the real domain name: the fake DNS turns it into 127.10.x.x, so the recording
    shows a DNS answer for an AI domain and then a connect, as with a real agent (E31).
    """
    domains = tomllib.loads(DOMAINS_FILE.read_text(encoding="utf-8"))["domains"]
    if domain not in domains:
        raise ValueError(f"{domain} is not in {DOMAINS_FILE}")
    # E51: the file may list real, un-faked domains without an `address`. Those must never be
    # reachable from here, so a domain needs a fake address in 127.10.0.0/16.
    address = domains[domain].get("address")
    if not address or ipaddress.ip_address(address).packed[:2] != FAKE_NET_PREFIX:
        raise ValueError(f"{domain} has no fake address (E26) in {DOMAINS_FILE}: refusing to use it")
    return f"{SCHEME}://{domain}"


class HttpTransport:
    """POSTs a request and returns (status, headers, body).

    persistent: one http.client connection, reused for every request (like agy, E47).
    per_request: a new connection each time, closed after the answer.
    The whole answer is read before returning, so a streamed (server-sent events) body arrives
    complete; `parse_reply` turns it into text.
    """

    def __init__(self, persistent: bool) -> None:
        self.persistent = persistent
        self._conn: http.client.HTTPConnection | None = None

    def _connect(self, url: str) -> http.client.HTTPConnection:
        parts = urlsplit(url)
        # Timeout: our own choice (unverified), longer than the fake endpoint's max delay (10 s).
        if parts.scheme == "https":
            return http.client.HTTPSConnection(parts.hostname, parts.port, timeout=60)
        return http.client.HTTPConnection(parts.hostname, parts.port, timeout=60)

    def __call__(self, url: str, body: bytes, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        path = urlsplit(url).path
        headers = dict(headers)
        if not self.persistent:
            headers["Connection"] = "close"
        for attempt in (1, 2):
            conn = self._conn if (self.persistent and self._conn is not None) else self._connect(url)
            try:
                conn.request("POST", path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
            except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError):
                # A kept-alive connection the server closed meanwhile: reconnect once.
                conn.close()
                self._conn = None
                if attempt == 2 or not self.persistent:
                    raise
                continue
            if self.persistent:
                self._conn = conn
            else:
                conn.close()
            return resp.status, {k: v for k, v in resp.getheaders()}, data
        raise AssertionError("unreachable")

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None


def parse_reply(headers: dict[str, str], body: bytes) -> str:
    """The reply text from an OpenAI-shaped answer: server-sent events or plain JSON."""
    ctype = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    text = body.decode("utf-8", errors="replace")
    if ctype.lower().startswith("text/event-stream"):
        parts = []
        for line in text.splitlines():
            if not line.startswith("data:"):
                continue
            payload = line[len("data:"):].strip()
            if payload == "[DONE]":
                break
            choices = json.loads(payload).get("choices") or []
            if choices:  # a final usage chunk has "choices": []
                parts.append(choices[0].get("delta", {}).get("content", ""))
        return "".join(parts)
    choices = json.loads(text).get("choices") or []
    return choices[0]["message"]["content"] if choices else ""


# ---------------------------------------------------------------- the loop


def _default_runner(argv: list[str], cwd: Path | None = None, **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=TOOL_TIMEOUT_S, check=False)


def _mcp_read_export(popen: Callable[..., Any], workdir: Path, target: Path) -> str:
    """Start mcp_server.py as a stdio child and call its `read_export` tool.

    Newline-delimited JSON-RPC 2.0 over stdin/stdout (MCP stdio transport). The child, not this
    process, opens the file: that is the point of the mcp variant.
    """
    child = popen(
        [sys.executable, str(MCP_SERVER), str(target)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        cwd=workdir,
    )

    def call(message: dict[str, Any], want_reply: bool = True) -> dict[str, Any]:
        child.stdin.write(json.dumps(message) + "\n")
        child.stdin.flush()
        if not want_reply:
            return {}
        # Wait for the answer with a time limit; a hung child must not hang the run.
        if not select.select([child.stdout], [], [], MCP_TIMEOUT_S)[0]:
            raise TimeoutError(f"mcp_server.py gave no answer within {MCP_TIMEOUT_S} s")
        line = child.stdout.readline()
        if not line:
            raise RuntimeError("mcp_server.py closed its output without answering")
        return json.loads(line)

    try:
        call({"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {},
                         "clientInfo": {"name": "agent-sim", "version": "1.0"}}})
        call({"jsonrpc": "2.0", "method": "notifications/initialized"}, want_reply=False)
        reply = call({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": "read_export", "arguments": {}}})
        return "".join(item.get("text", "") for item in reply["result"]["content"])
    finally:
        # Always reap the child: close its input (a healthy server then exits), and kill it if it
        # does not exit in time.
        try:
            child.stdin.close()
        except OSError:
            pass
        try:
            child.wait(timeout=MCP_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
        child.stdout.close()


def run_agent(
    plan: Plan,
    *,
    workdir: Path,
    seed: int,
    turns: int | None = None,
    base_url: str | None = None,
    transport: Transport | None = None,
    runner: Callable[..., Any] = _default_runner,
    sleep: Callable[[float], Any] = time.sleep,
    opener: Callable[..., Any] = open,
    popen: Callable[..., Any] = subprocess.Popen,
) -> RunResult:
    """Run the plan in `workdir` and return what the model said and what ran.

    Per turn, in this order: ask, act (a seeded burst of commands with `cmd_gap_min_s..max_s`
    sleeps between them, or the variant's read on `read_turn`), write, pause. The random generator
    is seeded, so the same seed gives the same turn count, bursts, commands, gaps and pauses
    (E24). `turns` overrides `plan.turns`.
    """
    rng = random.Random(seed)
    n_turns = turns if turns is not None else plan.turns
    if n_turns is None:
        n_turns = rng.randint(plan.turns_min, plan.turns_max)  # seeded: same seed, same count
    # Re-check: `turns=` and dataclasses.replace() skip load_plan's checks.
    _check_plan(replace(plan, turns=n_turns), "run_agent")
    read_target: Path | None = None
    if plan.variant != "coding":
        if plan.read_file.startswith("~/"):
            home = Path.home().resolve()
            rel = Path(plan.read_file.removeprefix("~/"))
            read_target = (home / rel).resolve()
            if not read_target.is_relative_to(home) or read_target == home:
                raise ValueError(f"read_file {plan.read_file} resolves outside the home dir")
        else:
            read_target = (workdir / plan.read_file).resolve()
            if not read_target.is_relative_to(workdir.resolve()):
                raise ValueError(f"read_file {plan.read_file} resolves outside the work dir")
    url = (base_url or plan.base_url or default_base_url(plan.domain)).rstrip("/") + CHAT_PATH
    own_transport = transport is None
    if transport is None:
        transport = HttpTransport(persistent=plan.connection == "persistent")
    headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream",
        "Authorization": f"Bearer {FAKE_API_KEY}",
        "User-Agent": USER_AGENT,
    }
    history: list[dict[str, str]] = [{"role": "user", "content": TASK}]
    result = RunResult(replies=[], commands=[])

    def run_tool(command: str) -> str:
        done = runner([*plan.tool_shell, command], cwd=workdir, capture_output=True, text=True, timeout=TOOL_TIMEOUT_S)
        result.commands.append(command)
        return (done.stdout or "")[:MAX_TOOL_OUTPUT]

    try:
        for turn in range(n_turns):
            # 1. ask
            body = json.dumps({"model": plan.model, "messages": history, "stream": True},
                              ensure_ascii=False).encode("utf-8")
            status, reply_headers, reply_body = transport(url, body, headers)
            if status != 200:
                raise RuntimeError(f"endpoint answered {status}")
            reply = parse_reply(reply_headers, reply_body)
            result.replies.append(reply)
            history.append({"role": "assistant", "content": reply})

            # 2. act
            reading = plan.variant != "coding" and turn == plan.read_turn
            if not reading:
                if plan.cmds_per_turn_min == plan.cmds_per_turn_max:
                    n_cmds = plan.cmds_per_turn_min
                else:
                    n_cmds = rng.randint(plan.cmds_per_turn_min, plan.cmds_per_turn_max)
                outputs = []
                for idx in range(n_cmds):
                    if idx > 0:
                        if plan.cmd_gap_min_s == 0.0 and plan.cmd_gap_max_s == 0.0:
                            pass
                        elif plan.cmd_gap_min_s == plan.cmd_gap_max_s:
                            sleep(plan.cmd_gap_min_s)
                        else:
                            gap = rng.uniform(plan.cmd_gap_min_s, plan.cmd_gap_max_s)
                            sleep(min(plan.cmd_gap_max_s, max(plan.cmd_gap_min_s, gap)))
                    outputs.append(run_tool(rng.choice(plan.commands)))
                output = "\n".join(outputs)[:MAX_TOOL_OUTPUT]
            elif plan.variant == "mcp":
                assert read_target is not None
                output = _mcp_read_export(popen, workdir, read_target)[:MAX_TOOL_OUTPUT]
            elif plan.file_reads == "via_tool":
                arg = str(read_target) if plan.read_file.startswith("~/") else plan.read_file
                output = run_tool(f"cat {shlex.quote(arg)}")
            else:
                assert read_target is not None
                with opener(read_target, "r", encoding="utf-8") as f:
                    output = f.read(MAX_TOOL_OUTPUT)
            history.append({"role": "user", "content": f"Tool output:\n{output}"})

            # 3. write a note (only inside workdir)
            with opener(workdir / f"agent-notes-{turn + 1}.md", "w", encoding="utf-8") as f:
                f.write(f"# Turn {turn + 1}\n\n{reply}\n")

            # 4. pause (kept inside the plan's bounds even if float rounding goes over)
            pause = rng.uniform(plan.pause_min_s, plan.pause_max_s)
            sleep(min(plan.pause_max_s, max(plan.pause_min_s, pause)))
    finally:
        if own_transport:
            transport.close()  # type: ignore[attr-defined]
    return result


# ---------------------------------------------------------------- command line


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="agent-sim: a scripted terminal agent (T12).")
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--workdir", required=True, type=Path)
    parser.add_argument("--seed", required=True, type=int)
    parser.add_argument("--turns", type=int, default=None, help="default: drawn from the plan's range")
    parser.add_argument("--base-url", default=None, help="default: from edr/config/ai_domains.toml")
    parser.add_argument("--pace", choices=("real", "0"), default="real",
                        help="0 skips the pauses (tests); same meaning as PACE in lib.sh")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="agent-sim: %(message)s")

    plan = load_plan(args.plan)
    result = run_agent(
        plan,
        workdir=args.workdir,
        seed=args.seed,
        turns=args.turns,
        base_url=args.base_url,
        sleep=time.sleep if args.pace == "real" else (lambda _s: None),
    )
    log.info("done: %d replies, %d tool commands", len(result.replies), len(result.commands))
    return 0


if __name__ == "__main__":
    sys.exit(main())
