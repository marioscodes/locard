# Sentinel EDR

<!-- TODO(owner): confirm GitHub owner/repo name for the badge. -->
[![tests](https://github.com/MariosCodes/sentinel-edr/actions/workflows/tests.yml/badge.svg)](https://github.com/MariosCodes/sentinel-edr/actions/workflows/tests.yml)

**A Linux sensor that spots autonomous AI agents (Claude Code, Codex, Copilot CLI, aider) by what their processes do, not by what they type.**

It watches process starts, file opens, network connections and DNS answers, from the kernel through eBPF ([Tracee](https://github.com/aquasecurity/tracee)) or without any privileges by polling `/proc`. It tells you when an AI agent is working on its own, when sensitive data flows towards an AI service, and when something touches a decoy secret.

🏆 **1st place in the cybersecurity challenge and 3rd overall** (80+ teams) at the Netcompany Hackathon Athens 2026, as the endpoint sensor of *Sentinel*, a five-person team's shadow-AI detection and data-loss-prevention platform. This repository is the Linux sensor, which I designed and built; the rest of the platform (server, dashboard, browser extension, desktop agent) lives in the team's repository. <!-- TODO(owner): link to the team project / landing page if public: https://dit-commit.github.io/sentinel/ -->

<!-- TODO: TUI GIF here once T1 lands. -->

## What it detects

| Event | When | How |
|---|---|---|
| `agent_detected` | An AI agent works on its own: think, run a command, think again | Robust CUSUM on new processes per 5 s window, inside a process tree that talks to an AI service; evidence summed in bits |
| `taint_flow` | A process tree reads a sensitive file and holds a connection to an AI service | Tree-wide, order-free rule (agents reuse one HTTPS connection, so "read, then connect" is too strict) |
| `canary_touch` | A decoy file (planted fake secrets) is opened | Certain: nobody has a reason to open it |
| `local_model` | A local model file (GGUF, safetensors) is loaded | Inventory, recognised by magic bytes |

No file contents, prompts or environment values leave the machine: sensitive files are reported by label (`customer_export`), not by path.

## How it works

<p align="center"><img src="docs/assets/diagrams/edr-pipeline.svg" alt="EDR pipeline: Tracee, /proc polling or a recording feed events through the reader into a pure pipeline (process tree, DNS names, enrollment, canaries, detectors, fusion in bits), which turns findings into events" width="100%"></p>
<!-- TODO: the SVG still says "Panopticon server :3000"; update it to the standalone output. -->

- **One pure pipeline, three sources.** Tracee (eBPF), `/proc` polling and recorded traces all become the same typed events. Everything after the reader is pure (no I/O, no clock), so every detector is tested and tuned by **replaying real recordings**.
- **A process tree that survives the kernel's quirks.** Processes are keyed by *(PID, start time)*, never PID alone (PIDs get reused); the parent is recorded at spawn (orphans get re-parented); identity is per `execve` and names what actually runs (`node:claude`, `python3:pytest`).
- **Enrollment keeps it cheap and quiet.** Only process trees with an AI signal are scored: a connection to an AI domain, an AI API key *name* in the environment, AI tool credentials opened, or a model file loaded.
- **Detectors, each explainable in one sentence.** Agent loop (robust z-score + CUSUM on process bursts), taint-lite (sensitive file → tree → AI endpoint), canary files, model loads; an experimental lineage model (`−log₂ P(child | parent)`) ships off.
- **Fusion in bits.** Each finding adds evidence in bits to its tree's ledger, which decays with a 10-minute half-life; `agent_detected` fires at 10 bits. The agent loop converts its CUSUM score to bits; the other weights are documented judgement calls, to be replaced by `log₂(TPR/FPR)` measured on real data. Canaries and taint flows report on their own.
- **Optional freeze.** On a certain trigger, the sensor can `SIGSTOP` the agent's own process chain (reversible, off by default).

Module map: [`edr/docs/CODEMAP.md`](edr/docs/CODEMAP.md). Every design decision with its reason: [`edr/docs/DECISIONS.md`](edr/docs/DECISIONS.md) and [`edr/docs/RATIONALE.md`](edr/docs/RATIONALE.md).

## Try it

Requires Linux and Python 3.11+. The sensor itself uses only the standard library.

**Replay a recorded Claude Code session** (no privileges, no Docker):

```bash
git clone https://github.com/MariosCodes/sentinel-edr && cd sentinel-edr   # TODO(owner): URL
python3 -m venv .venv && . .venv/bin/activate
pip install -e 'edr[test]'
python -m sentinel_edr replay eval/edr/samples/claude-taint-sample.ndjson
# → events=97 enrolled_roots=1 findings=[taint=1] payloads=1 ...
```

**Watch a scripted agent live** (Docker, no extra privileges: no root, no `privileged`, no `pid: host`, no added capabilities):

```bash
docker compose -f edr/compose.yaml up --build     # TODO: verify on a fresh clone
docker compose -f edr/compose.yaml logs -f edr    # one JSON line per event
```

`agent-sim` plants decoys and runs scripted agent scenarios against fake AI services; the sensor shares its PID namespace and polls its `/proc`. Kernel-level mode with Tracee is opt-in (`--profile ebpf`, four capabilities, each explained in [`edr/README.md`](edr/README.md)).

**Run the tests:** `cd edr && python -m pytest -q` (874 tests; tests that need raw recordings or the VM skip themselves).

## Results

Evaluated on **held-out recordings, scored once**, with the configuration frozen and the ship rule pre-registered before scoring. Sessions were split as whole sessions (fit / tune / report). Counts are runs, with Wilson 95% intervals in [`edr/README.md`](edr/README.md#results-held-out-scored-once-see-the-e159-exposure-note-below).

| | Detected |
|---|---|
| Codex agent runs | 28 / 30 |
| Claude Haiku agent runs | 30 / 30 (any finding; 24 / 30 by `agent_detected` alone) |
| Codex told to evade detection (8 runs with a stealth instruction, 10 more also given the sensor's README) | 18 / 18 (small adversarial set, not a rate) |
| False alarms, ~15 host-hours of developer desktops (scripted, real VS Code, a real Ubuntu desktop) | 0 |

**Where it fails**, measured the same way:

- **aider with a local model: 0 / 10.** The model was loaded by a system service outside the agent's process tree, so the tree never enrolled.
- **Scripts that call an AI in a fixed loop alarm** (17 / 24 runs): the sensor sees the ask → act → ask rhythm and cannot tell who chose the commands.
- `/proc` mode misses anything shorter than the polling gap, and attributes file reads to the container, not the process.

A disclosed evaluation mistake (64 held-out recordings were replayed by the test suite before scoring; no pre-registered choice depended on them) and a research follow-up on **vendor-blind detection** (behaviour only, no list of AI domains) are documented in [`edr/README.md`](edr/README.md).

## How this was built

I built this in one week as the team's EDR owner, working as **architect and reviewer** with AI coding agents as implementers, in a deliberately test-driven loop ([`edr/AGENTS.md`](edr/AGENTS.md)):

1. **Card.** Every change starts as a task card: goal, files it may touch, the decisions it relies on, and a **test list**, one line per behaviour.
2. **Approval.** I approved every test list for the core (statistics, detectors, fusion, taint, evaluation method) before any code existed.
3. **Tests first.** One agent writes exactly the approved tests and shows that they fail.
4. **Code.** A *different* agent makes them pass and may not edit the tests; if a test looks wrong, it stops and asks.
5. **Review.** A model other than the implementer reviews the diff; I read both and merge.

Every design choice is a numbered, dated decision with its reason (over 170 of them, [`DECISIONS.md`](edr/docs/DECISIONS.md)), every tuned constant in `edr/config/*.toml` carries its source, and the evaluation was pre-registered and frozen by hash ([`eval/edr/freeze-wed18/`](eval/edr/freeze-wed18/)) before the held-out data was scored. After the hackathon, independent audits by two other models found real bugs; their findings and the fixes are tracked in [`edr/docs/BACKLOG.md`](edr/docs/BACKLOG.md). <!-- TODO: update once the audit fixes land -->

## Repository layout

```
edr/                 the sensor (Python package sentinel_edr/, config/, tests/, tools/, Docker demo)
  docs/              decisions, rationale, code map, measured eBPF capability spike, backlog
eval/edr/            labelled scenarios, small sample recordings, frozen evaluation configs
dev/vm/              a QEMU/KVM VM with Tracee for recording real agents
dev/record/          a kit for recording a real desktop session
contract/            the JSON Schemas the sensor's events follow (shared with the team's server)
```

## Status and future work

The hackathon is over; this is a portfolio project that I may keep developing. Known limits and ideas: [`edr/docs/BACKLOG.md`](edr/docs/BACKLOG.md). Next: a terminal UI that shows the process tree, the evidence bits and the CUSUM score live.

## Credits and license

Sentinel was built by a five-person team; the event contract in `contract/` was designed together with my teammates, who built the server, dashboard, browser extension and desktop agent. The EDR sensor, its evaluation and this repository are my work.

© 2026 <!-- TODO(owner): full name -->. All rights reserved. The code is published for reading; please get in touch if you'd like to use it.
