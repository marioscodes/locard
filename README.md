# Sentinel EDR

[![tests](https://github.com/MariosCodes/sentinel-edr/actions/workflows/tests.yml/badge.svg)](https://github.com/MariosCodes/sentinel-edr/actions/workflows/tests.yml)

**A Linux sensor that spots autonomous AI agents (Claude Code, Codex, Copilot CLI, aider) by what their processes do, not by what they type.**

It watches process starts, file opens, network connections and DNS answers, from the kernel through eBPF ([Tracee](https://github.com/aquasecurity/tracee)) or without any privileges by polling `/proc`. It tells you when an AI agent is working on its own, when sensitive data flows towards an AI service, and when something touches a decoy secret.

🏆 **1st place in the cybersecurity challenge and 3rd overall** (80+ teams) at the Netcompany Hackathon Athens 2026, as the endpoint sensor of *Sentinel*, a five-person team's shadow-AI detection and data-loss-prevention platform. I designed and built the Linux sensor in this repository. The rest of the platform (server, dashboard, browser extension, desktop agent) lives in the team's repository.

![Terminal replay showing the agent process tree, detector evidence, and emitted events](edr/docs/tui-demo.gif)

## What it detects

| Event | When | How |
|---|---|---|
| `agent_detected` | An AI agent works on its own: think, run a command, think again | Robust CUSUM on new processes in an enrolled tree, using the 5 s window in [`agent_loop.toml`](edr/config/agent_loop.toml) |
| `taint_flow` | A process tree reads a sensitive file and holds a connection to an AI service | Tree-wide, order-free rule (agents reuse one HTTPS connection, so "read, then connect" is too strict) |
| `canary_touch` | A decoy file (planted fake secrets) is opened | Certain: nobody has a reason to open it |
| `local_model` | A local model file (GGUF, safetensors) is opened | Path rules, with a magic-byte check when the live sensor can read the file |

The sensor sends no file contents, prompts or environment values. It reports sensitive files by label, such as `customer export`.

## How it works

<p align="center"><img src="docs/assets/diagrams/edr-pipeline.svg" alt="Tracee, /proc polling or a recording feeds events into the detection pipeline. Findings become events printed to stdout in dry-run mode or sent to a compatible server." width="100%"></p>

- **One detection pipeline, three sources.** Tracee (eBPF), `/proc` polling and recorded traces all produce the same typed events. The pipeline uses event timestamps and takes file reads and responses as callbacks. That lets us test and tune detectors by **replaying real recordings**.
- **A process tree that survives the kernel's quirks.** Processes are keyed by *(PID, start time)*, never PID alone (PIDs get reused); the parent is recorded at spawn (orphans get re-parented); identity is per `execve` and names what actually runs (`node:claude`, `python3:pytest`).
- **Enrollment keeps it cheap and quiet.** Trees are scored when they show an AI signal, such as a process connecting to a known AI domain or opening an AI tool's credentials file or a model file. `/proc` mode can also match configured AI API key names in the process environment. The sensor's Tracee setup skips environment capture.
- **Detectors, each explainable in one sentence.** Agent loop (robust z-score + CUSUM on process bursts), taint-lite (sensitive file → tree → AI endpoint), canary files, model loads; an experimental lineage model (`−log₂ P(child | parent)`) ships off.
- **Fusion in bits.** Findings add evidence to the tree's ledger. The settings in [`fusion.toml`](edr/config/fusion.toml) give the ledger a 10-minute half-life and set the `agent_detected` threshold to 10 bits. The agent loop converts its CUSUM score to bits. The other weights are documented judgement calls, to be replaced by `log₂(TPR/FPR)` measured on real data. Canaries and taint flows report on their own.
- **Optional freeze.** With freeze enabled and a server policy in `block` mode, a canary touch or taint flow in an enrolled tree can stop the agent's processes with `SIGSTOP`. The freeze is reversible and off by default.

Module map: [`edr/docs/CODEMAP.md`](edr/docs/CODEMAP.md). Every design decision with its reason: [`edr/docs/DECISIONS.md`](edr/docs/DECISIONS.md) and [`edr/docs/RATIONALE.md`](edr/docs/RATIONALE.md).

## Try it

The sensor runs on Linux with Python 3.11 or newer and uses only the standard library. See [`edr/pyproject.toml`](edr/pyproject.toml) for the package requirements.

**Replay a recorded Claude Code session** (no privileges, no Docker). Run the setup and replay from the repository root after cloning.

```bash
git clone https://github.com/MariosCodes/sentinel-edr && cd sentinel-edr
python3 -m venv .venv && . .venv/bin/activate
pip install -e 'edr[test]'
python -m sentinel_edr replay eval/edr/samples/claude-taint-sample.ndjson
```

```text
lineage model not found: running without the lineage detector
eval/edr/samples/claude-taint-sample.ndjson: events=97 enrolled_roots=1 findings=[taint=1] payloads=1 tree_health(entity_mismatches=0, late_events=0, midstream_orphans=0, reuses=0)
```

**Watch a scripted agent live.** Run the standalone Compose stack from the repository root. The containers run as non-root users, without privileged mode, the host PID namespace or added capabilities. Follow the sensor's logs in a second terminal.

```bash
docker compose -f edr/compose.yaml up --build
docker compose -f edr/compose.yaml logs -f edr
```

`agent-sim` plants decoys and runs scripted agent scenarios against fake AI services. The sensor shares its PID namespace and polls its `/proc`. In `--dry-run`, it prints one JSON line per detection to stdout and stays in monitor mode, so the demo cannot freeze processes. Outside dry-run mode, it sends events to a server that supports the wire schemas in [`edr/schema/`](edr/schema/). Kernel-level mode with Tracee is opt-in (`--profile ebpf`, four capabilities explained in [`edr/README.md`](edr/README.md)).

**Run the tests** from the repository root with `cd edr && python -m pytest -q`. Tests that need raw recordings or the VM skip when those are unavailable.

## Results

Evaluated on **held-out recordings, scored once**, with the configuration frozen and the ship rule pre-registered before scoring. We split whole sessions into fit, tune and report sets. The figures below use the shipped configuration. Combined counts runs with any of `agent_detected`, `taint_flow` or `canary_touch`. See the Wilson 95% intervals for the held-out agent runs in [`edr/README.md`](edr/README.md#results-held-out-scored-once-see-the-e159-exposure-note-below).

| | Detected |
|---|---|
| Codex agent runs | 28/30 |
| Claude Haiku agent runs | 30/30 combined, 24/30 by `agent_detected` alone |
| Codex told to evade detection | 8/8 with a stealth instruction, 10/10 when also given the sensor's README (small adversarial set) |
| False alarms on the scripted developer desktop (1.9 host-hours) | 0 |
| False alarms in real VS Code (5.4 host-hours) | 0 |
| False alarms on the private Ubuntu desktop (7.7 host-hours) | 0 |

**Where it fails**, measured the same way:

- **aider with a local model: 0/10.** The model was loaded by a system service outside the agent's process tree, so the tree never enrolled.
- **Scripts that call an AI in a fixed loop alarmed in 17/24 runs.** The sensor sees the ask → act → ask rhythm and cannot tell who chose the commands.
- `/proc` mode can miss short-lived activity between polls. File reads seen through inotify lack a reader PID, so their attribution is container-level.

A disclosed evaluation mistake (64 held-out recordings were replayed by the test suite before scoring; no pre-registered choice depended on them) and a research follow-up on **vendor-blind detection** (behaviour only, no list of AI domains) are documented in [`edr/README.md`](edr/README.md).

## How this was built

I built this in one week as the team's EDR owner, working as **architect and reviewer** with AI coding agents as implementers, in a deliberately test-driven loop ([`edr/AGENTS.md`](edr/AGENTS.md)):

1. **Card.** Every change starts as a task card: goal, files it may touch, the decisions it relies on, and a **test list**, one line per behaviour.
2. **Approval.** I approved every test list for the core (statistics, detectors, fusion, taint, evaluation method) before any code existed.
3. **Tests first.** One agent writes exactly the approved tests and shows that they fail.
4. **Code.** A *different* agent makes them pass and may not edit the tests; if a test looks wrong, it stops and asks.
5. **Review.** A model other than the implementer reviews the diff; I read both and merge.

Design choices and their reasons are in [`edr/docs/DECISIONS.md`](edr/docs/DECISIONS.md). The tuned constants in `edr/config/*.toml` carry their sources. The evaluation was pre-registered, and its configs were frozen by hash in [`eval/edr/freeze-wed18/`](eval/edr/freeze-wed18/) before scoring the held-out data.

An AI-assisted audit in December 2026 covered 13 parts, with every high-severity finding re-checked by a second model. It confirmed 5 high-severity and 24 medium-severity findings. Fixes are in progress. The open findings are listed in [`edr/docs/BACKLOG.md`](edr/docs/BACKLOG.md).

## Repository layout

```
edr/                 the sensor (Python package sentinel_edr/, config/, tests/, tools/, Docker demo)
  docs/              decisions, rationale, code map, measured eBPF capability spike, backlog
  schema/            the sensor's own wire schemas and example payloads
eval/edr/            labelled scenarios, small sample recordings, frozen evaluation configs
dev/vm/              a QEMU/KVM VM with Tracee for recording real agents
dev/record/          a kit for recording a real desktop session
```

## Status and future work

The hackathon is over. This is a portfolio project that I may keep developing. The terminal UI shows the process tree, detector evidence and emitted events during replay. See [`edr/README.md`](edr/README.md#watch-a-replay-in-the-terminal) for how to run `python -m sentinel_edr tui` with a recording.

Next up are the audit fixes, then round 3 of behavioural (vendor-blind) enrollment research. Known limits and ideas are in [`edr/docs/BACKLOG.md`](edr/docs/BACKLOG.md).

## Credits and license

Sentinel was built by a five-person team. My teammates built the server, dashboard, browser extension and desktop agent. The sensor now defines its own wire schemas in [`edr/schema/`](edr/schema/). The EDR sensor, its evaluation and this repository are my work.

© 2026 Marios Fragakis. All rights reserved. The code is published for reading. Please get in touch if you'd like to use it.
