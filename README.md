# Locard

[![tests](https://github.com/marioscodes/locard/actions/workflows/tests.yml/badge.svg)](https://github.com/marioscodes/locard/actions/workflows/tests.yml)

**A Linux sensor that spots autonomous AI agents (Claude Code, Codex, Copilot CLI, aider) by what their processes do, not by what they type.**

Locard is named after Edmond Locard, the forensic scientist whose exchange principle says that every contact leaves a trace. The sensor never reads prompts or file contents; it works only from the traces an agent leaves on the system: which programs it starts, which files it opens, where it connects. From those it tells you when an AI agent is working on its own, when sensitive data is heading to an AI service, and when something touches a decoy secret. It reads them from the kernel through eBPF ([Tracee](https://github.com/aquasecurity/tracee)), or without any privileges by polling `/proc`.

I designed and built Locard as the endpoint sensor of Sentinel, a shadow-AI detection and data-loss-prevention platform that my five-person team built at the Netcompany Hackathon Athens 2026. We placed **1st in the cybersecurity challenge and 3rd overall** out of more than 80 teams. The rest of the platform is in the [team's repository](https://github.com/Dit-Commit/panopticon).

![Terminal replay showing the agent process tree, detector evidence, and emitted events](edr/docs/tui-demo.gif)

## What it detects

| Event | When | How |
|---|---|---|
| `agent_detected` | An AI agent works on its own: it thinks, runs a command, thinks again | A robust CUSUM on the new processes in each 5-second window ([`agent_loop.toml`](edr/config/agent_loop.toml)) |
| `taint_flow` | A process tree reads a sensitive file and talks to an AI service | A tree-wide rule that ignores order: agents keep one HTTPS connection open, so "read, then connect" would miss them |
| `canary_touch` | Something opens a decoy file of planted fake secrets | Certain: nobody has a reason to open it |
| `local_model` | A local model file (GGUF, safetensors) is opened | File-name rules, confirmed by the file's magic bytes when the sensor can read it |

Nothing the sensor sends contains file contents, prompts or environment values. Sensitive files are reported by a label such as `customer export`, never by their path.

## How it works

<p align="center"><img src="docs/assets/diagrams/edr-pipeline.svg" alt="Three sources (Tracee eBPF, /proc polling, a recording) feed one replayable pipeline: process tree, enrollment (only trees with an AI signal are scored), detectors, fusion in bits. Findings become events on stdout or sent to a server; a canary or taint trigger can optionally freeze the agent." width="100%"></p>

- **One pipeline, three sources.** Tracee (eBPF), `/proc` polling and recorded traces all produce the same typed events. The pipeline runs on the events' own timestamps and reaches the outside world only through callbacks, so every detector can be tested and tuned by **replaying real recordings**.
- **A process tree that survives the kernel's quirks.** A process is identified by its PID *and* start time, because PIDs get reused. Its parent is recorded when it is spawned, because orphans get re-parented. Its name changes with every `execve` and says what is really running (`node:claude`, `python3:pytest`).
- **Enrollment keeps it cheap and quiet.** Only process trees that show an AI signal are scored: a connection to a known AI domain, or opening an AI tool's credentials or a model file. In `/proc` mode, the names of AI API keys in a process's environment also count (never their values; the Tracee setup does not record the environment by default).
- **Detectors you can explain in one sentence.** The agent loop (a robust z-score and CUSUM on bursts of new processes), taint (sensitive file → process tree → AI endpoint), canary files and model loads. An experimental lineage model (`−log₂ P(child | parent)`) ships switched off.
- **Evidence measured in bits.** Each finding adds bits to its tree's ledger, which decays with a 10-minute half-life; `agent_detected` fires at 10 bits ([`fusion.toml`](edr/config/fusion.toml)). The agent loop turns its CUSUM score into bits. The other weights are documented judgement calls, to be replaced by `log₂(TPR/FPR)` once there is real data to measure it on. Canaries and taint flows report on their own.
- **Optional freeze.** If freeze is turned on and the server's policy says `block`, a canary touch or taint flow stops the agent's processes with `SIGSTOP`. It is reversible and off by default.

The module map is in [`edr/docs/CODEMAP.md`](edr/docs/CODEMAP.md); every design decision and its reason is in [`edr/docs/DECISIONS.md`](edr/docs/DECISIONS.md) and [`edr/docs/RATIONALE.md`](edr/docs/RATIONALE.md).

## Try it

You need Linux and Python 3.11 or newer. The sensor itself uses only the standard library; the tests and the terminal UI have their own extras in [`edr/pyproject.toml`](edr/pyproject.toml).

**Replay a recorded Claude Code session** (no privileges, no Docker):

```bash
git clone https://github.com/marioscodes/locard && cd locard
python3 -m venv .venv && . .venv/bin/activate
pip install -e 'edr[test]'
python -m locard replay eval/edr/samples/claude-taint-sample.ndjson
```

```text
lineage model not found: running without the lineage detector
eval/edr/samples/claude-taint-sample.ndjson: events=97 enrolled_roots=1 findings=[taint=1] payloads=1 tree_health(entity_mismatches=0, late_events=0, midstream_orphans=0, reuses=0)
```

**Watch a scripted agent live** with Docker Compose, from the repository root. No container runs as root, privileged, in the host PID namespace or with added capabilities. Follow the sensor's output in a second terminal:

```bash
docker compose -f edr/compose.yaml up --build
docker compose -f edr/compose.yaml logs -f edr
```

`agent-sim` plants decoys and runs scripted agent scenarios against fake AI services, and the sensor watches it by polling its `/proc`. The demo runs with `--dry-run`: each detection is printed as one JSON line, and nothing is ever frozen. Without `--dry-run`, the sensor sends its events to a server that speaks the wire schemas in [`edr/schema/`](edr/schema/). Kernel-level monitoring with Tracee is opt-in (`--profile ebpf`); it needs four capabilities, each explained in [`edr/README.md`](edr/README.md).

**Run the tests** with `cd edr && python -m pytest -q`. Tests that need raw recordings or the VM skip themselves when those aren't there.

## Results

I evaluated it on **held-out recordings, scored once**: the configuration was frozen and the rule for which configuration ships was written down before scoring. Recordings were split by whole session into fit, tune and report sets. The figures below are for the shipped configuration; "combined" counts runs with any of `agent_detected`, `taint_flow` or `canary_touch`. Wilson 95% intervals for the agent runs are in [`edr/README.md`](edr/README.md#results-held-out-scored-once-see-the-e159-exposure-note-below).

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
- **Scripts that call an AI in a fixed loop raised alarms in 17/24 runs.** The sensor sees the ask → act → ask rhythm and cannot tell who chose the commands.
- **`/proc` mode** can miss anything that happens between two polls, and inotify doesn't say which process read a file, so those reads are attributed to the container as a whole.

[`edr/README.md`](edr/README.md) also documents a mistake in the evaluation (the test suite replayed 64 held-out recordings before scoring; no pre-registered choice depended on them) and a research follow-up on **vendor-blind detection**: finding agents from behaviour alone, without a list of AI domains.

## How this was built

I built the sensor in one week as the team's EDR owner. I worked as **architect and reviewer**, with AI coding agents as implementers, in a deliberately test-driven loop ([`edr/AGENTS.md`](edr/AGENTS.md)):

1. **Card.** Every change starts as a task card: the goal, the files it may touch, the decisions it relies on, and a **test list** with one line per behaviour.
2. **Approval.** I approved every test list for the core (statistics, detectors, fusion, taint, evaluation method) before any code existed.
3. **Tests first.** One agent writes exactly those tests and shows that they fail.
4. **Code.** A *different* agent makes them pass without touching the tests. If a test looks wrong, it stops and asks.
5. **Review.** A model other than the implementer reviews the diff. I read both, then merge.

Every design choice is recorded with its reason in [`edr/docs/DECISIONS.md`](edr/docs/DECISIONS.md), and every tuned constant in `edr/config/*.toml` says where it came from. The evaluation configs were frozen by hash in [`eval/edr/freeze-wed18/`](eval/edr/freeze-wed18/) before the held-out data was scored.

In December 2026 I ran an AI-assisted audit of the code in 13 parts, with every high-severity finding checked again by a second model. It confirmed 5 high- and 24 medium-severity issues. I'm fixing them now; the open ones are listed in [`edr/docs/BACKLOG.md`](edr/docs/BACKLOG.md).

## Repository layout

```
edr/                 the sensor (Python package locard/, config/, tests/, tools/, Docker demo)
  docs/              decisions, rationale, code map, measured eBPF capability spike, backlog
  schema/            the sensor's own wire schemas and example payloads
eval/edr/            labelled scenarios, small sample recordings, frozen evaluation configs
dev/vm/              a QEMU/KVM VM with Tracee for recording real agents
dev/record/          a kit for recording a real desktop session
```

## Status and future work

The hackathon is over, and Locard is now a portfolio project I keep developing. The terminal UI in the GIF above replays a recording and shows the process tree, the evidence and the events as they happen; [`edr/README.md`](edr/README.md#watch-a-replay-in-the-terminal) shows how to run it (`python -m locard tui`).

Next come the audit fixes, then a third round of the vendor-blind research. Known limits and ideas are in [`edr/docs/BACKLOG.md`](edr/docs/BACKLOG.md).

## Credits and license

Sentinel was a five-person team effort: my teammates built its server, dashboard, browser extension and desktop agent. The sensor, its evaluation and this repository are my own work, and the sensor now has its own wire schemas in [`edr/schema/`](edr/schema/).

© 2026 Marios Fragakis. All rights reserved. The code is published for reading; please get in touch if you'd like to use it.
