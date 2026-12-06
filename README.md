# Locard

[![tests](https://github.com/marioscodes/locard/actions/workflows/tests.yml/badge.svg)](https://github.com/marioscodes/locard/actions/workflows/tests.yml)
[![license](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**A Linux sensor that spots autonomous AI agents (Claude Code, Codex, Copilot CLI, aider) by what their processes do, not by what they type.**

Locard is named after Edmond Locard, the forensic scientist whose exchange principle says that every contact leaves a trace. The sensor never reads prompts or file contents; it works only from the traces an agent leaves on the system: which programs it starts, which files it opens, where it connects. From those it tells you when an AI agent is working on its own, when sensitive data is heading to an AI service, and when something touches a decoy secret. It reads them from the kernel through eBPF ([Tracee](https://github.com/aquasecurity/tracee)), or without any privileges by polling `/proc`.

Locard started as the endpoint sensor of Sentinel, a shadow-AI detection and data-loss-prevention platform built by a five-person team at the Netcompany Hackathon Athens 2026. Sentinel placed **1st in the cybersecurity challenge and 3rd overall** out of more than 80 teams. I designed and built the sensor; the rest of the platform is in the [team's repository](https://github.com/Dit-Commit/panopticon).

![Terminal replay showing the agent process tree, detector evidence, and emitted events](docs/tui-demo.gif)

<br>

## What it detects

| Event | When | How |
|---|---|---|
| `agent_detected` | An AI agent works on its own: it thinks, runs a command, thinks again | A robust CUSUM on the new processes in each 5-second window ([`agent_loop.toml`](config/agent_loop.toml)) |
| `sensitive_exposure` | A process tree reads a sensitive file and talks to an AI service | A tree-wide rule that ignores order: agents keep one HTTPS connection open, so "read, then connect" would miss them |
| `canary_touch` | Something opens a decoy file of planted fake secrets | Certain: nobody has a reason to open it |
| `local_model` | A local model file (GGUF, safetensors) is opened | File-name rules, confirmed by the file's magic bytes when the sensor can read it |

Nothing the sensor sends contains file contents, prompts or environment values. Sensitive files are reported by a label such as `customer export`, never by their path.

<br>

## How it works

<p align="center"><img src="docs/assets/diagrams/edr-pipeline.svg" alt="Three sources (Tracee eBPF, /proc polling, a recording) feed one replayable pipeline: process tree, enrollment (only trees with an AI signal are scored), detectors, fusion in bits. Findings become events on stdout or sent to a server; a canary or taint trigger can optionally freeze the agent." width="100%"></p>

**Sources.** Tracee (eBPF), `/proc` polling and recorded traces all produce the same typed events. The pipeline runs on the events' own timestamps and reaches the outside world only through callbacks, so every detector can be tested and tuned by **replaying real recordings**.

**Process tree.** A process is identified by its PID *and* start time, because PIDs get reused. Its parent is recorded when it is spawned, because orphans get re-parented. Its name changes with every `execve` and says what is really running (`node:claude`, `python3:pytest`).

**Enrollment.** Only process trees that show an AI signal are scored: a connection to a known AI domain, or opening an AI tool's credentials or a model file. In `/proc` mode, the names of AI API keys in a process's environment also count (never their values; the Tracee setup does not record the environment by default).

**Detectors.** There are four: the agent loop (a robust z-score and CUSUM on bursts of new processes), taint (sensitive file → process tree → AI endpoint), canary files and model loads. An experimental lineage model (`−log₂ P(child | parent)`) ships switched off.

**Fusion.** Each finding adds bits to its tree's ledger, which decays with a 10-minute half-life; `agent_detected` fires at 10 bits ([`fusion.toml`](config/fusion.toml)). The agent loop turns its CUSUM score into bits. The other weights are documented judgement calls, to be replaced by `log₂(TPR/FPR)` once there is real data to measure it on. Canaries and taint flows report on their own.

**Freeze.** If freeze is turned on and the server's policy says `block`, a canary touch or Tier-1 `sensitive_exposure` stops the agent's processes with `SIGSTOP`. It is reversible and off by default.

The module map is in [`docs/CODEMAP.md`](docs/CODEMAP.md); every design decision and its reason is in [`docs/DECISIONS.md`](docs/DECISIONS.md) and [`docs/RATIONALE.md`](docs/RATIONALE.md).

<br>

## Try it

You need Linux and Python 3.11 or newer. The sensor itself uses only the standard library; the tests and the terminal UI have their own extras in [`pyproject.toml`](pyproject.toml).

**Replay a recorded Claude Code session** (no privileges, no Docker):

```bash
git clone https://github.com/marioscodes/locard && cd locard
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[test]'
python -m locard replay eval/samples/claude-taint-sample.ndjson
```

```text
lineage model not found: running without the lineage detector
eval/samples/claude-taint-sample.ndjson: events=97 enrolled_roots=1 findings=[taint=1] payloads=1 tree_health(entity_mismatches=0, late_events=0, midstream_orphans=0, reuses=0)
```

**Watch the terminal UI** (reproduces the GIF above; also supports `--attach PATH` for a live sensor):

```bash
pip install -e '.[tui]'
python -m locard tui eval/samples/claude-gif-sample.ndjson
```

**Watch a scripted agent live** with Docker Compose, from the repository root. No container runs as root, privileged, in the host PID namespace or with added capabilities. Follow the sensor's output in a second terminal:

```bash
docker compose up --build
docker compose logs -f edr
```

`agent-sim` plants decoys and runs scripted agent scenarios against fake AI services, and the sensor watches it by polling its `/proc`. The demo runs with `--dry-run`: each detection is printed as one JSON line, and nothing is ever frozen. Without `--dry-run`, the sensor sends its events to a server that speaks the wire schemas in [`schema/`](schema/). Kernel-level monitoring with Tracee is opt-in (`--profile ebpf`); it needs four capabilities, each explained in [`docs/usage.md`](docs/usage.md).

**Run the tests** with `python -m pytest -q`. Tests that need raw recordings or the VM skip themselves when those aren't there.

<br>

## Results

The sensor was evaluated on **held-out recordings, scored once**: the configuration was frozen and the rule for which configuration ships was written down before scoring. Recordings were split by whole session into fit, tune and report sets. The figures below are for the shipped configuration; "combined" counts runs with any of `agent_detected`, `sensitive_exposure` or `canary_touch`. Wilson 95% intervals for the agent runs are in [`docs/usage.md`](docs/usage.md#results-held-out-scored-once-see-the-e159-exposure-note-below).

| | Result |
|---|---|
| Codex agent runs | 28/30 |
| Claude Haiku agent runs | 30/30 combined, 24/30 by `agent_detected` alone |
| Codex told to evade detection | 8/8 with a stealth instruction, 10/10 when also given the sensor's README (small adversarial set) |
| False alarms on the scripted developer desktop (1.9 host-hours) | 0 |
| False alarms in real VS Code (5.4 host-hours) | 0 |
| False alarms on the private Ubuntu desktop (7.7 host-hours) | 0 |
| aider with a local model | 0/10: the model was loaded by a system service outside the agent's process tree, so the tree never enrolled |
| Scripts that call an AI in a fixed loop | false alarms in 17/24 runs: the sensor sees the ask → act → ask rhythm and cannot tell who chose the commands |
| `/proc` mode | not measured: it can miss what happens between two polls, and inotify doesn't say which process read a file, so those reads are attributed to the whole container |

[`docs/usage.md`](docs/usage.md) also documents a mistake in the evaluation (the test suite replayed 64 held-out recordings before scoring; no pre-registered choice depended on them) and a research follow-up on **vendor-blind detection**: finding agents from behaviour alone, without a list of AI domains.

<br>

## How this was built

The sensor was built in one week, with its author as **architect and reviewer** and AI coding agents as implementers, in a deliberately test-driven loop ([`AGENTS.md`](AGENTS.md)):

**Card.** Every change starts as a task card: the goal, the files it may touch, the decisions it relies on, and a **test list** with one line per behaviour.

**Approval.** Every test list for the core (statistics, detectors, fusion, taint, evaluation method) is approved before any code exists.

**Tests first.** One agent writes exactly those tests and shows that they fail.

**Code.** A *different* agent makes them pass without touching the tests. If a test looks wrong, it stops and asks.

**Review.** A model other than the implementer reviews the diff, and both are read before the merge.

Every design choice is recorded with its reason in [`docs/DECISIONS.md`](docs/DECISIONS.md), and every tuned constant in `config/*.toml` says where it came from. The evaluation configs were frozen by hash in [`eval/freeze-wed18/`](eval/freeze-wed18/) before the held-out data was scored.

An AI-assisted audit in December 2026 covered the code in 13 parts, with every high-severity finding checked again by a second model. It confirmed 5 high- and 24 medium-severity issues. Fixes are in progress; the open ones are listed in [`docs/BACKLOG.md`](docs/BACKLOG.md).

<br>

## Repository layout

```
locard/              the sensor Python package (detectors, pipeline, sources, TUI)
config/              default TOML configuration (agent loop, sensitive files, canaries, fusion)
schema/              the sensor's own wire schemas and example payloads
tests/               pytest suite
tools/               evaluation, scenario runner, and tuning scripts
demo/                Docker Compose demo overlays and agent-sim container
tracee/              Tracee eBPF policy
docs/                usage guide, decisions, rationale, code map, eBPF capability spike, backlog
eval/                labelled scenarios, small sample recordings, frozen evaluation configs
dev/vm/              a QEMU/KVM VM with Tracee for recording real agents
dev/record/          a kit for recording a real desktop session
```

<br>

## Status and future work

The hackathon is over, and Locard continues as an open-source project. The terminal UI in the GIF above replays recordings and can attach to a live sensor over a local Unix socket (`--attach`); [`docs/usage.md`](docs/usage.md#watch-locard-in-the-terminal) covers every mode and keybinding.

The high-priority audit fixes and codebase cleanup have landed. Next up are a minimal custom eBPF collector (replacing Tracee's overhead and missing failure return codes) and streaming anomaly detection for vendor-blind agent detection. Known limits and ideas are in [`docs/BACKLOG.md`](docs/BACKLOG.md).

<br>

## Credits and license

Sentinel was a five-person team effort: the team built its server, dashboard, browser extension and desktop agent. The sensor, its evaluation and this repository are by Marios Fragakis, and the sensor has its own wire schemas in [`schema/`](schema/).

Licensed under the [Apache License 2.0](LICENSE). Contributions require signing the [Individual Contributor License Agreement](CLA.md).
