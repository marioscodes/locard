<div align="center">

# Locard

**A Linux sensor that detects autonomous AI agents by process behaviour, not prompts.**

[![tests](https://github.com/marioscodes/locard/actions/workflows/tests.yml/badge.svg)](https://github.com/marioscodes/locard/actions/workflows/tests.yml)
[![license](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![python](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](pyproject.toml)
[![eBPF sensor](https://img.shields.io/badge/eBPF%20sensor-scaffold-lightgrey.svg)](sensor/)

[What it detects](#what-it-detects) · [How it works](#how-it-works) · [Quick start](#quick-start) · [Evaluation](#evaluation) · [Limitations](#limitations) · [Roadmap](#roadmap)

</div>

![Terminal replay showing the agent process tree, detector evidence, and emitted events](docs/assets/tui-demo.gif)

Named after Edmond Locard's exchange principle (*every contact leaves a trace*), Locard never records prompts, file contents, or environment variable values. It observes process executions, file opens, and network connections — via eBPF ([Tracee](https://github.com/aquasecurity/tracee)) or unprivileged `/proc` polling — to flag autonomous agent loops, sensitive-file exposure to AI services, and decoy secret access. A custom observe-only eBPF collector ([`sensor/`](sensor/)) is in development and not yet wired into the pipeline.

---

## What it detects

| Event | Trigger | Mechanism |
|---|---|---|
| `agent_detected` | An AI agent runs an autonomous think → act → think loop | Robust z-score + CUSUM over new processes per 5 s window ([`agent_loop.toml`](config/agent_loop.toml)) |
| `sensitive_exposure` | An enrolled process tree reads a sensitive file and talks to an AI endpoint | Order-independent tree correlation (handles persistent HTTP/2 connections) ([`sensitive.toml`](config/sensitive.toml)) |
| `canary_touch` | Any process opens a planted decoy secret file | Deterministic inode/path match ([`canaries.toml`](config/canaries.toml)) |
| `local_model` | A process opens a local LLM weight file (GGUF, safetensors) | Filename rules confirmed by 8-byte magic header when readable |

> **Privacy by construction:** Prompts, file contents, and environment values are never recorded or sent. The `/proc` source reads a process's environment only to check for listed AI key *names*, and the model-file check reads at most an 8-byte header. Sensitive files are reported by label (e.g. `customer export`), never by path. Process names outside the public allowlist in [`wire_identities.toml`](config/wire_identities.toml) are replaced by a keyed hash (HMAC-SHA256, per-deployment key), or by `?` when no key is set.

---

## How it works

<p align="center"><img src="docs/assets/pipeline.svg" alt="Three sources (Tracee eBPF, /proc polling, a recording) feed one replayable pipeline: process tree, enrollment (only trees with an AI signal are scored), detectors, fusion in bits. Findings become NDJSON events on stdout or the local TUI; a canary or sensitive exposure trigger can optionally freeze the agent." width="100%"></p>

- **Collection (`locard/` + `sensor/`):** Tracee eBPF, `/proc` + inotify polling, and recorded NDJSON traces all feed the same typed event stream. A custom observe-only eBPF collector ([`sensor/`](sensor/)) in CO-RE C + static Go (`cilium/ebpf`) is being built alongside it, enforced at the ELF64 bytecode level by [`sensor/scripts/check_bpf_helpers.py`](sensor/scripts/check_bpf_helpers.py) (banning enforcement helpers and LSM hooks).
- **Process tree:** Tracks processes by `(pid, start_time)` to survive PID reuse, records parentage at `fork`, and updates identities on `execve` (`node:claude`, `python3:pytest`).
- **Enrollment:** Only trees showing an AI signal (connection to a known AI domain, AI tool config, local model file, or listed AI API key name in `/proc` mode) are scored.
- **Fusion:** Detector findings add bits to a per-tree ledger with a 10-minute half-life; `agent_detected` fires at 10 bits ([`fusion.toml`](config/fusion.toml)). Canary touches and sensitive-file exposures report immediately.
- **Optional freeze:** When `freeze = true` in [`response.toml`](config/response.toml) and `--no-dry-run` is passed, a canary touch or Tier-1 `sensitive_exposure` pauses the agent subtree with reversible `SIGSTOP` (`locard thaw` resumes). Off by default.

See [`docs/CODEMAP.md`](docs/CODEMAP.md) for the module map and [`docs/usage.md`](docs/usage.md) for full CLI and configuration reference.

---

## Quick start

Requires **Linux** and **Python 3.11+**. Core `locard` has **zero third-party runtime dependencies** (stdlib only); tests and the terminal UI are optional extras in [`pyproject.toml`](pyproject.toml).

### 1. Replay a recorded Claude Code session (no privileges, no Docker)

```bash
git clone https://github.com/marioscodes/locard && cd locard
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[test]'
python -m locard replay demo/samples/claude-taint-sample.ndjson
```

```text
demo/samples/claude-taint-sample.ndjson: events=97 enrolled_roots=1 findings=[sensitive_files=1] payloads=1 tree_health(entity_mismatches=0, late_events=0, midstream_orphans=0, reuses=0)
```

### 2. Launch the terminal UI

Reproduces the GIF above; also supports `--attach PATH` to follow a live sensor over a same-UID Unix socket:

```bash
pip install -e '.[tui]'
python -m locard tui demo/samples/claude-gif-sample.ndjson
```

### 3. Run the live Docker Compose demo (unprivileged)

No container runs as root, privileged, in the host PID namespace, or with added capabilities:

```bash
docker compose up --build
docker compose logs -f edr
```

`agent-sim` plants decoys and runs scripted agent scenarios against local mock AI services while `edr` watches it via `/proc` and emits NDJSON matching [`schema/event.schema.json`](schema/event.schema.json). Kernel-level Tracee monitoring is opt-in (`--profile ebpf`); its 4 capabilities are documented in [`docs/usage.md`](docs/usage.md).

### 4. Run the test suite

```bash
python -m pytest -q
make -C sensor check-helpers test build   # needs clang, Go 1.22+, and libbpf headers (see sensor/README.md)
```

---

## Evaluation

Evaluated on **held-out recordings, scored once** with pre-registered configs frozen before scoring (archived under tag `archive/v0.1-eval-harness`). Recordings were split by whole session into fit, tune, and report sets. Wilson 95% intervals and full caveats are in [`docs/evaluation.md`](docs/evaluation.md).

| Benchmark | Shipped config |
|---|---|
| Codex agent runs | **28 / 30** |
| Claude Haiku agent runs | **30 / 30** combined (24 / 30 `agent_detected` alone) |
| Codex with stealth prompt / README | **8 / 8** stealth, **10 / 10** with README (small adversarial set) |
| Scripted developer desktop (1.9 host-hours) | **0** false alarms |
| Real VS Code sessions (5.4 host-hours) | **0** false alarms |
| Private Ubuntu desktop (7.7 host-hours) | **0** false alarms |
| Local-model `aider` (`llama-server` outside tree) | **0 / 10** (model loaded by external systemd service) |
| Fixed-loop AI scripts (non-agent) | **17 / 24** false alarms (identical ask → act → ask cadence) |
| `/proc` polling mode | Not formally scored (can miss short-lived activity between polls) |

## Limitations

- **Enrollment depends on knowing the vendor.** Only process trees with a known AI signal are scored: a listed domain, key name, client config, or model file. An agent that uses an unlisted endpoint is never scored.
- **It cannot tell who chose the commands.** Fixed-command AI scripts alarmed on 17 of 24 runs.
- **A model served outside the agent's process tree is not linked to the agent**, for example a systemd `llama-server` (local-model aider: 0 of 10).
- **`/proc` mode can miss short-lived processes.** inotify reports no PID, so file access is attributed to the container, not to a process.
- **The evaluation cannot be reproduced from this repository alone.** The recordings are private and the harness lives only in the archive tag. It used one VM setup and small groups, and 64 of the 174 held-out recordings were seen early by mistake. Details: [`docs/evaluation.md`](docs/evaluation.md).
- **A root attacker on the host can blind or stop the sensor.**

---

## Repository layout

```text
locard/     Python detection pipeline, detectors, sources, and Textual TUI (core is stdlib-only)
sensor/     Custom observe-only eBPF collector (CO-RE C, static Go loader, and ELF64 helper verifier)
config/     TOML rules (agent loop, sensitive files, canaries, fusion, identities) and Tracee policy
schema/     JSON Schemas (draft 2020-12) for detection events and local eBPF records
demo/       Demo config, mock AI server, agent-sim container, and sample recordings (Compose file is at the root)
docs/       Usage guide, code map, and visual assets
tests/      Pytest suite
.github/    CI workflows, PR template, CODEOWNERS, and Dependabot config
```

Root files include [`Makefile`](Makefile), [`Dockerfile`](Dockerfile), [`compose.yaml`](compose.yaml), [`CONTRIBUTING.md`](CONTRIBUTING.md), and [`SECURITY.md`](SECURITY.md).

## Roadmap

Locard uses a role-separated, test-driven workflow ([`AGENTS.md`](AGENTS.md)) with independent model reviews on core detectors, schemas, and eBPF hooks.

- **Landed:** Python stdlib core pipeline, live + replay Textual TUI, 3-tier sensitive-file rules, observe-only eBPF scaffold (`sensor/`) with ELF64 helper-allowlist verification in CI.
- **Next:** Live CO-RE eBPF hooks (`fork`/`exec`/`exit`, in-kernel file summaries, socket turn tracking) and streaming anomaly detection for vendor-blind agent detection.

## Origin and license

Locard began as the endpoint sensor for Sentinel — which placed 1st in the cybersecurity challenge and 3rd overall out of 80+ teams at the Netcompany Hackathon Athens 2026 ([team repository](https://github.com/Dit-Commit/panopticon)) — and continues as an independent open-source project by Marios Fragakis.

Licensed under the [Apache License 2.0](LICENSE). Contributions are welcome under the [Developer Certificate of Origin](CONTRIBUTING.md#developer-certificate-of-origin-dco) (`git commit -s`). Security reports follow [`SECURITY.md`](SECURITY.md).
