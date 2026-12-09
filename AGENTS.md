# Working on Locard

Read this file before changing anything in the repository.

## What this is

Locard detects autonomous AI agent activity on Linux using process starts, file access and network connections.

```
Tracee, /proc + inotify, or a recording   (locard-sensor: in development, not wired yet)
  → process tree → enrollment & detectors → fusion → event builder
                                                      → stdout NDJSON / TUI
```

See [docs/usage.md](docs/usage.md) for running the sensor, [docs/CODEMAP.md](docs/CODEMAP.md) for the module map, and [schema/](schema/) for the wire and local sensor schemas.

## Development workflow

Non-trivial changes follow a test-driven, role-separated loop so tests check the specification rather than the implementation:

1. **Task card & test list.** State the goal, files to touch, interface, and a concrete test list (one behaviour per test).
2. **Independent review & approval.** For core modules (detectors, fusion, stats, sensitive files, BPF programs, loader) or any new untrusted input path, a reviewer from a different model checks the test list before the maintainer approves it.
3. **Tests first.** Write the approved tests and confirm new/changed behaviour fails before implementation.
4. **Implementation.** Make the tests pass without editing them; if a test looks wrong, stop and report it.
5. **Diff review & merge.** An independent reviewer checks the diff against the card and rules below; the maintainer reviews and merges.

For eBPF programs under `sensor/bpf/`, every change is one hook per PR (~100–200 lines) with a completed [sensor/REVIEW_TEMPLATE.md](sensor/REVIEW_TEMPLATE.md).

## Hard rules

- **Branches:** Work on a task branch; changes reach `main` by merge once CI passes. Never push or merge without maintainer approval.
- **Privileged commands:** Never run `sudo`, `docker`, or `ssh` without explicit maintainer approval. Never read SSH keys, `.env` files, or tokens.
- **Privacy:** Keep raw recordings out of git. Never put file contents, prompt text, or environment variable values from monitored processes on the wire. Report sensitive file hits by label and apply `wire_names.py` pseudonymisation to outgoing process names.
- **Observe-only eBPF:** Programs under `sensor/bpf/` must pass `sensor/scripts/check_bpf_helpers.py` (no enforcement helpers, no LSM hooks, `bpf_ktime_get_boot_ns` only).
- **Dependencies:** Core `locard/` requires Python 3.11+ and uses the standard library only. `sensor/` builds as a static Go binary (`CGO_ENABLED=0`) with CO-RE C programs. Adding a dependency requires maintainer approval.
- **Schemas:** Outgoing server events must validate against [schema/event.schema.json](schema/event.schema.json); local sensor records against [schema/sensor-record.schema.json](schema/sensor-record.schema.json).
- **Accuracy:** Document the source and confidence for any constant or claim about kernel/Tracee behaviour. Use Python integers when inspecting nanosecond timestamps.

## Code conventions

- Type hints everywhere; dataclasses for records; prefer pure functions and small single-purpose modules.
- Module docstrings explain what the module does and why it is built that way.
- Build test events with `tests/factories.py`; test through public functions; one behaviour per test with a descriptive name.

## Commands

```bash
# Python sensor & TUI
uv venv --python 3.11 && uv pip install -e '.[test,tui,dev]'   # or: python3 -m venv .venv && pip install -e '.[test,tui,dev]'
uv run --no-sync pytest
uv run --no-sync pytest tests/test_tree.py -x

# Custom eBPF sensor (C + Go)
make -C sensor check-helpers test build
```
