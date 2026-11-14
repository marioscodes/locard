# EDR decisions

Marios makes these. Agents follow the decided ones (`E-n`) and stop at the open ones (`Q-n`) (see `../AGENTS.md`).
Open questions are numbered `Q-n` so they don't clash with task numbers (`T<n>`). Older entries say "was T-n": that is the same question under its old name.
Ideas for later go in `BACKLOG.md`, not here.
To change a decided one, add a new entry that replaces it; don't edit the old one.

## Decided

| # | Decision | Why |
|---|---|---|
| E1 | Tracee 0.24.1, pinned; policy in `edr/tracee/policy.yaml` with no filters | Event fields differ between versions. Filtering happens in Python, so a recording can be replayed against any detector version. |
| E2 | `events.py` is the only format after the reader. Times are integer ns since 1970 (UTC). | Nothing past the reader depends on Tracee's JSON. |
| E3 | A process is identified by `ProcKey(pid, start_ns)`, never by the PID alone | PIDs get reused. |
| E4 | The parent is the one recorded **at spawn**, not the current `ppid` | Orphans get reparented to init or a subreaper. |
| E5 | The tree tracks **every** process with a small node; the costly per-detector state exists only for enrolled trees | You only know a process matters after it shows an AI signal, and by then its ancestors and earlier children must already be known. |
| E6 | Thread forks (`Fork.is_thread`) create no node; a thread exit (`process_exit=False`) doesn't end the process | Checked in `smoke`: 41 of 103 forks and 25 of 97 exits were threads. |
| E7 | Recordings are sorted by `reader.replay()` before use | Tracee output is out of order across CPUs, by up to ~4 ms in `smoke`. |
| E8 | The package has no runtime dependencies; test and eval tools go in extras | Smaller image, nothing to fail on a fresh clone, every line explainable. |
| E9 | Identity = interpreter + script or package: `node:claude`, `python3:pytest`, plain binaries by name | Lineage and baselines are pooled per identity (architecture doc). |
| E10 | Response in v1 is log only | Decided earlier; a freeze response is reconsidered Tue 17. |
| E11 | (was T-1) A fork without exec copies the parent's identity at fork time | Multiprocessing workers and subshells pool with their parent's baseline. |
| E12 | (was T-2) The chain shows each parent's identity **at the time it spawned the child**: each node stores `parent_identity_at_spawn` | A parent that execs later (`env` → `node`, wrapper scripts) must not rewrite history. |
| E13 | (was T-3) The tree assumes sorted input (E7); an event for an unknown process never crashes, it creates a node with `parent=None` | Robust to recordings that start mid-session. |
| E14 | (was T-4) Processes started before the recording get `parent=None`; the event's `ppid` is kept as a hint only. The live sensor fills these in from `/proc` at startup (later task) | `ppid` may already be a reparented value (E4). |
| E15 | (was T-5) The process for any event is found through a **`pid → live ProcKey` map**. `entity_id` is only a debug consistency check | `Event.pid` is the thread group id and only one live process holds a PID at a time; how Tracee computes `entity_id` is unverified. Known gap: an event from a dead process arriving after its PID is reused, inside the ~4 ms reorder window. |
| E16 | (was T-6) **DRAFT, review before Wed 18:** forget an exited process after a 60 s grace period **and** only when it has no live descendants | Keeps the ancestors `chain()` needs for taint. 60 s is a guess (unverified), to be tuned on recordings. |
| E17 | (was T-8) `python3 -c`, `bash -c` and a REPL with no script give the bare interpreter (`python3`, `bash`) | Inline code has no stable name to pool baselines on; the real command shows up as the child's own exec. |
| E18 | (was T-10) Interpreters that get `interpreter:script` identities: `python*`, `node`, `bash`, `sh`, `dash`, `zsh`, `perl`, `ruby`, `bun`, `deno`. Everything else is a plain binary named by its file | Covers the agents and tools we expect; extend by a new decision. |
| E19 | (was T-7) A chain longer than the contract's 16 entries keeps the **16 nearest the process** | The near end is the evidence (the agent and what it ran); no made-up `"…"` entries in a field of real identities. The contract has no truncation flag; see BACKLOG B1. |

## Open

The advisor's recommendation is given for each; Marios decides.

| # | Question | Recommendation |
|---|---|---|
| Q-9 | (was T-9) What Tracee shows when a `#!` script is run directly | **Unverified.** Prediction: `pathname` = the script, argv rewritten by the kernel; `#!/usr/bin/env node` gives two Execs in one PID (`env`, then `node`). Check on `benign-01` before T1 is final. |
