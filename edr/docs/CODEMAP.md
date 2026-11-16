# Code map: the EDR sensor (`edr/sentinel_edr/`)

How the code fits together, for Marios's study week before the pitch (Thu 26 Nov). Written Mon 16 Nov by the advisor; update it when a task lands. Why each decision was made: `DECISIONS.md` (E-n) and `RATIONALE.md`. Judge answers: `JUDGE-QA.md` (private).

## The picture in one paragraph

Tracee (eBPF, in the kernel) writes one JSON line per event: a process started, a file opened, a connection made, a DNS answer. The sensor reads those lines, turns them into small Python records (`events.py`), and keeps a **process tree** (who started whom). Most trees are ignored. A tree is **enrolled** (scored) only when it shows an AI signal: it talked to an AI domain, opened a model file, or opened an AI tool's credentials. Enrolled trees go past **detectors**: canary files (certain), taint (sensitive file → AI domain), the agent loop (bursts of new processes). Each finding becomes a contract-shaped event that is queued and sent to the Go server, which decides severity. Everything in the middle (`Pipeline`) is pure: no files, no network, no clock. That's why it can be tested by replaying recordings.

## One event's journey (live mode, today's `main`)

```
python -m sentinel_edr run                                __main__.py  main()
  settings          CLI > env > sensor.toml > default      settings.py  load_settings()
  source            Tracee file or FIFO → lines → events   sources.py   tracee_source() → reorder() → drop_pids()
                      one line → one event                 reader.py    parse_event()
  loop              until stopped                          runner.py    run()
    for each event:  pipeline.feed(ev)                     pipeline.py  Pipeline.feed()
      1. tree.apply(ev)          update the process tree    tree.py      ProcessTree.apply()
      2. netmap.apply(ev)        DNS answer: IP → name      netmap.py    NetMap.apply()
      3. enroll.observe(ev)      AI signal? enroll the tree enroll.py    Enrollment.observe(), root_of()
      4. canary.observe(ev)      a canary opened?           canary.py    CanaryWatch.observe()
      5. taint.observe(ev)       sensitive read → AI?       detectors/taint.py  TaintWatch.observe()
      6. detector.observe(ev)    other detectors            detectors/*  (agent loop after T24)
      7. finding → payload       contract event             report.py    build_event()
    every tick_s:    pipeline.tick(now)                    windows close, exited trees pruned + forgotten
    queue + send     batches of 1–50, retry, never block   client.py    EventQueue, ServerClient
```

Replay mode is the same, with `replay_source()` instead of Tracee; that's how every detector is tested and tuned on the 254 recordings (Mon 16).

## Modules

| File | Lines | Job, in one sentence | Main names | Key decisions |
|---|---|---|---|---|
| `events.py` | 138 | The internal event records; the **boundary** between the reader and everything after it | `ProcKey(pid, start_ns)`, `Fork`, `Exec`, `Exit`, `FileOpen`, `Connect`, `Dns` | E6 (threads), E35; changes need Marios |
| `reader.py` | 175 | Tracee JSON line → event; counts bad lines instead of crashing | `parse_event`, `replay` | real output beats docs |
| `sources.py` | 300 | Where events come from (Tracee file/FIFO, replay), all as one iterator; fixes Tracee's slight out-of-order delivery | `tracee_source`, `replay_source`, `reorder`, `drop_pids` | E82, E83 |
| `tree.py` | 636 | The process tree keyed by (PID, start time), parent recorded at spawn, identity per exec | `ProcessTree.apply/chain/descendants/prune`, `identity()` | E9, E16, E23, E80 |
| `netmap.py` | 205 | Remember which names an IP had (from DNS answers) so a connect can be called "to api.openai.com" | `NetMap.apply/names_for` | E66; T33 makes it per process |
| `enroll.py` | 369 | Decide which trees get scored, and which process is the tree's root | `Enrollment.observe/root_of/forget`, `AiSignalRules.ai_destination_for` | E39, E61, E84 |
| `canary.py` | 267 | Planted fake secrets; any open is reported (certain), by label | `CanaryWatch.observe/is_canary` | E40, E84 |
| `detectors/taint.py` | 450 | Sensitive file read in an enrolled tree + AI connection in the same tree → `taint_flow` | `TaintWatch.observe/forget`, `load_sensitive_rules` | E50, E63, E66, E67, E92, E96 |
| `stats.py` | 67 | Median, MAD, robust z, one CUSUM step: the math, nothing else | `robust_z`, `cusum_step` | E73, E78 |
| `detectors/agent_loop.py` | 218 | CUSUM on new processes per 5 s window in an enrolled tree; alarms in bits | `AgentLoopDetector` | E75, E91 |
| `detectors/base.py` | 55 | The detector interface (`observe`, `tick`, `forget`) and the `Finding` record | `Detector`, `Finding` | T20 |
| `pipeline.py` | 284 | Wires steps 1–7 above; pure, no I/O | `Pipeline.feed/tick` | E84, T20 |
| `report.py` | 225 | Finding → `agent-event` payload that validates against `contract/` | `build_event`, `Evidence` | E34 (labels, not paths) |
| `client.py` | 513 | Register, heartbeat, policy, send batches; the server being down never stops the sensor | `ServerClient`, `EventQueue` | E53, E85 |
| `runner.py` | 210 | The main loop: read, feed, tick, flush, heartbeat, log health | `run` | E85 |
| `settings.py` | 307 | Settings with CLI > env > TOML > default | `load_settings` | E85 |
| `config.py` | 40 | Find `config/*.toml` (or the demo overlay) | `config_path` | E74 |
| `__main__.py` | 262 | `run` and `replay` commands | `main` | |

Config (`edr/config/*.toml`) holds every tuned list and constant, each with its source: AI domains, AI signals, canaries, sensitive files, identity rules, agent-loop numbers, sensor settings.

Tools outside the sensor: `tools/scenarios.py` (records labelled runs in the VM), `tools/fakeai.py` (the fake AI endpoint). Scenarios: `eval/edr/scenarios/` (benign, AI-without-agent, agent-sim). VM: `dev/vm/`.

## In flight (Mon 16 evening)

| Task | Branch | Changes | State |
|---|---|---|---|
| T18b taint follow-ups | `edr/T18b-taint-followups` | `taint.py`, `sensitive.toml`, one line in `pipeline.py` | code `a2a4b70`; Marios reviews JUDGE-QA answers, then lands |
| T33 per-process DNS | (tests committed) | `netmap.py`, `enroll.py`, `taint.py` | code after T18b |
| T24 fusion | `edr/T24-fusion` | new `fusion.py` (evidence ledger: bits, half-life, threshold → `agent_detected`, `local_model`); `pipeline.py` wiring, detector factory, `forget` on taint/canary | tests; code after T33 |
| T26 evaluation | (tests committed) | `tools/evaluate.py`: 60/20/20 split by session, detection rate with Wilson interval, false alarms per host-hour | code after T24 |
| T25 compose | `edr/T25-compose` | `Dockerfile`, `compose.yaml`, demo overlay, README capability table | code being written |
| T30 `/proc` source | `edr/T30-procsource` | new `procsource.py`, `pick_source`, `NetMap.seed`, `EnvKey` event, inotify canaries | tests; code after T33 |
| T35 canary scenario | `edr/T35-canary-scenario` | agent-sim reads a real canary; `plant-canaries.sh` | code being written |
| T36 hard negatives | `edr/T36-hardneg` | 5 new AI-without-agent scenarios with varied children | tests |
| Lineage | not started | `detectors/lineage.py`: P(child \| parent, AI ancestor), bits per hop | card after the data (T36 batch) |

## Suggested study order (pitch week)

1. `events.py`, then `tree.py` (`apply`, `chain`, `identity`): everything else stands on these. JUDGE-QA: "The process tree", "Identity".
2. `enroll.py`: why most processes are never scored.
3. `canary.py`, then `detectors/taint.py`: the two detections that are certain and simple to explain. JUDGE-QA: "Taint-lite", "Taint follow-ups".
4. `stats.py` + `detectors/agent_loop.py`: the math slide. JUDGE-QA: "The agent-loop detector".
5. `fusion.py` (T24), lineage: how evidence adds up.
6. `pipeline.py`, `runner.py`, `client.py`: how it runs live and survives a server outage.
7. `tools/evaluate.py` (T26): where every number on the slides comes from.
8. `compose.yaml` + README (T25, T30): what judges run, and why it needs no privileges.

For each module: read its docstring (it says why it is built this way), then its test file's test names (one behaviour each), then the code.
