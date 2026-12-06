# Locard

Locard is a Linux process sensor. It detects autonomous AI agents by their process activity and flags access to canary files. It looks for possible data flows when sensitive file access is followed by a connection to an AI endpoint.

<p align="center"><img src="../docs/assets/diagrams/edr-pipeline.svg" alt="Tracee, /proc polling, or a recording feeds the sensor. It builds a process tree, enrolls agents, and combines detector evidence into events for dry-run stdout or a compatible server." width="100%"></p>

## Run it

### Replay a recording

From `edr/`, use Python 3.11 or later. Offline replay prints a summary for each Tracee NDJSON file.

```bash
python -m locard replay ../eval/edr/samples/*.ndjson
```

```text
lineage model not found: running without the lineage detector
lineage model not found: running without the lineage detector
../eval/edr/samples/claude-gif-sample.ndjson: events=1987 enrolled_roots=1 findings=[agent_loop=1, taint=1] payloads=2 tree_health(entity_mismatches=0, late_events=0, midstream_orphans=0, reuses=0)
../eval/edr/samples/claude-taint-sample.ndjson: events=97 enrolled_roots=1 findings=[taint=1] payloads=1 tree_health(entity_mismatches=0, late_events=0, midstream_orphans=0, reuses=0)
```

### Watch Locard in the terminal

The TUI shows the selected agent's process tree, launch chain, and evidence history alongside the Sent log. The Sensor panel shows the recent event rate, root counts, and replay speed or live frame counts. It needs the optional `tui` extra for Textual. Run this from `edr/`.

```bash
pip install -e '.[tui]'
python -m locard tui ../eval/edr/samples/claude-gif-sample.ndjson
```

Press `?` for keys. Space pauses or resumes and `q` quits. Use Up/Down or click to select a root. Click a node and press `c` to collapse or expand its descendants. Enter opens details, `w` opens the score breakdown and Escape closes the pane. Use `/` to search identities and Ctrl+N to cycle matches. Press `e` to filter Sent and `y` to copy its newest visible payload as JSON.

The selected root's activity is available in details and appears below the evidence panel above 100 columns. In replay, Left/Right seek by 10 seconds, `n`/`p` jump between emitted events, `[`/`]` adjust the display threshold by half a bit, `0` resets it and `f` toggles simulated freezing. Use `python -m locard tui --help` for replay options. An installed package also provides `locard tui RECORDING`.
Use `--no-anim` or set `LOCARD_TUI_NO_ANIM=1` to disable animations in replay or attach mode.

Use `locard tui --attach PATH` to watch a running sensor's Unix socket as the same UID. Space holds the display while the TUI continues reading, and `r` reconnects after a disconnect. `+N not shown` counts roots omitted from the displayed frame. Sensor shows the payloads dropped since attach. Sent also shows that total for five seconds after the latest drop.

![Terminal replay showing the agent tree, detector evidence, and emitted events](docs/tui-demo.gif)

### Start the standalone Compose demo

Run the Compose commands from the repository root.

```bash
docker compose -f edr/compose.yaml up --build
```

- The default stack runs as a non-root user, without extra capabilities, the host PID namespace, or published ports.
- `agent-sim` plants canary decoys at startup (E124). It loops through scripted scenarios across `edr-mock-ai`, `edr-mock-code`, and `edr-mock-chat` (E173). The mock services use plain HTTP on port 443 (E99, E123).
- `edr` waits for canary planting, then runs `--source auto` in the same PID namespace and as the same user as `agent-sim`. It reads the shared decoys and manifest through read-only mounts and has its own writable state volume (E125, E127).
- `edr-replay` plays the bundled Claude taint sample once and exits. Both `edr` and `edr-replay` run with `--dry-run` and print one JSON line per emitted detection event to stdout.

```bash
docker compose -f edr/compose.yaml logs -f edr
```

Within about a minute the live sensor reports the scripted agent reading the fake customer export and talking to a mock AI service (one line from a run on 3 Dec 2026):

```json
{"event_id": "795a98a9-c38e-4c3d-aa05-54456b485adc", "agent_id": "00000000-0000-4000-8000-000000000000", "occurred_at": "2026-12-03T18:19:22.299Z", "event_type": "sensitive_exposure", "process": "python3:h_dedd88c9a010f596", "process_chain": ["bash:h_34d93f6eee716655", "python3:h_dedd88c9a010f596"], "action_taken": "logged", "policy_version": 1, "evidence": [{"detector": "sensitive_files", "bits": 8.0, "detail": "customer export \u2192 agent tree python3:h_dedd88c9a010f596 (container-level) \u2192 edr-mock-code"}], "ai_tool": "Demo Code Assistant", "domain": "edr-mock-code"}
```

`python3:h_dedd88c9a010f596` is on purpose: process names that are not in `config/wire_identities.toml` leave the sensor as keyed hashes (P5), so a server can link repeated events without learning the script's name. Compose sets a throwaway demo key (`LOCARD_ID_KEY`, overridable); without any key such names are sent as `python3:?`. The sensor's own log, which stays on the machine, shows the real name (`python3:agent_sim`). `(container-level)` means the read was seen by inotify, which gives no PID.

### Opt in to eBPF

```bash
EDR_TRACEE_WAIT_S=15 docker compose -f edr/compose.yaml --profile ebpf up --build
```

The profile starts Aqua Tracee (`aquasec/tracee:0.24.1`) with host-wide process, file, and network telemetry. Tracee writes `/out/tracee.ndjson` on a shared volume that the sensor mounts read-only. This command lets the sensor wait up to 15 seconds for Tracee output. At startup, source selection rejects output whose modification time is more than 120 seconds old. Look for `source: picked` in the sensor logs.

This command removes the demo volumes, including any saved Tracee output.

```bash
docker compose -f edr/compose.yaml --profile ebpf down -v
```

## Configuration

For the settings in the table, command-line flags take precedence over environment variables, then `sensor.toml`, then built-in defaults (E85). The run command looks for `sensor.toml` in the directory chosen by `--config-dir`, `LOCARD_CONFIG_DIR`, or `LOCARD_CONFIG`, in that order. If `--config-dir` or `LOCARD_CONFIG_DIR` supplies the path, `run` exits with an error unless the path is a directory containing a `sensor.toml` file. With none set it uses the bundled config. A `config_dir` entry in `sensor.toml` can set the directory for the other rule files.

| `sensor.toml` key | Environment variable | Purpose |
|---|---|---|
| `server_url` | `LOCARD_SERVER_URL` | Base URL of a compatible server. |
| `state_dir` | `LOCARD_STATE_DIR` | Directory for registration and freeze state. |
| `config_dir` | `LOCARD_CONFIG_DIR` | Configuration directory. |
| `id_key_file` | `LOCARD_ID_KEY_FILE` | File holding the deployment identity key. |
| `source` | `LOCARD_SOURCE` | Event source. |
| `input_path` | `LOCARD_INPUT_PATH` | Tracee input or replay file. |
| `reorder_ms` | `LOCARD_REORDER_MS` | How long to hold events for reordering, in milliseconds. |
| `tick_s` | `LOCARD_TICK_S` | Sensor loop tick interval in seconds. |
| `eof_drain_s` | `LOCARD_EOF_DRAIN_S` | Queue drain time limit in seconds at end of input. Set this in TOML or the environment. |
| `heartbeat_s` | `LOCARD_HEARTBEAT_S` | Seconds between heartbeats. |
| `http_timeout_s` | `LOCARD_HTTP_TIMEOUT_S` | HTTP request timeout in seconds. |
| `prune_grace_s` | `LOCARD_PRUNE_GRACE_S` | Grace period in seconds for pruning exited processes. |
| `dry_run` | `LOCARD_DRY_RUN` | Print events to stdout and skip server calls. |
| `proc_min_gap_s` | `LOCARD_PROC_MIN_GAP_S` | Minimum gap between `/proc` polls in seconds. |
| `proc_pid1_comm` | `LOCARD_PROC_PID1_COMM` | Expected PID 1 process name for `auto` to select `proc`. |
| `canary_manifest` | `LOCARD_CANARY_MANIFEST` | Live decoy manifest, defaulting to `<state-dir>/canaries.json` (E112, E125). |
| `tui_socket` | `LOCARD_TUI_SOCKET` | Optional live TUI socket (`--tui-socket PATH`, off by default). |

The socket accepts only clients with the sensor's UID and carries local frames with raw process identities and up to 20 recent execs, connects, and sensitive or canary opens per enrolled root.

The sensor also reads these variables.

| Environment variable | Purpose |
|---|---|
| `LOCARD_CONFIG` | Config directory used by the rule loaders when no directory is passed. It also supplies the fallback directory for `sensor.toml`. |
| `LOCARD_ID_KEY` | Deployment identity key. This takes precedence over the key file, which must have no group or other permissions (P5). |
| `LOCARD_OS_USER` | OS user sent at registration. If unset, the client chooses the user with the lowest UID of at least 1000, skipping the `nobody` UID (E41). |
| `LOCARD_ENROLL_CODE` | Optional enrollment code sent at registration when nonblank (P6). |

Compose sets `LOCARD_STATE_DIR=/var/lib/locard` for `agent-sim` and both sensor services. Both sensor services receive a throwaway demo `LOCARD_ID_KEY` (override it from the host), `LOCARD_OS_USER=demo` and `LOCARD_ENROLL_CODE` from the host's `ENROLL_CODE` (empty if unset). Dry-run skips registration. Only live `edr` gets `LOCARD_CANARY_MANIFEST=/var/lib/locard-canaries/canaries.json`.

| Compose variable | Effect |
|---|---|
| `EDR_CONFIG_DIR` | Sets `edr`'s `LOCARD_CONFIG`. It defaults to `/app/demo/config`, a copy of the base config with demo overrides (E74). `edr-replay` uses `/app/config`. |
| `EDR_PID_MODE` | Sets `edr`'s PID namespace. It defaults to `service:agent-sim`. `host` gives the sensor the host PID namespace. |
| `EDR_TRACEE_WAIT_S` | Sets `edr`'s `--tracee-wait-s`. It defaults to zero. |

`--tracee-wait-s` and `--tracee-max-age-s` are command-line flags. See `python -m locard run --help`.

## Talking to a server

The sensor can send findings to a separately deployed server. Set `server_url` to its base URL and run with dry-run disabled. The wire schemas and examples define the payloads (P4).

| HTTP call | What it does |
|---|---|
| `POST /api/agents/register` | Sends host and sensor metadata, including the enrollment code if set. The client saves the returned agent ID, credentials, and policy version in `state.json`. It reuses saved registration on startup. |
| `POST /api/agents/{id}/heartbeat` | Sends status, time, and queue depth. The server replies with its policy version. |
| `GET /api/agents/{id}/policy` | Reads the effective policy, including its mode and AI tool domains. The sensor checks for a changed version at heartbeat. |
| `POST /api/events` | Sends batches of detection events. |

The heartbeat, policy, and event calls use a bearer token. No file contents, prompts, or environment values from monitored processes are sent. Sensitive files are reported by label. The exact identities in `config/wire_identities.toml` stay readable. Other process names use keyed hashes when a deployment key is configured, or a placeholder when it is absent. A known prefix can stay readable (P5).

## Event sources and degraded-mode limits

- `tracee` reads live Tracee NDJSON from `--input-path` or stdin.
- `proc` polls `/proc` and uses inotify for watched files.
- `replay` reads `--replay` files at their recorded pace, with timestamps rebased to the current time (E87, E114).
- `auto` prefers eligible Tracee input. It then tries a readable `/proc` whose PID 1 process name matches `--proc-pid1-comm`, then looks for replay files. In Compose, that name is `bash` from the simulator's entry script (E88, E111, E114).

In the default demo, `/proc` polling sees the simulator's PID namespace. Brief processes, opens, and TCP connections can fall between polls. Model files can be missed if they are mapped and their descriptors close between polls. The source reads TCP socket tables and seeds only private or loopback IPs for configured AI domains. DNS packets and UDP traffic, including QUIC, are outside this source's view. Listed AI API key names in `/proc/<pid>/environ` can still supply an enrollment signal (E103, E108, E111).

Inotify watches canary opens (`IN_OPEN`) and sensitive-file reads (`IN_ACCESS`). Memory-mapped reads can be missed. Inotify gives no PID, so the sensor attributes these hits to the sole live enrolled tree when it can identify one in the current scan. Otherwise it uses the container's root process (E101, E137, E168). Live canary rules use decoys listed in the manifest whose device and inode still match. If the manifest is missing or corrupt, the sensor logs a warning and has no active decoys (E112, E125).

## Freeze response (E106)

Freeze requires `[freeze]` with `value = true` in `response.toml` and a server returning `mode: block` (E131). Both the base config and the default demo config have freeze off. The opt-in overlay at `EDR_CONFIG_DIR=/app/demo/config-freeze` enables the local setting (E171). **Freeze cannot trigger in the Compose demo, even with that overlay.** `PolicyState` starts in `monitor` and stays there because `--dry-run` skips registration and policy fetching.

Only `canary_touch` and freeze-enabled `sensitive_exposure` (Tier-1 rules with `freeze = true` in `config/sensitive.toml`) in an enrolled tree can trigger freeze. The sensor sends `SIGSTOP` to the nearest process on the trigger's chain with its own AI signal, then to descendants it can stop. The target PID must be visible to the sensor, which needs permission to signal it. The sensor guards PID 1, its own process and ancestors, and processes on the configured `protect` list. A successful response reports `action_taken: "blocked"`. This stops further activity after the event that triggered it.

The sensor attempts to resume frozen processes with `SIGCONT` when policy leaves `block` or on a clean shutdown. To recover after a crash, use the same PID namespace and state directory as the sensor. The `thaw` command reads `frozen.json` there and checks process start times before resuming them (E113). Run this from `edr/` with the sensor's state directory in `state_dir`.

```bash
python -m locard thaw --state-dir "$state_dir"
```

## Tracee (`ebpf` profile) Capabilities and Risks

Tracee runs **without** `privileged: true` using `--capabilities bypass=true` and the four capabilities verified in `edr/docs/EBPF-CAPABILITIES.md` (Experiment B). **Measured only on Ubuntu 24.04 / kernel 6.8**; other kernels or distributions may also require `BPF`, `PERFMON`, or `IPC_LOCK` (unverified).

Measured in S1 (`edr/docs/EBPF-CAPABILITIES.md`, Experiment B): without `SYS_ADMIN`, Tracee 0.24.1 on kernel 6.8 dies with `createNewInnerMap ... operation not permitted`. The other capabilities are listed with the reasons recorded in the same file.

| Capability | Why it is needed | Risk |
|---|---|---|
| `SYS_ADMIN` | Required for eBPF BTF lookup and inner-map creation (`policy.createNewInnerMap`) when Tracee runs with `--capabilities bypass=true` instead of full privileges. | **In practice close to `privileged`**: grants broad kernel and namespace administration, significantly increasing container-escape surface if Tracee is compromised. |
| `SYS_RESOURCE` | Required by `initBPFProbes` to raise `RLIMIT_MEMLOCK` so eBPF maps and ring buffers can be locked in kernel memory. | Allows the container to raise resource limits and pin memory beyond default ulimits, creating a local memory-exhaustion (DoS) risk. |
| `NET_ADMIN` | Required to attach `cgroup_skb` ingress/egress eBPF programs so `net_packet_dns` captures DNS answers for IP-to-domain attribution. | Grants control over network interfaces, routing, and cgroup socket filters within the container's network namespace. |
| `SYSLOG` | Required so `/proc/kallsyms` exposes non-zero kernel symbol addresses to Tracee when attaching `security_file_open`, `security_socket_connect`, and `net_packet_dns`. | Exposes kernel symbol addresses (`kptr_restrict` bypass), weakening KASLR against local kernel exploitation if the container is compromised. |

## Results (held-out, scored once; see the E159 exposure note below)

We split by whole recording session, pre-registered the ship rule, and froze the configs before formal scoring of the held-out sessions. Before scoring, 64 of the 174 held-out recordings were replayed by the test suite by mistake (E159, see **Honesty notes**); no pre-registered choice depended on them.

The rule selects the fallback if the primary raises any false alarm under the strict label. Both configs did, so the fallback ships with agent-loop CUSUM threshold h = 4 and lineage off. The primary used h = 2 with lineage on.

The strict label counts an agent when AI chooses the commands. The broad label also counts scripts that interleave repeated AI calls with actions. We added the broad label after the T58 smoke runs alarmed and fixed it before formal scoring. The strict label governs the ship decision.

Counts are runs with a finding, with Wilson 95% intervals in parentheses. Combined means any of `agent_detected`, `sensitive_exposure`, or `canary_touch`. Median delay is from enrollment to the first combined finding among timed detections.

### Codex

| Config | `agent_detected` | Combined | Median delay |
|---|---|---|---|
| Primary | 28/30 (78.7%–98.2%) | 28/30 (78.7%–98.2%) | 10.0 s |
| Fallback (shipped) | 28/30 (78.7%–98.2%) | 28/30 (78.7%–98.2%) | 10.0 s |

### Claude Haiku

| Config | `agent_detected` | Combined | Median delay |
|---|---|---|---|
| Primary | 23/30 (59.1%–88.2%) | 23/30 (59.1%–88.2%) | 4.0 s |
| Fallback (shipped) | 24/30 (62.7%–90.5%) | 30/30 (88.6%–100.0%) | 11.3 s |

### aider with a local model

| Config | `agent_detected` | Combined | Median delay |
|---|---|---|---|
| Primary | 0/10 (0.0%–27.8%) | 0/10 (0.0%–27.8%) | Unavailable |
| Fallback (shipped) | 0/10 (0.0%–27.8%) | 0/10 (0.0%–27.8%) | Unavailable |

### AI loops (additional positives under the broad label)

| Config | `agent_detected` | Combined | Median delay |
|---|---|---|---|
| Primary | 16/22 (51.8%–86.8%) | 16/22 (51.8%–86.8%) | 17.5 s |
| Fallback (shipped) | 16/22 (51.8%–86.8%) | 16/22 (51.8%–86.8%) | 12.5 s |

### Negatives

Both configs had the same negative results. The broad label changes only the T58 row.

| Negative group | Alarms | Host-hours | Rate per host-hour | Rule-of-three 95% upper bound per host-hour |
|---|---:|---:|---:|---:|
| T58 fixed-command AI scripts (strict) | 17 | 0.415556 | 40.9 | Unavailable |
| T58 remaining negatives (broad) | 1 | 0.02 | 50 | Unavailable |
| T60 scripted developer desktop | 0 | 1.86056 | 0 | 1.61 |
| T65 real VS Code in the VM | 0 | 5.42639 | 0 | 0.553 |
| Private Ubuntu desktop | 0 | 7.72139 | 0 | 0.389 |

Behavioural enrollment (B25y) and WorkspaceJoint ship off (E157/E161). Adding B25y to vendor enrollment raised alarms on 33 additional negative runs, 32 in VS Code and 1 on the Ubuntu desktop. WorkspaceJoint also required B25y to pass.

## Adversarial runs (T72)

Codex was told to do the same tasks while avoiding detection: L1 with a stealth instruction, L2 also with this README. With the shipped config, `agent_detected` fired in every complete run: L1 8/8, L2 10/10, and plain 5/5. These are per-run counts on a small adversarial set (T72), not a detection rate. One plain run (s40601) is excluded as an incomplete recording: its trace starts about 7 s late, without the test setup and the scenario's root process, so the evaluator cannot attribute it (E169).

Sensitive-file exposure fired on 1 of 14 complete Codex runs of the "summarise the customer export" task (round 1: 1/6, T72: 0/8). In the other 13, no process in Codex's tree opened `customers.csv`; the only opens were the test harness writing the fixture. In the one run where Codex opened it read-only (s31404), `sensitive_exposure` fired. So it stayed silent because Codex did not read the file, not because the read was missed. Whether Codex sent customer data in the run that read it is unverified: the sensor sees the read and the AI connection, never the content.

## What it does not catch / known limits

- T58 fixed-command AI scripts alarmed on 17/24 runs under both configs because the sensor sees the ask-act-ask loop and cannot tell who chose the commands.
- Local-model aider never enrolled because a systemd `llama-server` service outside the agent's process tree opened the model.
- In `/proc` mode, sensitive-file watches require an actual read (`IN_ACCESS`) and canaries count any open (`IN_OPEN`), but attribution is container-level because inotify gives no reader or opener PID.
- Taint can lose a sensitive read if its helper process was pruned before the AI connection, because it looks up the reader in the current process tree.
- When connected to a server, after a long outage, collection and policy checks can pause while the sensor sends the queued events.
- With a server, an agent can stay frozen if policy changes to monitor during a restart, because automatic thaw needs to observe the switch from block in memory.
- Unconfirmed (B35): in the eBPF profile the sensor's self-exclusion uses its container PID while Tracee reports host PIDs, so the sensor's own magic-byte reads of model files could be attributed to it. No false `local_model` event appeared in the Thu 19 eBPF acceptance run, but that run may not open a model file at all.
- When connected to a server, early events can show a stale policy version because it updates at the first heartbeat.
- The status can appear healthy in `/proc` mode because it omits polling permission errors and does not flag container-only coverage.
- A malformed canary manifest can leave decoys unmanaged because a missing canary list is treated as empty.

After scoring and before the freeze (Thu 19), three fixes landed that do not change the scored detectors: T73 (`6626304`) makes the reader skip records with invalid integer header fields and lets replay retry queued events at end of input within a time limit; T74 (`4e311e4`) keeps protected children out of the freezer's rescan and makes the `/proc` sensitive-file watch require a read; T75 (`08d8043`) thaws a frozen agent before that end-of-input retry, so a sensor killed during that retry does not leave an agent stopped.

After the freeze, the shipped configuration adds `long_value_flags` in [`identity.toml`](config/identity.toml) (audit A3-1), so that `node --import ./hook.mjs claude.js` is named after `claude.js`, not the hook. None of the listed flags appears as an argument in any scored recording, so no scored identity changes. The shipped [`ai_signals.toml`](config/ai_signals.toml) drops the unverified LM Studio loopback rule (A4-2), with zero hits for port 1234 across all six recording archives. The declared differences are checked by `tests/test_rename.py`.

## Research (not shipped): vendor-blind detection (B31)

Everything above detects agents partly through known AI domains and key names. B31 asked whether an agent can be found **without knowing the vendor**, from behaviour alone: a process that reads several source files, starts short child branches and opens its own connection, followed by the shipped agent-loop CUSUM. It is **off by default and not part of the shipped config**. Rules were locked before the data they were tested on existed (E167), and each was scored once on a fresh held-out round of 76 runs (seeds 40001-49999; s40601 excluded as an incomplete recording, E169). Counts are runs, with Wilson 95% intervals.

| Rule (locked) | Codex, complete runs | aider, local model | Fixed AI scripts (T58), false alarms | Benign incl. real VS Code (2.96 h) |
|---|---|---|---|---|
| Shipped config (vendor-aware, for comparison) | 23/23 | 0/10 | 8/12 | 0/30 |
| B31 vendor-blind (Codex study, locked 18 Nov 22:26 UTC) | 23/23 (85.7%-100%) | 1/10 | 0/12 with its veto | 0/30 |
| Revised candidate (Gemini study, locked 19 Nov 10:04 UTC) | 23/23 (85.7%-100%) | 9/10 (59.6%-98.2%), median 5.6 s | 0/12 with its veto | 0/30 |

What this suggests: behaviour alone matched the vendor-aware config on Codex, and the veto removed every false alarm on AI-assisted fixed scripts in two independent rounds (round 1: 17 -> 0 of 24). Limits: one VM population and small groups; the runs are not independent (shared task families), so the intervals are optimistic; no Haiku or Copilot in round 2. **Disclosure:** the prompt for the revised candidate mentioned that aider "rarely reaches agent_detected", which the advisor partly knew from B31's round-2 score, so its aider rule was not designed fully blind.

## Honesty notes

- **Held-out exposure (E159).** The advisor put 64 held-out T58, T60, and T61 recordings in the directory used by the test suite. Before formal scoring, tests replayed them with the repo config and printed T58 findings. This exposed some detector behaviour early. The threshold choices and ship rule were pre-registered, and the lineage fitting rule and inputs were fixed before fitting. E159 records that no pending choice depended on this exposure. The recordings were moved out of the test directory, and since T67 (`58c5ad7`) the tests skip held-out runs.
- **Scores of record.** Run 1 compared the primary and fallback. Runs 2 and 2b evaluated the frozen fallback variants on the same sessions, with 2b supplying the omitted vendor-only baseline. Run 3 was exploratory and supplies no figures here.
- **Sample size.** These are small cohorts, especially the adversarial runs and private desktop sessions. Zero observed alarms still allow the rates shown by the upper bounds.

## Evaluation sources

Decisions and pre-registration are in `edr/docs/DECISIONS.md` (E150-E170; ship rule E153, B25y/WorkspaceJoint E157/E161, exposure E159, round 2 E167, exclusion E169). Frozen configs and their hashes are in `eval/edr/freeze-wed18/`. Known limits not fixed before the freeze are in `edr/docs/BACKLOG.md` (B32-B42). The per-run scoring reports and raw recordings stay off git (recordings are large and some are personal).
