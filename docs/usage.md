# Usage

Locard is a Linux process sensor. It detects autonomous AI agents by their process activity and flags access to canary files. It looks for possible data flows when sensitive file access is followed by a connection to an AI endpoint.

<p align="center"><img src="assets/pipeline.svg" alt="Tracee, /proc polling, or a recording feeds the sensor. It builds a process tree, enrolls agents, and combines detector evidence into NDJSON events on stdout or the local TUI." width="100%"></p>

## Run it

### Replay a recording

From the repository root, use Python 3.11 or later. Offline replay prints a summary for each Tracee NDJSON file.

```bash
python -m locard replay demo/samples/*.ndjson
```

```text
demo/samples/claude-gif-sample.ndjson: events=1987 enrolled_roots=1 findings=[agent_loop=1, sensitive_files=1] payloads=2 tree_health(entity_mismatches=0, late_events=0, midstream_orphans=0, reuses=0)
demo/samples/claude-taint-sample.ndjson: events=97 enrolled_roots=1 findings=[sensitive_files=1] payloads=1 tree_health(entity_mismatches=0, late_events=0, midstream_orphans=0, reuses=0)
```

### Watch Locard in the terminal

The TUI shows the selected agent's process tree, launch chain, and evidence history alongside the Sent log. The Sensor panel shows the recent event rate, root counts, and replay speed or live frame counts. It needs the optional `tui` extra for Textual. Run this from the repository root.

```bash
pip install -e '.[tui]'
python -m locard tui demo/samples/claude-gif-sample.ndjson
```

Press `?` for keys. Space pauses or resumes and `q` quits. Use Up/Down or click to select a root. Click a node and press `c` to collapse or expand its descendants. Enter opens details, `w` opens the score breakdown and Escape closes the pane. Use `/` to search identities and Ctrl+N to cycle matches. Press `e` to filter Sent and `y` to copy its newest visible payload as JSON.

The selected root's activity is available in details and appears below the evidence panel above 100 columns. In replay, Left/Right seek by 10 seconds, `n`/`p` jump between emitted events, `[`/`]` adjust the display threshold by half a bit, `0` resets it and `f` toggles simulated freezing. Use `python -m locard tui --help` for replay options. An installed package also provides `locard tui RECORDING`.
Use `--no-anim` or set `LOCARD_TUI_NO_ANIM=1` to disable animations in replay or attach mode.

Use `locard tui --attach PATH` to watch a running sensor's Unix socket as the same UID. Space holds the display while the TUI continues reading, and `r` reconnects after a disconnect. `+N not shown` counts roots omitted from the displayed frame. Sensor shows the payloads dropped since attach. Sent also shows that total for five seconds after the latest drop.

![Terminal replay showing the agent tree, detector evidence, and emitted events](assets/tui-demo.gif)

### Start the standalone Compose demo

Run the Compose commands from the repository root.

```bash
docker compose up --build
```

- The default stack runs as a non-root user, without extra capabilities, the host PID namespace, or published ports.
- `agent-sim` plants canary decoys at startup. It loops through scripted scenarios across `edr-mock-ai`, `edr-mock-code`, and `edr-mock-chat`. The mock services use plain HTTP on port 443.
- `edr` waits for canary planting, then runs `--source auto` in the same PID namespace and as the same user as `agent-sim`. It reads the shared decoys and manifest through read-only mounts and has its own writable state volume.
- `edr-replay` plays the bundled Claude taint sample once and exits. Both `edr` and `edr-replay` run with `--dry-run` and print one JSON line per emitted detection event to stdout.

```bash
docker compose logs -f edr
```

Within about a minute the live sensor reports the scripted agent reading the fake customer export and talking to a mock AI service (one line from a run on 3 Dec 2026):

```json
{"event_id": "795a98a9-c38e-4c3d-aa05-54456b485adc", "agent_id": "00000000-0000-4000-8000-000000000000", "occurred_at": "2026-12-03T18:19:22.299Z", "event_type": "sensitive_exposure", "process": "python3:h_dedd88c9a010f596", "process_chain": ["bash:h_34d93f6eee716655", "python3:h_dedd88c9a010f596"], "action_taken": "logged", "policy_version": 1, "evidence": [{"detector": "sensitive_files", "bits": 8.0, "detail": "customer export \u2192 agent tree python3:h_dedd88c9a010f596 (container-level) \u2192 edr-mock-code"}], "ai_tool": "Demo Code Assistant", "domain": "edr-mock-code"}
```

`python3:h_dedd88c9a010f596` is on purpose: process names that are not in `config/wire_identities.toml` leave the sensor as keyed hashes, so a server can link repeated events without learning the script's name. Compose sets a throwaway demo key (`LOCARD_ID_KEY`, overridable); without any key such names are sent as `python3:?`. The sensor's own log, which stays on the machine, shows the real name (`python3:agent_sim`). `(container-level)` means the read was seen by inotify, which gives no PID.

### Opt in to eBPF

```bash
EDR_TRACEE_WAIT_S=15 docker compose --profile ebpf up --build
```

The profile starts Aqua Tracee (`aquasec/tracee:0.24.1`) with host-wide process, file, and network telemetry. Tracee writes `/out/tracee.ndjson` on a shared volume that the sensor mounts read-only. This command lets the sensor wait up to 15 seconds for Tracee output. At startup, source selection rejects output whose modification time is more than 120 seconds old. Look for `source: picked` in the sensor logs.

This command removes the demo volumes, including any saved Tracee output.

```bash
docker compose --profile ebpf down -v
```

### Plant decoy canaries

`canary_touch` fires when any process opens a decoy that Locard planted. The decoys are listed in [`canaries.toml`](../config/canaries.toml) (for example `~/.aws/credentials.old`); `~/` means every listed user's home directory.

```bash
python -m locard canaries plant alice bob   # create decoys (mode 0600) for these users
python -m locard canaries list --paths      # show what was planted
python -m locard canaries remove            # delete decoys that are still unmodified
```

Every planted file is recorded in `canaries.json` in the state directory (`--state-dir`, else `LOCARD_STATE_DIR`, else `/var/lib/locard`), with its inode and SHA-256. The sensor reads the same manifest, so it alarms only on decoys it planted. `plant` never overwrites an existing file, and `remove` skips any decoy whose inode or hash has changed.

## Configuration

For the settings in the table, command-line flags take precedence over environment variables, then `sensor.toml`, then built-in defaults. The run command looks for `sensor.toml` in the directory chosen by `--config-dir`, `LOCARD_CONFIG_DIR`, or `LOCARD_CONFIG`, in that order. If `--config-dir` or `LOCARD_CONFIG_DIR` supplies the path, `run` exits with an error unless the path is a directory containing a `sensor.toml` file. With none set it uses the bundled config. A `config_dir` entry in `sensor.toml` can set the directory for the other rule files.

| `sensor.toml` key | Environment variable | Purpose |
|---|---|---|
| `state_dir` | `LOCARD_STATE_DIR` | Directory for freeze and canary state. |
| `config_dir` | `LOCARD_CONFIG_DIR` | Configuration directory. |
| `id_key_file` | `LOCARD_ID_KEY_FILE` | File holding the deployment identity key. |
| `source` | `LOCARD_SOURCE` | Event source. |
| `input_path` | `LOCARD_INPUT_PATH` | Tracee input or replay file. |
| `reorder_ms` | `LOCARD_REORDER_MS` | How long to hold events for reordering, in milliseconds. |
| `tick_s` | `LOCARD_TICK_S` | Sensor loop tick interval in seconds. |
| `prune_grace_s` | `LOCARD_PRUNE_GRACE_S` | Grace period in seconds for pruning exited processes. |
| `dry_run` | `LOCARD_DRY_RUN` | Keep response in monitor-only mode (default: true). |
| `proc_min_gap_s` | `LOCARD_PROC_MIN_GAP_S` | Minimum gap between `/proc` polls in seconds. |
| `proc_pid1_comm` | `LOCARD_PROC_PID1_COMM` | Expected PID 1 process name for `auto` to select `proc`. |
| `canary_manifest` | `LOCARD_CANARY_MANIFEST` | Live decoy manifest, defaulting to `<state-dir>/canaries.json`. |
| `tui_socket` | `LOCARD_TUI_SOCKET` | Optional live TUI socket (`--tui-socket PATH`, off by default). |

The socket accepts only clients with the sensor's UID and carries local frames with raw process identities and up to 20 recent execs, connects, and sensitive or canary opens per enrolled root.

The sensor also reads these variables.

| Environment variable | Purpose |
|---|---|
| `LOCARD_CONFIG` | Config directory used by the rule loaders when no directory is passed. It also supplies the fallback directory for `sensor.toml`. |
| `LOCARD_ID_KEY` | Deployment identity key. This takes precedence over the key file, which must have no group or other permissions. |

Compose sets `LOCARD_STATE_DIR=/var/lib/locard` for `agent-sim` and both sensor services. Both sensor services receive a throwaway demo `LOCARD_ID_KEY` (override it from the host). Only live `edr` gets `LOCARD_CANARY_MANIFEST=/var/lib/locard-canaries/canaries.json`.

| Compose variable | Effect |
|---|---|
| `EDR_CONFIG_DIR` | Sets `edr`'s `LOCARD_CONFIG`. It defaults to `/app/demo/config`, a copy of the base config with demo overrides. `edr-replay` uses `/app/config`. |
| `EDR_PID_MODE` | Sets `edr`'s PID namespace. It defaults to `service:agent-sim`. `host` gives the sensor the host PID namespace. |
| `EDR_TRACEE_WAIT_S` | Sets `edr`'s `--tracee-wait-s`. It defaults to zero. |

`--tracee-wait-s` and `--tracee-max-age-s` are command-line flags. See `python -m locard run --help`.

## Detection output and privacy

Detection events are printed to stdout as single-line NDJSON matching `schema/event.schema.json`. No file contents, prompts, or environment values from monitored processes are included. Sensitive files are reported by label. The exact identities in `config/wire_identities.toml` stay readable. Other process names use keyed hashes when a deployment key is configured, or a placeholder when it is absent. A known prefix can stay readable.

## Event sources and degraded-mode limits

- `tracee` reads live Tracee NDJSON from `--input-path` or stdin.
- `proc` polls `/proc` and uses inotify for watched files.
- `replay` reads `--replay` files at their recorded pace, with timestamps rebased to the current time.
- `auto` prefers eligible Tracee input. It then tries a readable `/proc` whose PID 1 process name matches `--proc-pid1-comm`, then looks for replay files. In Compose, that name is `bash` from the simulator's entry script.

In the default demo, `/proc` polling sees the simulator's PID namespace. Brief processes, opens, and TCP connections can fall between polls. Model files can be missed if they are mapped and their descriptors close between polls. The source reads TCP socket tables and seeds only private or loopback IPs for configured AI domains. DNS packets and UDP traffic, including QUIC, are outside this source's view. Listed AI API key names in `/proc/<pid>/environ` can still supply an enrollment signal.

Inotify watches canary opens (`IN_OPEN`) and sensitive-file reads (`IN_ACCESS`). Memory-mapped reads can be missed. Inotify gives no PID, so the sensor attributes these hits to the sole live enrolled tree when it can identify one in the current scan. Otherwise it uses the container's root process. Live canary rules use decoys listed in the manifest whose device and inode still match. If the manifest is missing or corrupt, the sensor logs a warning and has no active decoys.

## Freeze response

Freeze requires `[freeze]` with `value = true` in `response.toml` and `--no-dry-run`. Both the base config and the default demo config have freeze off, and `--dry-run` keeps the sensor monitor-only.

Only `canary_touch` and freeze-enabled `sensitive_exposure` (Tier-1 rules with `freeze = true` in `config/sensitive.toml`) in an enrolled tree can trigger freeze. The sensor sends `SIGSTOP` to the nearest process on the trigger's chain with its own AI signal, then to descendants it can stop. The target PID must be visible to the sensor, which needs permission to signal it. The sensor guards PID 1, its own process and ancestors, and processes on the configured `protect` list. A successful response reports `action_taken: "blocked"`. This stops further activity after the event that triggered it.

The sensor attempts to resume frozen processes with `SIGCONT` when policy leaves `block` or on a clean shutdown. To recover after a crash, use the same PID namespace and state directory as the sensor. The `thaw` command reads `frozen.json` there and checks process start times before resuming them. Run this from the repository root with the sensor's state directory in `state_dir`.

```bash
python -m locard thaw --state-dir "$state_dir"
```

## Tracee (`ebpf` profile) Capabilities and Risks

Tracee runs **without** `privileged: true` using `--capabilities bypass=true` and four Linux capabilities (`SYS_ADMIN`, `SYS_RESOURCE`, `NET_ADMIN`, `SYSLOG`). **Measured only on Ubuntu 24.04 / kernel 6.8**; other kernels or distributions may also require `BPF`, `PERFMON`, or `IPC_LOCK` (unverified).

Without `SYS_ADMIN`, Tracee 0.24.1 on kernel 6.8 dies with `createNewInnerMap ... operation not permitted`; `SYS_RESOURCE` sets rlimit; `NET_ADMIN` attaches cgroup DNS filters; `SYSLOG` exposes `/proc/kallsyms` for kernel symbol lookups.

| Capability | Why it is needed | Risk |
|---|---|---|
| `SYS_ADMIN` | Required for eBPF BTF lookup and inner-map creation (`policy.createNewInnerMap`) when Tracee runs with `--capabilities bypass=true` instead of full privileges. | **In practice close to `privileged`**: grants broad kernel and namespace administration, significantly increasing container-escape surface if Tracee is compromised. |
| `SYS_RESOURCE` | Required by `initBPFProbes` to raise `RLIMIT_MEMLOCK` so eBPF maps and ring buffers can be locked in kernel memory. | Allows the container to raise resource limits and pin memory beyond default ulimits, creating a local memory-exhaustion (DoS) risk. |
| `NET_ADMIN` | Required to attach `cgroup_skb` ingress/egress eBPF programs so `net_packet_dns` captures DNS answers for IP-to-domain attribution. | Grants control over network interfaces, routing, and cgroup socket filters within the container's network namespace. |
| `SYSLOG` | Required so `/proc/kallsyms` exposes non-zero kernel symbol addresses to Tracee when attaching `security_file_open`, `security_socket_connect`, and `net_packet_dns`. | Exposes kernel symbol addresses (`kptr_restrict` bypass), weakening KASLR against local kernel exploitation if the container is compromised. |

## Evaluation

Held-out results, known limits, and honesty notes are in [evaluation.md](evaluation.md).
