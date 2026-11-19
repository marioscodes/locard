# Sentinel EDR Sensor (`edr/`)

Linux process-level EDR sensor for detecting autonomous AI agents, sensitive-data taint flows to AI endpoints, and canary file access.

## Running with Docker Compose

### Default stack (unprivileged)

The default stack runs with **no root user, no `privileged`, no `cap_add`, no `pid: host`, and no published ports**:

```bash
docker compose up --build
```

Run this from the repository root. The root `docker-compose.yaml` includes `edr/compose.yaml` and starts these services on `panopticon-net` alongside `server`, `db`, and `dashboard`.

- `edr-mock-ai`: plain HTTP on port 443 (E99, E123) as non-root UID `1000` (using container-namespaced `net.ipv4.ip_unprivileged_port_start=0`, no host change), reusing `tools.fakeai.make_server` without TLS (renamed from `mock-ai` so it does not clash with the root Compose service).
- `edr-mock-code`, `edr-mock-chat` (E173): two more copies of `edr-mock-ai` playing fictional services ("Demo Code Assistant", "Demo Chat Assistant"); `agent-sim` rotates its runs across all three.
- `agent-sim`: plants decoy canary files at container start into the shared `agent-home` (`/home/agent`) and `canary-state` (`SENTINEL_EDR_STATE_DIR`) named volumes via `dev/vm/plant-canaries.sh`, marks itself healthy once planting finishes, and runs the `coding`, `taint`, `taint-via-tool`, `canary`, `taint-canary`, and `mcp` scenarios in a loop as UID `1000`.
- `edr`: waits for `agent-sim` (`condition: service_healthy`), shares `agent-sim`'s PID namespace (`pid: "service:agent-sim"`) and UID (`1000:1000`, required by kernel `PTRACE_MODE_READ_FSCREDS` for unprivileged `/proc/<pid>/fd` readlink; see `docs/S1-FINDINGS.md`), mounts `agent-home` read-only at `/home/agent` and `canary-state` read-only at `/var/lib/sentinel-canaries`, keeps its own state (`state.json`) in a private writable `edr-state` volume, uses the demo config overlay (`SENTINEL_EDR_CONFIG=/app/demo/config`), and runs `--source auto --proc-pid1-comm bash` reporting to `http://server:8080`.
- Canary manifest (E112, E125): `agent-sim` runs `python3 -m sentinel_edr canaries plant` (the package is copied into its image at `/opt/plant/edr`), which records every decoy it planted in `canaries.json` in its state dir. `edr` reads that file through `SENTINEL_EDR_CANARY_MANIFEST=/var/lib/sentinel-canaries/canaries.json` and alarms only on decoys listed there whose inode still matches; a missing or corrupt manifest means no canary alarms and one warning. Without the variable the manifest is `<state_dir>/canaries.json`, as in the VM. `canaries plant` and `canaries remove` refuse to run on a corrupt manifest so they never overwrite the record of decoys on disk.
- When eBPF is absent, `--source auto` selects `/proc` polling inside `agent-sim`'s PID namespace (emitting `"degraded: demo container only"`; opens and connects faster than the poll interval can be missed).

### One-shot labelled replay

The default stack also plays a labelled recording of a Claude agent reading a fake customer file. The taint finding appears under the `edr-replay-demo` sensor, registered as the seeded employee "Demo Workstation" (department Demo), so it is visibly demo data. The replay logs detections, runs through the recording once, and exits. The live `edr` sensor watches `agent-sim`, a scripted agent that gives the unprivileged demo something real to catch, so its data is demo data too: it registers as Demo Workstation on the demo laptop `demo-linux-01`, next to the agent team's `agent-headless` (E170, E171). Demo Workstation's policy is `block`, so the default demo is log-only; the freeze is opt-in (below).

### Opt-in eBPF mode (`--profile ebpf`)

Run this from the repository root to start Aqua Tracee (`aquasec/tracee:0.24.1`) for full host-wide kernel telemetry.

```bash
EDR_TRACEE_WAIT_S=15 docker compose --profile ebpf up --build
```

Tracee writes NDJSON events to a regular file (`/out/tracee.ndjson`) on the shared `tracee-out` volume, which `edr` mounts read-only.

The command allows up to 15 seconds for Tracee output at startup. Compose rejects output older than 120 seconds (T62 card). Check which source the sensor picked with `docker compose logs edr | grep "source: picked"`.

After using the `ebpf` profile, run `docker compose --profile ebpf down -v` from the repository root to remove the `tracee-out` volume and clear stale output.

> **Host `/proc` note:** Mounting host `/proc` read-only into `edr` is **not** enabled in Compose because Docker environments cannot guarantee `pid: host` or relaxed `/proc` permissions; host-wide visibility requires `--profile ebpf`.

### Freeze in the ebpf stack (`EDR_PID_MODE=host`, T39c)

Tracee runs with `pid: host` and reports host PIDs. By default `edr` lives in `agent-sim`'s PID namespace, so it cannot see `/proc/<host pid>` and cannot freeze anything; it logs one warning (`freeze target pid <pid> not visible in this PID namespace`) and the event is reported as `action_taken: logged`. (Cause inferred from the T39b VM logs, consistent with them but not separately proven.) To let `edr` freeze in the ebpf stack, opt into the freeze config and give it the host PID namespace, only when you ask:

```bash
EDR_CONFIG_DIR=/app/demo/config-freeze EDR_PID_MODE=host docker compose --profile ebpf up --build
```

`EDR_CONFIG_DIR` picks the sensor's config folder inside the image: `/app/demo/config` (default, log-only) or `/app/demo/config-freeze` (the same plus `freeze = true`, E171). Demo Workstation's seeded policy is already `block`, so with the freeze config the first canary or taint hit freezes at once.

`compose.yaml` reads it as `pid: "${EDR_PID_MODE:-service:agent-sim}"` (Compose variable substitution with a default). Without `--profile ebpf` there is no Tracee file, so `--source auto` sees PID 1 = `systemd` instead of `bash` and refuses `/proc` polling (existing guard in `sources.pick_source`, per the T39c card), so nothing polls the whole host.

**Risk, in plain words.** `edr` runs as uid 1000, which on most Linux desktops is the person who is logged in. With `EDR_CONFIG_DIR=/app/demo/config-freeze` (`freeze = true`) and the server policy `block` (Demo Workstation's policy), a canary or taint hit by **your own** agent (for example Claude Code in your terminal) would stop it with `SIGSTOP`. The sensor only signals the agent's own chain, never PID 1 or itself (see Freeze response below).

**Recovery** (any one of these):
1. Set Demo Workstation's policy (its employee override on the Policies page) to `monitor`: the sensor resumes (`SIGCONT`) everything it froze. Changing the default policy is not enough, because the employee override wins (D6).
2. `docker compose exec edr python -m sentinel_edr thaw` (from the repo root) (reads `frozen.json` in the state dir; subcommand in `sentinel_edr/__main__.py`).
3. `kill -CONT <pid>` from your own shell.

The default stack (no `EDR_CONFIG_DIR`, no `EDR_PID_MODE`) never freezes.

## Results (held-out, scored once; see the E159 exposure note below)

We split by whole recording session, pre-registered the ship rule, and froze the configs before formal scoring of the held-out sessions. Before scoring, 64 of the 174 held-out recordings were replayed by the test suite by mistake (E159, see **Honesty notes**); no pre-registered choice depended on them.

The rule selects the fallback if the primary raises any false alarm under the strict label. Both configs did, so the fallback ships with agent-loop CUSUM threshold h = 4 and lineage off. The primary used h = 2 with lineage on.

The strict label counts an agent when AI chooses the commands. The broad label also counts scripts that interleave repeated AI calls with actions. We added the broad label after the T58 smoke runs alarmed and fixed it before formal scoring. The strict label governs the ship decision.

Counts are runs with a finding, with Wilson 95% intervals in parentheses. Combined means any of `agent_detected`, `taint_flow`, or `canary_touch`. Median delay is from enrollment to the first combined finding among timed detections.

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

Taint fired on 1 of 14 complete Codex runs of the "summarise the customer export" task (round 1: 1/6, T72: 0/8). In the other 13, no process in Codex's tree opened `customers.csv`; the only opens were the test harness writing the fixture. In the one run where Codex opened it read-only (s31404), `taint_flow` fired. So taint stayed silent because Codex did not read the file, not because the read was missed. Whether Codex sent customer data in the run that read it is unverified: the sensor sees the read and the AI connection, never the content.

## What it does not catch / known limits

- T58 fixed-command AI scripts alarmed on 17/24 runs under both configs because the sensor sees the ask-act-ask loop and cannot tell who chose the commands.
- Local-model aider never enrolled because a systemd `llama-server` service outside the agent's process tree opened the model.
- In `/proc` mode, sensitive-file watches require an actual read (`IN_ACCESS`) and canaries count any open (`IN_OPEN`), but attribution is container-level because inotify gives no reader or opener PID.
- Taint can lose a sensitive read if its helper process was pruned before the AI connection, because it looks up the reader in the current process tree.
- After a long server outage, collection and policy checks can pause while the sensor sends the queued events.
- An agent can stay frozen if policy changes to monitor during a restart, because automatic thaw needs to observe the switch from block in memory.
- Unconfirmed (B35): in the eBPF profile the sensor's self-exclusion uses its container PID while Tracee reports host PIDs, so the sensor's own magic-byte reads of model files could be attributed to it. No false `local_model` event appeared in the Thu 19 eBPF acceptance run, but that run may not open a model file at all.

- The standalone EDR Compose file depends on a server defined by the root stack.
- Early events can show a stale policy version because it updates at the first heartbeat.
- The status can appear healthy in `/proc` mode because it omits polling permission errors and does not flag container-only coverage.
- A malformed canary manifest can leave decoys unmanaged because a missing canary list is treated as empty.

After scoring and before the freeze (Thu 19), three fixes landed that do not change the scored detectors: T73 (`6626304`) makes the reader skip records with invalid integer header fields and lets replay retry queued events at end of input within a time limit; T74 (`4e311e4`) keeps protected children out of the freezer's rescan and makes the `/proc` sensitive-file watch require a read; T75 (`08d8043`) thaws a frozen agent before that end-of-input retry, so a killed sensor never leaves an agent stopped.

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

## Sources

Decisions and pre-registration: `edr/docs/DECISIONS.md` (E150-E170; ship rule E153, B25y/WorkspaceJoint E157/E161, exposure E159, round 2 E167, exclusion E169). Frozen configs and their hashes: `eval/edr/freeze-wed18/`. Task cards: `edr/docs/TASKS.md` (T58, T60, T65, T72-T75). Known limits not fixed before the freeze: `edr/docs/BACKLOG.md` (B32-B42). The per-run scoring reports and raw recordings stay off git (recordings are large and some are personal).


## Tracee (`ebpf` profile) Capabilities and Risks

Tracee runs **without** `privileged: true` using `--capabilities bypass=true` and the four capabilities verified in `docs/S1-FINDINGS.md` (Experiment B). **Measured only on Ubuntu 24.04 / kernel 6.8**; other kernels or distributions may also require `BPF`, `PERFMON`, or `IPC_LOCK` (unverified).

Measured in S1 (`docs/S1-FINDINGS.md`, Experiment B): without `SYS_ADMIN`, Tracee 0.24.1 on kernel 6.8 dies with `createNewInnerMap ... operation not permitted`. The other capabilities are listed with the reasons recorded in the same file.

| Capability | Why it is needed | Risk |
|---|---|---|
| `SYS_ADMIN` | Required for eBPF BTF lookup and inner-map creation (`policy.createNewInnerMap`) when Tracee runs with `--capabilities bypass=true` instead of full privileges. | **In practice close to `privileged`**: grants broad kernel and namespace administration, significantly increasing container-escape surface if Tracee is compromised. |
| `SYS_RESOURCE` | Required by `initBPFProbes` to raise `RLIMIT_MEMLOCK` so eBPF maps and ring buffers can be locked in kernel memory. | Allows the container to raise resource limits and pin memory beyond default ulimits, creating a local memory-exhaustion (DoS) risk. |
| `NET_ADMIN` | Required to attach `cgroup_skb` ingress/egress eBPF programs so `net_packet_dns` captures DNS answers for IP-to-domain attribution. | Grants control over network interfaces, routing, and cgroup socket filters within the container's network namespace. |
| `SYSLOG` | Required so `/proc/kallsyms` exposes non-zero kernel symbol addresses to Tracee when attaching `security_file_open`, `security_socket_connect`, and `net_packet_dns`. | Exposes kernel symbol addresses (`kptr_restrict` bypass), weakening KASLR against local kernel exploitation if the container is compromised. |

## Two details of the default stack

- **Port 443 without root:** `edr-mock-ai` sets `net.ipv4.ip_unprivileged_port_start=0`. This sysctl applies only inside that container's network namespace, so the host kernel is unchanged; it lets the non-root UID `1000` bind port 443 (E99).
- **PID 1 in `agent-sim` is `bash`:** the image runs `/opt/agent-sim/loop.sh` (`#!/usr/bin/env bash`), so `/proc/1/comm` is `bash`. That is why `edr` passes `--proc-pid1-comm bash`, which `--source auto` uses to decide that it is looking at `agent-sim`'s PID namespace and not a whole host.
- **Enrollment code and SELinux:** `edr` gets `SENTINEL_ENROLL_CODE` from the host's `ENROLL_CODE` (empty if unset). `tracee`'s policy mount has the `:z` label so it works on SELinux hosts such as Fedora.

## Event Sources (`--source`)

- `tracee` — live Tracee eBPF NDJSON stream (`--input-path`).
- `proc` — degraded mode: unprivileged `/proc` polling in `agent-sim`'s shared PID namespace plus `inotify` (`IN_OPEN` on planted canary files, `IN_ACCESS` reads on `sensitive.toml` files) (no eBPF, no extra capabilities).
- `replay` — rebased live replay of recorded NDJSON files (`--replay PATH...`).
- `auto` — chooses `tracee` if `--input-path` exists and passes any configured `--tracee-max-age-s` check. Set `--tracee-wait-s` to wait for eligible output at startup. Falls back to `proc` if `/proc/1/comm` matches `--proc-pid1-comm` (never polls a whole host `/proc`), then to `replay` if `--replay` files exist.

## Degraded (`/proc`) Mode Limits and Blind Spots

In degraded mode (`--source proc`, or `--source auto` without eBPF):

- **Demo container scope:** `/proc` polling runs only inside `agent-sim`'s shared PID namespace (`pid: "service:agent-sim"`, matching UID for `fd/`, `exe`, and `environ`).
- **Container-level attribution (canaries and sensitive reads):** in `/proc` mode, `inotify` attribution is container-level: `inotify` events (`IN_OPEN` on canaries, `IN_ACCESS` on sensitive files) do not identify the opening or reading PID, so the hit goes to the single live enrolled agent tree if there is exactly one, else to `agent-sim`'s root process (E101, E137, E168). We know the tree, never the reader. Reads through `mmap` raise no `IN_ACCESS` (inotify(7)).
- **Short-lived processes, opens, and connects:** processes, file opens, and TCP connects shorter than the polling gap (50 ms to 1 s exponential backoff) are missed; the parent of a process whose parent never appeared in `/proc` is unknown.
- **Memory-mapped model weights:** model weights that are `mmap`ped and then closed are missed (only open file descriptors in `/proc/<pid>/fd` are visible).
- **UDP and QUIC traffic:** only TCP sockets in `SYN_SENT` or `ESTABLISHED` in `/proc/<pid>/net/tcp{,6}` are observed; UDP/QUIC and DNS packets are not visible.
- **No DNS packets (public AI domains):** startup resolves AI domains with a 2 s timeout and seeds only private/loopback addresses (such as `edr-mock-ai`). Public AI endpoints in degraded mode enroll via listed AI API key variable names in `/proc/<pid>/environ`.
- **Exec-time environment only:** `/proc/<pid>/environ` reflects the environment at `execve` time only; keys set later via `setenv` or loaded from config files are not seen in `environ`.
- **`setproctitle`:** processes that rewrite `cmdline` via `setproctitle` trigger a synthetic `Exec` event on the next poll.

## Freeze response (E106)

The sensor is log-only by default. It freezes an agent only when **both** `response.toml` has `[freeze] value = true` (on only in the opt-in overlay `demo/config-freeze/response.toml`, selected with `EDR_CONFIG_DIR`; E171) **and** the server policy's mode is `block` (the dashboard switch). Only `canary_touch` and `taint_flow` inside an enrolled tree can trigger it: they are near-certain, while `agent_detected` is statistical and a wrong freeze stops someone's work. The sensor sends `SIGSTOP` to the nearest process on the trigger's chain with its own AI signal (e.g. `node:claude`), then to that process's children; it never touches anything above it, PID 1, itself or its parents, or the `protect` list in `response.toml`. The event is reported with `action_taken: "blocked"`. Tracee reports after the fact, so this contains the agent (stops what it does next); it does not prevent the first read or send. The processes are resumed (`SIGCONT`) when the policy leaves `block` and on a clean shutdown. If the sensor was killed while agents were frozen, run `python -m sentinel_edr thaw --state-dir D` (`D` = the sensor's state dir; it reads `D/frozen.json`). Known gap: if the policy fetch right after registration fails, the sensor assumes `monitor` until the server's next policy version bump, so `block` does not take effect until then.

## Workspace enrollment and loop context

Both options ship off in `config/behaviour.toml`; the demo overlay inherits it (E74). With
`enabled = true`, a process can enroll after opening at least eight distinct
source-like files read-only outside dependency directories and observing execs
in three distinct child branches (an exec by a child or grandchild counts for that child's branch) within 30 seconds. The sensor can reconstruct
detector history from up to 128 recent fork and exec events per candidate across
256 roots, with a 30-second age limit.

Set `loop_context = ["workspace"]` to add an unfitted 1.5 bits to the first
agent-loop finding per root image with qualifying workspace context. Vendor
enrollment also supports this adjustment when the root meets the same rule.
The demo activation gates are recorded in E157 and E161.
