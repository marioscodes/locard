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
- `agent-sim`: plants decoy canary files at container start into the shared `agent-home` (`/home/agent`) and `canary-state` (`SENTINEL_EDR_STATE_DIR`) named volumes via `dev/vm/plant-canaries.sh`, marks itself healthy once planting finishes, and runs the `coding`, `taint`, `taint-via-tool`, `canary`, and `mcp` scenarios in a loop as UID `1000`.
- `edr`: waits for `agent-sim` (`condition: service_healthy`), shares `agent-sim`'s PID namespace (`pid: "service:agent-sim"`) and UID (`1000:1000`, required by kernel `PTRACE_MODE_READ_FSCREDS` for unprivileged `/proc/<pid>/fd` readlink; see `docs/S1-FINDINGS.md`), mounts `agent-home` read-only at `/home/agent` and `canary-state` read-only at `/var/lib/sentinel-canaries`, keeps its own state (`state.json`) in a private writable `edr-state` volume, uses the demo config overlay (`SENTINEL_EDR_CONFIG=/app/demo/config`), and runs `--source auto --proc-pid1-comm bash` reporting to `http://server:8080`.
- Canary manifest (E112, E125): `agent-sim` runs `python3 -m sentinel_edr canaries plant` (the package is copied into its image at `/opt/plant/edr`), which records every decoy it planted in `canaries.json` in its state dir. `edr` reads that file through `SENTINEL_EDR_CANARY_MANIFEST=/var/lib/sentinel-canaries/canaries.json` and alarms only on decoys listed there whose inode still matches; a missing or corrupt manifest means no canary alarms and one warning. Without the variable the manifest is `<state_dir>/canaries.json`, as in the VM. `canaries plant` and `canaries remove` refuse to run on a corrupt manifest so they never overwrite the record of decoys on disk.
- When eBPF is absent, `--source auto` selects `/proc` polling inside `agent-sim`'s PID namespace (emitting `"degraded: demo container only"`; opens and connects faster than the poll interval can be missed).

### One-shot labelled replay

The default stack also plays a labelled recording of a Claude agent reading a fake customer file. The taint finding appears under the `edr-replay-demo` sensor, registered as the seeded employee "Demo Workstation" (department Demo), so it is visibly demo data. The replay logs detections, runs through the recording once, and exits. The live `edr` sensor (watching `agent-sim`) registers as a seeded engineer's Linux laptop, `NET-LIN-011` (`netemployee11` in `server/seed/demo.sql`, default policy) (E170).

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

Tracee runs with `pid: host` and reports host PIDs. By default `edr` lives in `agent-sim`'s PID namespace, so it cannot see `/proc/<host pid>` and cannot freeze anything; it logs one warning (`freeze target pid <pid> not visible in this PID namespace`) and the event is reported as `action_taken: logged`. (Cause inferred from the T39b VM logs, consistent with them but not separately proven.) To let `edr` freeze in the ebpf stack, give it the host PID namespace, only when you ask:

```bash
EDR_PID_MODE=host docker compose -f edr/compose.yaml --profile ebpf up --build
```

`compose.yaml` reads it as `pid: "${EDR_PID_MODE:-service:agent-sim}"` (Compose variable substitution with a default). Without `--profile ebpf` there is no Tracee file, so `--source auto` sees PID 1 = `systemd` instead of `bash` and refuses `/proc` polling (existing guard in `sources.pick_source`, per the T39c card), so nothing polls the whole host.

**Risk, in plain words.** `edr` runs as uid 1000, which on most Linux desktops is the person who is logged in. With the demo's `freeze = true` and the server policy `block`, a canary or taint hit by **your own** agent (for example Claude Code in your terminal) would stop it with `SIGSTOP`. The sensor only signals the agent's own chain, never PID 1 or itself (see Freeze response below).

**Recovery** (any one of these):
1. Set the policy to `monitor` on the dashboard: the sensor resumes (`SIGCONT`) everything it froze.
2. `docker compose -f edr/compose.yaml exec edr python -m sentinel_edr thaw` (reads `frozen.json` in the state dir; subcommand in `sentinel_edr/__main__.py`).
3. `kill -CONT <pid>` from your own shell.

The default stack (no `EDR_PID_MODE`) is not affected.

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
- **No DNS packets (public AI domains):** startup resolves AI domains with a 2 s timeout and seeds only private/loopback addresses (such as `mock-ai`). Public AI endpoints in degraded mode enroll via listed AI API key variable names in `/proc/<pid>/environ`.
- **Exec-time environment only:** `/proc/<pid>/environ` reflects the environment at `execve` time only; keys set later via `setenv` or loaded from config files are not seen in `environ`.
- **`setproctitle`:** processes that rewrite `cmdline` via `setproctitle` trigger a synthetic `Exec` event on the next poll.

## Freeze response (E106)

The sensor is log-only by default. It freezes an agent only when **both** `response.toml` has `[freeze] value = true` (on only in the demo overlay, `demo/config/response.toml`) **and** the server policy's mode is `block` (the dashboard switch). Only `canary_touch` and `taint_flow` inside an enrolled tree can trigger it: they are near-certain, while `agent_detected` is statistical and a wrong freeze stops someone's work. The sensor sends `SIGSTOP` to the nearest process on the trigger's chain with its own AI signal (e.g. `node:claude`), then to that process's children; it never touches anything above it, PID 1, itself or its parents, or the `protect` list in `response.toml`. The event is reported with `action_taken: "blocked"`. Tracee reports after the fact, so this contains the agent (stops what it does next); it does not prevent the first read or send. The processes are resumed (`SIGCONT`) when the policy leaves `block` and on a clean shutdown. If the sensor was killed while agents were frozen, run `python -m sentinel_edr thaw --state-dir D` (`D` = the sensor's state dir; it reads `D/frozen.json`). Known gap: if the policy fetch right after registration fails, the sensor assumes `monitor` until the server's next policy version bump, so `block` does not take effect until then.

## Workspace enrollment and loop context

Both options ship off in `config/behaviour.toml`; the demo overlay inherits it (E74). With
`enabled = true`, a process can enroll after opening at least eight distinct
source-like files read-only outside dependency directories and observing execs
in three immediate child branches within 30 seconds. The sensor can reconstruct
detector history from up to 128 recent fork and exec events per candidate across
256 roots, with a 30-second age limit.

Set `loop_context = ["workspace"]` to add an unfitted 1.5 bits to the first
agent-loop finding per root image with qualifying workspace context. Vendor
enrollment also supports this adjustment when the root meets the same rule.
The demo activation gates are recorded in E157 and E161.
