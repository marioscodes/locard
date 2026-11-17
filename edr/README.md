# Sentinel EDR Sensor (`edr/`)

Linux process-level EDR sensor for detecting autonomous AI agents, sensitive-data taint flows to AI endpoints, and canary file access.

## Running with Docker Compose

### Default stack (unprivileged)

The default stack runs with **no root user, no `privileged`, no `cap_add`, no `pid: host`, and no published ports**:

```bash
docker compose -f edr/compose.yaml up --build
```

The root `docker-compose.yaml` joins these services via `include: [edr/compose.yaml]` so `docker compose up --build` starts them on `panopticon-net` alongside `server`, `db`, and `dashboard`.

- `edr-mock-ai`: plain HTTP on port 443 (E99, E123) as non-root UID `1000` (using container-namespaced `net.ipv4.ip_unprivileged_port_start=0`, no host change), reusing `tools.fakeai.make_server` without TLS (renamed from `mock-ai` so it does not clash with the root Compose service).
- `agent-sim`: plants decoy canary files at container start into the shared `agent-home` (`/home/agent`) and `canary-state` (`SENTINEL_EDR_STATE_DIR`) named volumes via `dev/vm/plant-canaries.sh`, marks itself healthy once planting finishes, and runs the `coding`, `taint`, `taint-via-tool`, `canary`, and `mcp` scenarios in a loop as UID `1000`.
- `edr`: waits for `agent-sim` (`condition: service_healthy`), shares `agent-sim`'s PID namespace (`pid: "service:agent-sim"`) and UID (`1000:1000`, required by kernel `PTRACE_MODE_READ_FSCREDS` for unprivileged `/proc/<pid>/fd` readlink; see `docs/S1-FINDINGS.md`), mounts `agent-home` read-only at `/home/agent` and `canary-state` read-only at `/var/lib/sentinel-canaries`, keeps its own state (`state.json`) in a private writable `edr-state` volume, uses the demo config overlay (`SENTINEL_EDR_CONFIG=/app/demo/config`), and runs `--source auto --proc-pid1-comm bash` reporting to `http://server:8080`.
- Canary manifest (E112, E125): `agent-sim` runs `python3 -m sentinel_edr canaries plant` (the package is copied into its image at `/opt/plant/edr`), which records every decoy it planted in `canaries.json` in its state dir. `edr` reads that file through `SENTINEL_EDR_CANARY_MANIFEST=/var/lib/sentinel-canaries/canaries.json` and alarms only on decoys listed there whose inode still matches; a missing or corrupt manifest means no canary alarms and one warning. Without the variable the manifest is `<state_dir>/canaries.json`, as in the VM. `canaries plant` and `canaries remove` refuse to run on a corrupt manifest so they never overwrite the record of decoys on disk.
- When eBPF is absent, `--source auto` selects `/proc` polling inside `agent-sim`'s PID namespace (emitting `"degraded: demo container only"`; opens and connects faster than the poll interval can be missed).

### Opt-in eBPF mode (`--profile ebpf`)

To run Aqua Tracee (`aquasec/tracee:0.24.1`) for full host-wide kernel telemetry (picked automatically by `--source auto` via `--input-path /out/tracee.ndjson`):

```bash
docker compose -f edr/compose.yaml --profile ebpf up --build
```

Tracee writes NDJSON events to a regular file (`/out/tracee.ndjson`) on the shared `tracee-out` volume, which `edr` mounts read-only.

> **Host `/proc` note:** Mounting host `/proc` read-only into `edr` is **not** enabled in Compose because Docker environments cannot guarantee `pid: host` or relaxed `/proc` permissions; host-wide visibility requires `--profile ebpf`.

## Tracee (`ebpf` profile) Capabilities and Risks

Tracee runs **without** `privileged: true` using `--capabilities bypass=true` and the four capabilities verified in `docs/S1-FINDINGS.md` (Experiment B). **Measured only on Ubuntu 24.04 / kernel 6.8**; other kernels or distributions may also require `BPF`, `PERFMON`, or `IPC_LOCK` (unverified).

| Capability | Why it is needed | Risk |
|---|---|---|
| `SYS_ADMIN` | Required for eBPF BTF lookup and inner-map creation (`policy.createNewInnerMap`) when Tracee runs with `--capabilities bypass=true` instead of full privileges. | **In practice close to `privileged`**: grants broad kernel and namespace administration, significantly increasing container-escape surface if Tracee is compromised. |
| `SYS_RESOURCE` | Required by `initBPFProbes` to raise `RLIMIT_MEMLOCK` so eBPF maps and ring buffers can be locked in kernel memory. | Allows the container to raise resource limits and pin memory beyond default ulimits, creating a local memory-exhaustion (DoS) risk. |
| `NET_ADMIN` | Required to attach `cgroup_skb` ingress/egress eBPF programs so `net_packet_dns` captures DNS answers for IP-to-domain attribution. | Grants control over network interfaces, routing, and cgroup socket filters within the container's network namespace. |
| `SYSLOG` | Required so `/proc/kallsyms` exposes non-zero kernel symbol addresses to Tracee when attaching `security_file_open`, `security_socket_connect`, and `net_packet_dns`. | Exposes kernel symbol addresses (`kptr_restrict` bypass), weakening KASLR against local kernel exploitation if the container is compromised. |

## Event Sources (`--source`)

- `tracee` — live Tracee eBPF NDJSON stream (`--input-path`).
- `proc` — degraded mode: unprivileged `/proc` polling in `agent-sim`'s shared PID namespace plus `inotify` (`IN_OPEN`) on planted canary files (no eBPF, no extra capabilities).
- `replay` — rebased live replay of recorded NDJSON files (`--replay PATH...`).
- `auto` — chooses `tracee` if `--input-path` exists, else `proc` if `/proc/1/comm` matches `--proc-pid1-comm` (never polls a whole host `/proc`), else `replay` if `--replay` files exist.

## Degraded (`/proc`) Mode Limits and Blind Spots

In degraded mode (`--source proc`, or `--source auto` without eBPF):

- **Demo container scope:** `/proc` polling runs only inside `agent-sim`'s shared PID namespace (`pid: "service:agent-sim"`, matching UID for `fd/`, `exe`, and `environ`).
- **Container-level canary attribution:** in degraded mode, canary attribution is by container (`inotify` `IN_OPEN` events do not identify the opening PID, so canary opens are attributed to `agent-sim`'s root process).
- **Short-lived processes, opens, and connects:** processes, file opens, and TCP connects shorter than the polling gap (50 ms to 1 s exponential backoff) are missed; the parent of a process whose parent never appeared in `/proc` is unknown.
- **Memory-mapped model weights:** model weights that are `mmap`ped and then closed are missed (only open file descriptors in `/proc/<pid>/fd` are visible).
- **UDP and QUIC traffic:** only TCP sockets in `SYN_SENT` or `ESTABLISHED` in `/proc/<pid>/net/tcp{,6}` are observed; UDP/QUIC and DNS packets are not visible.
- **No DNS packets (public AI domains):** startup resolves AI domains with a 2 s timeout and seeds only private/loopback addresses (such as `mock-ai`). Public AI endpoints in degraded mode enroll via listed AI API key variable names in `/proc/<pid>/environ`.
- **Exec-time environment only:** `/proc/<pid>/environ` reflects the environment at `execve` time only; keys set later via `setenv` or loaded from config files are not seen in `environ`.
- **`setproctitle`:** processes that rewrite `cmdline` via `setproctitle` trigger a synthetic `Exec` event on the next poll.
