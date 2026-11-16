# SPIKE S1 Findings: Unprivileged Compose & Minimal-Cap Tracee

Environment tested `[measured]`: Ubuntu 24.04 VM (`s1-spike`), kernel `6.8.0-149-generic`, Docker `29.1.3`, Docker Compose `2.40.3`, `aquasec/tracee:0.24.1`, `kernel.yama.ptrace_scope = 1`, AppArmor `docker-default (enforce)`.

---

## Experiment A — Unprivileged `/proc` via `pid: "service:agent-sim"`

**Setup** `[measured]`: `spike/s1/exp_a/docker-compose.yml` + `probe.py`. `agent-sim` (`python:3.11-slim`) loops spawning a child `python3` that opens `/tmp/sim.txt` and calls `connect_ex(("1.1.1.1", 80))`. `edr` runs with `pid: "service:agent-sim-*"`, no `privileged`, no `cap_add`, no `pid: host`.

| `/proc/<pid>/...` | `edr` root vs `sim` root | `edr` 1000 vs `sim` 1000 | `edr` root vs `sim` 1000 | `edr` 1000 vs `sim` root |
|---|---|---|---|---|
| `stat`, `cmdline`, `status`, `net/tcp`, `net/tcp6` | OK | OK | OK | OK |
| `fd/` (listdir) | OK | OK | OK (3–5 fds) | `PermissionError` (errno 13) |
| `fd/<n>` (readlink) | OK | OK | `PermissionError` (errno 13) | — (dir blocked) |
| `exe`, `cwd` (readlink) | OK | OK | `PermissionError` (errno 13) | `PermissionError` (errno 13) |
| `environ` (read) | OK | OK | `PermissionError` (errno 13) | `PermissionError` (errno 13) |

- **AppArmor & Yama** `[measured]`: Testing `edr-root` vs `agent-sim-1000` with `security_opt: [apparmor=unconfined]` (`ptrace_scope=1`) AND with `docker-default` + `sysctl kernel.yama.ptrace_scope=0` produced the **exact same** `PermissionError` (errno 13) on `environ`, `exe`, `cwd`, `fd/<n>`.
- **Why** `[documented: kernel/ptrace.c]`: `PTRACE_MODE_READ_FSCREDS` requires matching UID/GID or `CAP_SYS_PTRACE` (dropped by Docker default). `root` can `listdir(fd/)` via `CAP_DAC_OVERRIDE`, but still fails `readlink(fd/*)` across UIDs.
- **Takeaway for T25/T30** `[verified]`: `edr` and `agent-sim` **must share the same UID** (e.g. both `root` or both `1000:1000`) for unprivileged `/proc` polling (including `fd/*` readlink) to work with zero `cap_add`.

---

## Experiment B — Tracee Opt-In Minimal `cap_add` Set

**Setup** `[measured]`: `aquasec/tracee:0.24.1` with `--pid=host`, `--cgroupns=host`, `-v /etc/os-release:/etc/os-release-host:ro`, `-v edr/tracee:/policies:ro`, `edr/tracee/policy.yaml` (6 events), NO `privileged`.

1. **Without `--capabilities bypass=true`** `[measured]`:
   - 7 caps (`SYS_ADMIN, BPF, PERFMON, SYS_RESOURCE, SYS_PTRACE, NET_ADMIN, IPC_LOCK`) → **fatal**: `capabilities.(*Capabilities).Specific: could not set capabilities: operation not permitted`.
   - Adding `SETPCAP` still failed with the same error.
   - Adding `SYSLOG` + `DAC_READ_SEARCH` (9 caps, no `bypass=true`) succeeded and emitted all 6 events.
2. **With `--capabilities bypass=true`**, ablation from 9 caps (`spike/s1/exp_b/ablate.sh`) `[measured]`:
   - Drop `BPF`, `PERFMON`, `SYS_PTRACE`, `IPC_LOCK`, or `DAC_READ_SEARCH` → **all 6 events still emitted** (with `option:parse-arguments,exec-hash=dev-inode`).
   - Drop `SYS_ADMIN` → **fatal**: `policy.createNewInnerMap: could not find BTF id 211: operation not permitted`.
   - Drop `SYS_RESOURCE` → **fatal**: `initBPFProbes: error setting rlimit: operation not permitted`.
   - Drop `NET_ADMIN` → runs, but `net_packet_dns` **missing**: `libbpf: prog 'cgroup_skb_egress': failed to attach to cgroup: Operation not permitted` (and `cgroup_skb_ingress`).
   - Drop `SYSLOG` → runs, but `security_file_open`, `security_socket_connect`, `net_packet_dns` **missing** (only `sched_process_*` emitted); debug log: `failed to attach event ... sock_alloc_file: symbol.(*KernelSymbolTable).GetSymbolByName: symbol not found` (`/proc/kallsyms` addresses are zeroed without `CAP_SYSLOG`).
3. **Minimal 4-cap set verified** `[measured]`: `[SYS_ADMIN, SYS_RESOURCE, NET_ADMIN, SYSLOG]` + `--capabilities bypass=true` emitted **all 6 events**: `sched_process_exit` (30), `sched_process_fork` (38), `sched_process_exec` (11), `security_file_open` (223), `security_socket_connect` (11), `net_packet_dns` (8).
4. **Mounts & `security_opt`** `[measured]`:
   - Required: `/etc/os-release:/etc/os-release-host:ro` (otherwise entrypoint aborts: `LIBBPFGO_OSRELEASE_FILE` missing), policy dir, output dir.
   - **Not required**: `security_opt` (`apparmor`/`seccomp` unconfined), `/sys/kernel/security`, `/sys/kernel/debug`, `/boot`, `/lib/modules` (missing `/boot/config-*` only logs a `KConfig` warning).
   - Note `[unverified]`: older kernels (< 5.11) or non-Ubuntu distros may still need `IPC_LOCK` or `BPF`/`PERFMON` if `SYS_ADMIN` is restricted; `dev/vm` is kernel 6.8.

---

## Experiment C — Tracee Output: FIFO vs Shared File

**Setup** `[measured]`: `spike/s1/exp_c/test_fifo.sh` with 1 Tracee container (4 caps + `bypass=true`), host FIFO verified by inode (`1049044 fifo` in both host and `alpine`).

- **C1 (FIFO, reader absent at start)** `[measured]`: Tracee stayed `running=1` for 8s without error; when a reader attached at 8s, it received 5 lines immediately. (Note `[unverified]`: whether Tracee blocks on `open(O_WRONLY)` before/after eBPF attach vs buffers in Go was not measured.)
- **C2 (FIFO, reader reads 5 lines then closes, then new reader attaches)** `[measured]`: Tracee stayed `running=1` (`exit=0`, no fatal log); a second reader attached 3s later and immediately received lines (`877` bytes).
- **C3 (FIFO, slow reader `sleep 1s`/line)** `[measured]`: Reader got 6 lines cleanly; Tracee stayed `running=1` with no error logs. (Note `[unverified]`: sustained backpressure beyond the 64 KB pipe buffer will block `write()` or drop ring-buffer events; lost-event counters were not queried via `--server metrics`.)
- **C4 (Regular file on shared volume `json:/shared/tracee.ndjson`)** `[measured]`: Wrote 115 lines (26 KB) in 8s with no reader; decoupled from reader speed/restarts.
- **Recommendation** `[verified]`: Use a **regular file on a shared Docker volume** (`json:/out/tracee.ndjson`) for T25 (`edr` tails it). Simpler and immune to reader-stall backpressure; only add rotation/truncation if long runs matter.

---

## Recommended Compose Snippets for T25 / T30

```yaml
services:
  agent-sim:
    build: ./agent-sim
    # Same UID as edr (default root, or both 1000:1000) for /proc/<pid>/fd readlink

  edr:
    build: ./edr
    pid: "service:agent-sim"   # unprivileged default (E88): no cap_add, no privileged
    volumes:
      - tracee-out:/out:ro     # used when --profile ebpf is active

  tracee:
    image: aquasec/tracee:0.24.1
    profiles: ["ebpf"]
    pid: host
    cgroup: host
    cap_add: [SYS_ADMIN, SYS_RESOURCE, NET_ADMIN, SYSLOG]
    volumes:
      - /etc/os-release:/etc/os-release-host:ro
      - ./edr/tracee:/policies:ro
      - tracee-out:/out
    command:
      - --capabilities
      - bypass=true
      - --policy
      - /policies/policy.yaml
      - --output
      - json:/out/tracee.ndjson
      - --output
      - option:parse-arguments,exec-hash=dev-inode

volumes:
  tracee-out:
```
