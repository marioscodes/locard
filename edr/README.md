# Sentinel EDR Sensor

Python 3.11 (standard library only) endpoint detection sensor for AI agents on Linux.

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
