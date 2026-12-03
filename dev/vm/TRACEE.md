# Recording with Tracee

Tracee (eBPF) records what processes do in the dev VM: which programs start, which files they open, where they connect. The EDR sensor's detectors are built and tuned by **replaying these recordings** on the laptop, so the VM is only needed to record.

Use the VM for the commands on this page. For laptop recordings of normal development work, see [Record a desktop session](../record/README.md). Tracee needs root and can see processes across the machine where it runs.

**Most recordings are scripted:** see [SCENARIOS.md](SCENARIOS.md). That runner labels every session itself (`driver: "script"`). This page covers Tracee itself and recording by hand.

| File | What it is |
|---|---|
| `dev/vm/tracee.sh` | Start, stop and inspect recordings. Runs **inside the VM**. |
| [Tracee policy](../../edr/tracee/policy.yaml) | Which events Tracee records. The `tracee` service in [edr/compose.yaml](../../edr/compose.yaml) uses the same file. |
| `dev/vm/vm.sh fetch` | Copies recordings from the VM to `edr/recordings/` on the laptop. |

Tracee version: `aquasec/tracee:0.24.1`, pinned. Don't change it mid-week: event fields differ between versions, and recordings from two versions may not replay the same way.

## Quick start

Everything runs from the laptop; `vm.sh tracee …` runs `tracee.sh` inside the VM for you.

```bash
./dev/vm/vm.sh sync                    # copy the repo into the VM (after every change to tracee.sh or policy.yaml)
./dev/vm/vm.sh tracee check            # BTF, Docker, policy; downloads the image once (needs the network)
./dev/vm/vm.sh tracee record smoke 20  # record 20 seconds
./dev/vm/vm.sh fetch                   # → edr/recordings/
```

Run `check` once with the network on. After that, recording works with `NET_RESTRICT=1`.

Inside the VM (`vm.sh ssh`, as `dev`, never with `sudo`) the same commands are `cd ~/panopticon && ./dev/vm/tracee.sh …`.

## Commands

| Command | Does |
|---|---|
| `check` | Checks BTF, Docker access and the policy file, and downloads the image if it's missing |
| `record NAME [SECONDS]` | Starts recording to `~/recordings/NAME.ndjson`. With `SECONDS`, stops by itself; otherwise run `stop` |
| `status` | Recording or not, number of events, file size, list of recordings |
| `tail` | Last 20 events: event, process, PID, parent PID |
| `stop` | Stops recording and writes the end time into the session file |

Only one recording runs at a time. `record` refuses to overwrite an existing name.

Settings: `TRACEE_IMAGE`, `REC_DIR` (default `~/recordings`), `EXEC_ENV=1` (see Privacy).

## What gets recorded

| Event | Used for |
|---|---|
| `sched_process_fork` | Process tree: a new process and its parent at spawn time |
| `sched_process_exec` | Process tree: the program a process runs (an exec keeps the PID) |
| `sched_process_exit` | Process tree: the process is gone (its PID can be reused) |
| `security_file_open` | Taint sources, canary files, model files |
| `security_socket_connect` | Connections to AI endpoints |
| `net_packet_dns` | DNS answers, to turn an IP into a domain |

The policy has **no filters**: every process, every event of these six types. All filtering happens in Python, so one recording can be replayed against any version of the detectors. The cost is size: `security_file_open` is very noisy, so keep sessions short (a few minutes).

Output options: `parse-arguments` (readable arguments instead of raw numbers) and `exec-hash=dev-inode` (a hash of each program, so a renamed binary is still recognized).

## Each session gives two files

| File | Contents |
|---|---|
| `NAME.ndjson` | One JSON event per line, as Tracee wrote it. Large; never committed (`.gitignore`). |
| `NAME.meta.json` | Name, start and end time, kernel, Tracee image, output options, `label`, `notes`. Small. |

**Fill in `label` after every session** (`benign` or `attack`) and say in `notes` what you did. Evaluation splits recordings by whole session (60 / 20 / 20), and without labels those numbers are meaningless.

Suggested names: `benign-01`, `benign-02`, … and `attack-<scenario>-01`, e.g. `attack-taint-01`, `attack-canary-01`. Small labelled excerpts that tests use go in `eval/edr/`. Full recordings stay in `edr/recordings/`.

## Recording a session

1. Laptop: `./dev/vm/vm.sh tracee record benign-01`
2. `./dev/vm/vm.sh ssh` and do the session. Run AI agents and red-team scripts **as `agent`** (`sudo -iu agent`), unless the scenario is deliberately testing escalation (see `README.md` in this folder).
3. Laptop: `./dev/vm/vm.sh tracee stop`
4. Laptop: `./dev/vm/vm.sh fetch`, then set `label` and `notes` in `edr/recordings/benign-01.meta.json`, and add `"driver": "human"` so hand sessions are told apart from scripted ones (E25 reports them separately).

Snapshot the VM before attack sessions (`vm.sh stop && vm.sh snapshot before-attack && vm.sh start`).

## Privacy

- **Environment variables are not recorded by default.** Enrollment needs the *names* of AI key variables, but Tracee can only record names together with their values. `EXEC_ENV=1` turns it on with a warning. Use it only with throwaway test keys, and never copy such a recording into git or `eval/`.
- Recordings contain file paths, command lines and the domains processes connect to. Keep them on your laptop and in the VM, not in shared drives or chats.
- The sensor emits detection payloads. Raw Tracee recordings stay local. See the [sensor wire schemas](../../edr/schema/README.md).

## What a recording looks like

Checked on 14 Nov with Tracee 0.24.1 on kernel 6.8.0-149 (`smoke`: 20 s, 1160 events, 1.4 MB, all six types present; `security_file_open` was 73% of it).

- **One JSON object per line.** Top-level fields include `timestamp`, `eventName`, `processName`, `processId`, `parentProcessId`, `hostProcessId`, `hostParentProcessId`, `threadStartTime`, `processEntityId`, `parentEntityId`, `executable`, `containerId`, `args`.
- **`timestamp` and `threadStartTime` are nanoseconds since 1970 (UTC).** `jq '.timestamp/1e9 | todate'` turns one into a date.
- **`args` is a list, not a dict:** `[{"name": "pathname", "type": "string", "value": "/etc/hosts"}, …]`.
- **Ports in addresses are strings** (`"sin_port": "443"`), because of `parse-arguments`.

What each event gives you:

| Event | Useful `args` |
|---|---|
| `sched_process_fork` | `parent_pid`, `parent_start_time`, `child_pid`, `start_time` (start times as ISO strings with nanoseconds) |
| `sched_process_exec` | `pathname`, `argv` (list), `interpreter_pathname`, `dev` + `inode` + `ctime` |
| `sched_process_exit` | `exit_code`, `signal_code`, `process_group_exit` |
| `security_file_open` | `pathname`, `flags` (e.g. `O_RDONLY\|O_CLOEXEC`), `dev`, `inode` |
| `security_socket_connect` | `remote_addr`: `sa_family` (`AF_INET`, `AF_INET6`, `AF_UNIX`) with `sin_addr`/`sin_port`, `sin6_addr`/`sin6_port` or `sun_path` |
| `net_packet_dns` | `proto_dns`: `QR` (0 = question, 1 = answer), `questions[].name`, `answers[]` with `type` and `IP` |

**IP → domain works:** in `smoke`, curl's DNS answer for `example.com` listed `172.66.147.243`, and its next `security_socket_connect` went to `172.66.147.243:443`. Also note that most connects are `AF_UNIX` (local sockets, e.g. `/var/run/docker.sock`), and that `tracee.sh`'s own `docker` commands appear in every recording.

## When something goes wrong

| Problem | Fix |
|---|---|
| `check` says BTF missing | The kernel lacks `/sys/kernel/btf/vmlinux`. The Ubuntu 24.04 cloud kernel has it; don't change kernels. |
| `docker: not usable` | Log out of the VM and back in (the `docker` group applies at login), or run `newgrp docker`. |
| `record` says Tracee exited | Read the log it printed. Usually an unknown event name (check against `policy.yaml`) or a flag this version doesn't accept. |
| `already recording` | A previous recording is still running: `tracee.sh stop`. If it's stuck: `docker rm -f panopticon-tracee`. |
| Can't delete a recording | Tracee writes as root: `sudo rm ~/recordings/NAME.*` |
| Disk filling up | `status` shows sizes. Delete old recordings in the VM after `fetch`. |
| `check` can't download the image | The VM was started with `NET_RESTRICT=1`. Restart without it, run `check`, then restart restricted. |
