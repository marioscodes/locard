# Record a desktop session

Record two sessions of about 30 minutes each on your Linux laptop. Do normal development work in both. The recordings help measure false alarms, with and without an active AI agent.

## Before recording

Use Docker Engine on the laptop, with the daemon running and your user in the `docker` group. You also need `jq`, `python3`, and a kernel with BTF. Run from the repo root as your own user so the files go to your home directory. Docker Desktop uses a separate kernel, so `check` warns if that context is active.

```bash
dev/record/desktop-session.sh check
```

Tracee runs in a privileged container. It records process starts with command-line arguments, paths of opened files, outgoing connection attempts, and DNS activity across the machine. Close private tabs and chats. Lock or close password managers. Keep secrets off the command line. Leave `EXEC_ENV` unset so Tracee skips capturing process environment variables.

## Record your sessions

First, work without an active AI agent. An active agent runs commands or edits files on its own. Inline completion and chat that only answers questions are fine. If you run an active agent during this session, tell the maintainer so it can be relabeled.

```bash
dev/record/desktop-session.sh start --who yourname --apps "vscode,firefox,git,docker" --minutes 30
```

For the other session, use your usual agent on a real task and add its name with `--agent`. If you use `--notes`, keep it to the agent version and a short task description. Keep prompts, code, and secrets out of the notes.

```bash
dev/record/desktop-session.sh start --who yourname --apps "vscode,firefox,git,docker" --minutes 30 \
  --agent cursor --notes "cursor VERSION, refactor the settings page"
```

Replace `yourname`, the app list, and `VERSION` with your own values. `--who` and `--agent` accept lowercase letters, digits, and hyphens, with a limit of 20 characters. Type `yes` at the confirmation prompt.

About a minute into each session, run this in another terminal. It checks the newest recording by default. It should print `all six event types present`. If it prints `missing: ...`, stop the session and tell the maintainer.

```bash
dev/record/desktop-session.sh verify
```

`start` keeps its terminal busy until the time expires. It then stops Tracee and packs the recording. To finish early, run `dev/record/desktop-session.sh stop` in another terminal. Wait for it to finish packing before closing the original terminal. Pressing Ctrl-C during recording leaves Tracee running.

## Send the archives

The recorder prints the archive path, size, and SHA-256 checksum. By default it saves the archive in `~/recordings/`. It uses `.tar.zst` when `zstd` is installed and `.tar.gz` otherwise. Each archive contains the raw events and the session metadata. To pack the newest session again, run `dev/record/desktop-session.sh pack`. Packing reports missing event types and still writes the archive.

The archives stay on your laptop until you share them. Send one archive per session directly to the maintainer. Keep raw recordings out of git, shared drives, and group chats.
