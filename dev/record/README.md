# Record a desktop session (for teammates)

We need a recording of a person doing normal developer work, to check that the sensor does **not** raise false alarms on it. You record **two sessions of about 30 minutes each** of your own work with the same tool we use everywhere (Tracee): one without an active AI agent, one with your usual agent.

## Who can run it
- A **Linux** laptop with **Docker** and **jq** installed, your user in the `docker` group (don't use sudo: files would go to root's home), and a kernel with BTF (`ls /sys/kernel/btf/vmlinux` shows a file).
- Not macOS, not Windows.
- Run everything from the repo root.

> **Before you start**
> 1. The Docker daemon is running (`docker info` works; on most distros `sudo systemctl start docker`).
> 2. `dev/record/desktop-session.sh check` passes.
> 3. About one minute after `start`, run `dev/record/desktop-session.sh verify` in another terminal. It must print `all six event types present`. If it prints `missing: ...` (for example `security_file_open`), stop the session and tell Marios: the recording would be useless.
>
> Docker Desktop (context `desktop-linux`) and rootless Docker: Tracee probably cannot watch your real kernel from there (Desktop runs containers in its own VM). Unverified; use Docker Engine. `check` warns about Docker Desktop.

## Privacy checklist (read before you start)
The recording lists, for the whole machine: every program started **with its arguments**, every file opened (names, not contents), every network connection.
- Lock or close password managers; close private chats and personal tabs.
- Don't type secrets on a command line during the session.
- **Session 1: no active AI agent.** An *active agent* runs commands or edits files by itself (Claude Code, Copilot agent mode, Cursor agent, Aider, Codex CLI...). Inline code completion and chat panels that only answer questions are fine, in both sessions. If you used an active agent in session 1 anyway, tell Marios; he will relabel it.
- **Session 2: your usual agent**, on real work. Never write prompts or code into `--notes` (see below).
- You can stop any time. The file stays on your laptop until you send it.

## Do this, twice (about 30 minutes each)
Work as you normally do: your editor with its extensions, the browser, git, docker, a terminal. Don't act out anything special.

```bash
dev/record/desktop-session.sh start --who yourname --apps "vscode,firefox,git,docker" --minutes 30
# ... work normally, in other windows ...
dev/record/desktop-session.sh stop      # optional, in another terminal: finish early
```

Session 2 is the same command plus `--agent` (its name, e.g. `cursor`, `claude-code`) and `--notes` (the agent's version and a one-line description of the task, nothing else):
```bash
dev/record/desktop-session.sh start --who yourname --apps "vscode,firefox,git,docker" --minutes 30 \
  --agent cursor --notes "cursor 1.2, refactor the settings page"
```
`--agent` is 1-20 characters of `a-z 0-9 -`. **Never put prompts or code in `--notes`.**

`start` keeps its terminal busy until the time is up, then stops Tracee and packs the archive by itself (it prints the file at the end). Don't Ctrl-C it: that leaves Tracee running. After an early `stop` you can close the `start` terminal (otherwise it waits until the planned time and packs the same files again, which is harmless).
`--who` is 1-20 characters of `a-z 0-9 -`. `stop` finishes early and packs; to pack again later run `dev/record/desktop-session.sh pack`. Two sessions on the same day are fine (the name has the time).

The script prints the archive name (`desktop-NAME-DATE.tar.zst` or `.tar.gz`; agent sessions have `-agent-` in it), its size and SHA-256.

`verify [NAME]` counts events per type in the newest (or named) recording; it exits 3 when a type is missing. `pack` runs it first and shows the result, but still packs.

## Sending it
Send the archive printed last (one per session, so two in total) to **Marios directly** (message or e-mail him). Not git, not a shared drive, not a chat group. Raw recordings never go in git.
