#!/usr/bin/env bash
# class: benign
# family: human-shell
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 180-360
# description: Type an inventory maintenance session into an interactive shell
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

if [[ "${1:-}" != --plan-only ]]; then
  export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_PAGER=cat
  export GIT_AUTHOR_NAME="Desk Developer" GIT_COMMITTER_NAME="Desk Developer"
  export GIT_AUTHOR_EMAIL="dev@example.invalid" GIT_COMMITTER_EMAIL="dev@example.invalid"
  mkdir desk-shell
  cd desk-shell
  make_py_project inventory
  printf '.pytest_cache/\n__pycache__/\n' > inventory/.gitignore
  printf 'test:\n\tpython3 -m pytest -q\n' > inventory/Makefile
  git init -q -b main inventory
  git -C inventory add .
  git -C inventory commit -qm 'Import inventory tools'
fi

python3 - "${1:-}" <<'PY'
import errno
import math
import os
import pty
import random
import re
import select
import signal
import sys
import time

rng = random.Random(int(os.environ.get("SEED", "0")))
module = rng.choice(["pricing", "stock"])
commands = ["ls", "cd inventory", "ls -a", "cat README.md", "git status --short"]
commands += rng.sample([
    "grep -rn 'def ' inventory", f"cat inventory/{module}.py",
    "ls tests", "git log --oneline -4", "cat pyproject.toml",
    "git ls-files", "cat Makefile",
], 5)
commands += [
    "make test",
    f"sed -i '1s|[.]\"\"\"$| for the order desk.\"\"\"|' inventory/{module}.py",
    "git diff", "git diff --check", "python3 -m pytest -q",
    f"git add inventory/{module}.py", "git diff --cached --stat",
    f"git commit -m 'Clarify {module} module documentation'",
    "git status --short", "git show --stat --oneline HEAD",
]
readback = rng.sample(["git log -2 --oneline", "git status --branch --short",
                       "git show --format=short HEAD", "ls -l inventory"], 4)

# The card specifies the median, clipping and typing range. Sigma 0.9 leaves
# occasional long reading gaps. Keep adding review commands until the session
# reaches its time budget, reserving headroom for actual command execution.
def schedule(command):
    pause = min(60, max(1, round(rng.lognormvariate(math.log(6), 0.9), 2)))
    typing = [rng.uniform(0.04, 0.20) for _ in command + "\n"]
    return command, pause, typing

while True:
    plan = [schedule(command) for command in commands]
    elapsed = sum(pause + sum(typing) for _, pause, typing in plan)
    for command in readback:
        if elapsed >= 185:
            break
        entry = schedule(command)
        plan.append(entry)
        _, pause, typing = entry
        elapsed += pause + sum(typing)
    if 185 <= elapsed <= 325:
        break

if sys.argv[1] == "--plan-only":
    print("bash --noprofile --norc -i")
    for command, pause, _ in plan:
        print(f"pause {pause:.2f}\n{command}")
    print("exit")
    sys.exit()

def interrupted(signum, frame):
    raise SystemExit(128 + signum)

signal.signal(signal.SIGTERM, interrupted)
signal.signal(signal.SIGINT, interrupted)
pid, terminal = pty.fork()
if pid == 0:
    os.environ.pop("PROMPT_COMMAND", None)
    os.environ.update(PS1="desk-ready[$?]> ", TERM="dumb", HISTFILE="desk.history")
    os.execvp("bash", ["bash", "--noprofile", "--norc", "-i"])

prompt = re.compile(rb"desk-ready\[(\d+)\]> $")

def read_prompt():
    output = b""
    deadline = time.monotonic() + 20
    while select.select([terminal], [], [], max(0, deadline - time.monotonic()))[0]:
        chunk = os.read(terminal, 4096)
        if not chunk:
            break
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        output = (output + chunk)[-256:]
        match = prompt.search(output)
        if match:
            return int(match[1])
    raise RuntimeError("interactive shell did not return to its prompt")

paced = os.environ.get("PACE") != "0"
try:
    read_prompt()
    for command, pause, typing in plan:
        if paced:
            time.sleep(pause)
        for byte, delay in zip((command + "\n").encode(), typing):
            if paced:
                time.sleep(delay)
            os.write(terminal, bytes([byte]))
        status = read_prompt()
        if status:
            raise RuntimeError(f"{command!r} exited with status {status}")
    os.write(terminal, b"exit\n")
    try:
        while os.read(terminal, 4096):
            pass
    except OSError as exc:
        # Linux PTY masters report EIO once the slave closes.
        if exc.errno != errno.EIO:
            raise
finally:
    os.close(terminal)
    os.waitpid(pid, 0)
PY
