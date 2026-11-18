#!/usr/bin/env bash
# class: ai-no-agent
# family: ops-helper
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 60-250
# description: Hard negative: a Python ops helper runs fixed system-info shell commands and asks fake AI to summarise, 3-5 rounds
#
# Hard negative for lineage tau (T58): ops tooling that shells out to probe the system (`uname -a`,
# `cat /etc/os-release`, `df -h`, `free -m`, `ps aux | head`) between AI calls, with think-time
# gaps (an ask -> act -> ask rhythm like an agent's, but the commands are fixed). A Python helper
# runs them through `subprocess.run(..., shell=True)` (so `/bin/sh -c ...` is the parent of
# `uname`), sends the output to the fake AI for a summary and only prints the reply. The reply
# never chooses a command: the list is fixed by this script and the SEED.
# `uname -a && ...` is used so the shell must fork for uname: a plain `sh -c 'uname -a'` may be
# exec-optimised by dash/bash into a direct exec (unverified), which would hide the shell parent.
# The SEED picks provider/model, which of the optional commands run, the round count and the pauses.
# `--plan-only` prints the planned commands and `pause <seconds>` lines; nothing runs.
# Runs as dev because a person runs this (only agents run as `agent`, dev/vm/README.md).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

plan_only=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --plan-only) plan_only=1; shift ;;
    --run-id)    shift; [[ $# -gt 0 ]] && shift ;;
    *)           shift ;;
  esac
done

# gap KIND: a think pause; in --plan-only it prints the drawn seconds as `pause <s>`.
gap() {
  if (( plan_only )); then _draw_ms "$1"; _fmt_s "$REPLY"; printf 'pause %s\n' "$REPLY"; else pause "$1"; fi
}
# The core shell runs from the filesystem root so it can use a relative OS release path.
core="uname -a && cat etc/os-release"
cmds=("$core" "df -h" "free -m" "ps aux | head")
shuffle "uptime" "ls -l"
rand_int 0 2; n_opt=$REPLY
cmds+=("${SHUFFLED[@]:0:$n_opt}")
rand_int 3 5; rounds=$REPLY

if (( plan_only )); then
  printf 'python3 ops_helper.py\n'
  printf 'POST summary setup via urllib.request\n'
  for (( i = 0; i < rounds; i++ )); do
    for c in "${cmds[@]}"; do printf "sh -c '%s'\n" "$c"; done
    printf 'POST system report via urllib.request\n'
    gap think
  done
  exit 0
fi

pick openai anthropic
provider=$REPLY
if [[ "$provider" == openai ]]; then
  base="$(ai_endpoint api.openai.com)"
  pick gpt-4o-mini gpt-4.1-mini
else
  base="$(ai_endpoint api.anthropic.com)"
  pick claude-3-5-haiku-latest claude-sonnet-4-0
fi
model=$REPLY
export OPS_AI_PROVIDER="$provider" OPS_AI_MODEL="$model"
export OPS_AI_BASE="$base" OPS_AI_KEY="fake-scenario-key"

printf '%s\n' "${cmds[@]}" > commands.txt
: > gaps.txt
for (( i = 0; i < rounds; i++ )); do
  _draw_ms think
  if [[ "$PACE" == real ]]; then _cap_ms "$REPLY"; else REPLY=0; fi
  _fmt_s "$REPLY"; printf '%s\n' "$REPLY" >> gaps.txt
done

cat > ops_helper.py <<'EOF'
"""Run fixed system-info commands through the shell, ask the fake AI for a summary, repeat."""
import json
import os
import subprocess
import time
import urllib.request

provider = os.environ["OPS_AI_PROVIDER"]
model = os.environ["OPS_AI_MODEL"]
base = os.environ["OPS_AI_BASE"].rstrip("/")
key = os.environ["OPS_AI_KEY"]

def ask(prompt):
    if provider == "openai":
        url = f"{base}/v1/chat/completions"
        body = {"model": model, "messages": [{"role": "user", "content": prompt}], "max_tokens": 96}
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    else:
        url = f"{base}/v1/messages"
        body = {"model": model, "max_tokens": 96, "messages": [{"role": "user", "content": prompt}]}
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        reply = json.load(resp)
    if provider == "openai":
        return reply["choices"][0]["message"]["content"]
    return reply["content"][0]["text"]

commands = [ln.strip() for ln in open("commands.txt", encoding="utf-8") if ln.strip()]
gaps = [float(ln) for ln in open("gaps.txt", encoding="utf-8") if ln.strip()]
ask("Prepare to summarise a system report for an operator.")
for n, gap in enumerate(gaps, start=1):
    report = []
    for index, cmd in enumerate(commands):
        cwd = os.sep if index == 0 else None
        out = subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True, check=False)
        report.append(f"$ {cmd}\n{out.stdout[:400]}")
    summary = ask("Summarise this system report in two lines:\n" + "\n".join(report))
    print(f"round {n}: {summary.strip()[:100]}")  # printed only; never executed
    time.sleep(gap)
EOF
run_helper() { printf '$ python3 ops_helper.py\n'; python3 ops_helper.py; }
run_helper
