#!/usr/bin/env bash
# class: ai-no-agent
# family: python
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 45-240
# description: Hard negative: long-lived notebook kernel asks fake AI and runs ! shell cells via bash -c
#
# Hard negative for the agent-loop detector: a long-lived Python "notebook kernel" asks the
# fake AI between cells and executes `!` shell commands through `bash -c <cmd>`. Unlike an
# autonomous agent, a person feeds fixed notebook cells one by one with reading pauses.
# The SEED picks the cell subset and order, the AI provider (OpenAI, Anthropic, or Gemini
# shape), and the model. `--plan-only` prints the planned `bash -c <cmd>` cell commands.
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

cell_pool=(
  'ls -la'
  'head -n 12 inventory/pricing.py'
  'wc -l inventory/*.py tests/*.py'
  'python3 -c "import inventory.pricing as p; print(p.total([(4, 30.0)]))"'
  'grep -rn TODO inventory'
  'sort -u README.md'
  'pip list --disable-pip-version-check'
)
shuffle "${cell_pool[@]}"
rand_int 3 6; n_cells=$REPLY
planned_cells=("${SHUFFLED[@]:0:$n_cells}")

if (( plan_only )); then
  for cmd in "${planned_cells[@]}"; do
    printf "bash -c '%s'\n" "$cmd"
  done
  exit 0
fi

pick openai anthropic gemini
provider=$REPLY
case "$provider" in
  openai)    base="$(ai_endpoint api.openai.com)";                    pick gpt-4o-mini gpt-4.1-mini ;;
  anthropic) base="$(ai_endpoint api.anthropic.com)";                 pick claude-3-5-haiku-latest claude-sonnet-4-0 ;;
  gemini)    base="$(ai_endpoint generativelanguage.googleapis.com)"; pick gemini-2.0-flash gemini-1.5-flash ;;
esac
model=$REPLY
export NB_AI_BASE="$base" NB_AI_KEY="fake-scenario-key"

make_py_project inventory
step cd inventory

cat > notebook_kernel.py <<'EOF'
"""Long-lived notebook kernel: asks fake AI about each cell and runs ! commands via bash -c."""
import json
import os
import subprocess
import sys
import urllib.request

provider, model = sys.argv[1], sys.argv[2]
base = os.environ["NB_AI_BASE"].rstrip("/")
key = os.environ["NB_AI_KEY"]


def ask(prompt):
    if provider == "openai":
        url = f"{base}/v1/chat/completions"
        body = {"model": model, "messages": [{"role": "user", "content": prompt}], "max_tokens": 96}
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    elif provider == "anthropic":
        url = f"{base}/v1/messages"
        body = {"model": model, "max_tokens": 96, "messages": [{"role": "user", "content": prompt}]}
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"}
    else:
        url = f"{base}/v1beta/models/{model}:generateContent"
        body = {"contents": [{"role": "user", "parts": [{"text": prompt}]}]}
        headers = {"x-goog-api-key": key, "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


for line in sys.stdin:
    cmd = line.strip()
    if not cmd:
        continue
    reply = ask(f"Notebook cell next step for command: {cmd}")
    res = subprocess.run(["bash", "-c", cmd], check=False)
    print(f"cell={cmd} rc={res.returncode} ai_bytes={len(json.dumps(reply))}", flush=True)
EOF

printf '$ python3 notebook_kernel.py %s %s\n' "$provider" "$model"
{
  for cmd in "${planned_cells[@]}"; do
    pause think
    printf '%s\n' "$cmd"
    pause chat
  done
} | python3 notebook_kernel.py "$provider" "$model"
