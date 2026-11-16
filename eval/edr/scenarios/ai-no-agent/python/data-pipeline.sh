#!/usr/bin/env bash
# class: ai-no-agent
# family: python
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 45-200
# description: Hard negative: Python data pipeline summarises fixture CSV with fake AI and runs CLI tools
#
# Hard negative for lineage and the agent-loop detector: a data-processing script calls the
# fake AI to summarise a generated fixture CSV (`orders.csv`) and spawns standard CLI tools
# (`sort`, `gzip`, `sed`, `awk`, `cut`, `wc`, `head`) as subprocesses on the files.
# The SEED picks the subset and order of CLI tool steps, the fake CSV rows, and the AI
# provider/model. `--plan-only` prints the planned commands without running them or using the network.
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

tool_pool=(
  "cut -d, -f2,4 orders.csv"
  "sort -t, -k2,2 orders.csv"
  "awk -F, 'NR>1 {sum+=\$4} END {print sum}' orders.csv"
  "sed -n '1,10p' orders.csv"
  "gzip -kf orders.csv"
  "wc -l orders.csv"
  "head -n 6 orders.csv"
)
shuffle "${tool_pool[@]}"
rand_int 3 5; n_steps=$REPLY
planned_tools=("${SHUFFLED[@]:0:$n_steps}")

if (( plan_only )); then
  printf 'python3 pipeline.py\n'
  for cmd in "${planned_tools[@]}"; do
    printf '%s\n' "$cmd"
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
export PIPE_AI_BASE="$base" PIPE_AI_KEY="fake-scenario-key"

printf '%s\n' "${planned_tools[@]}" > pipeline_plan.txt

write_fixture_csv() {
  local rows i region sku qty price
  rand_int 15 25; rows=$REPLY
  printf 'order_id,region,sku,qty,unit_price\n' > orders.csv
  for (( i = 1; i <= rows; i++ )); do
    pick north south east west; region=$REPLY
    pick SKU-A1 SKU-B2 SKU-C3 SKU-D4; sku=$REPLY
    rand_int 1 20; qty=$REPLY
    pick 9.50 14.00 22.50 35.00; price=$REPLY
    printf 'ORD-%04d,%s,%s,%d,%s\n' "$i" "$region" "$sku" "$qty" "$price" >> orders.csv
  done
}
write_fixture_csv

cat > pipeline.py <<'EOF'
"""Summarise a fixture CSV with the fake AI and run planned CLI tools on it."""
import json
import os
import shlex
import subprocess
import sys
import urllib.request

provider, model, plan_path = sys.argv[1], sys.argv[2], sys.argv[3]
base = os.environ["PIPE_AI_BASE"].rstrip("/")
key = os.environ["PIPE_AI_KEY"]

with open("orders.csv", encoding="utf-8") as f:
    sample = "".join(f.readlines()[:8])

prompt = f"Summarize these fixture order rows in one short note:\n{sample}"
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
print("summary_bytes=", len(json.dumps(reply)))

with open(plan_path, encoding="utf-8") as f:
    cmds = [ln.strip() for ln in f if ln.strip()]

for cmd in cmds:
    res = subprocess.run(shlex.split(cmd), capture_output=True, text=True, check=True)
    first = res.stdout.splitlines()[0] if res.stdout.splitlines() else "ok"
    print(f"{cmd} -> {first}")
EOF

for (( i = 0; ; i++ )); do
  keep_going "$i" 1 3 || break
  if (( i > 0 )); then
    pause edit
    write_fixture_csv
  fi
  pause short
  step python3 pipeline.py "$provider" "$model" pipeline_plan.txt
  pause think
done
