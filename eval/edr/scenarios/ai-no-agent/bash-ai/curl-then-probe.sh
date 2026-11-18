#!/usr/bin/env bash
# class: ai-no-agent
# family: bash-ai
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 45-200
# description: Hard negative: a bash tool asks fake AI, then probes the host with uname, hostname, id and env | wc -l
#
# The Bash tool uses a Python HTTP client that starts the probe shell after the request.
# The reply is written to a file and counted with wc. Bash and the SEED choose the commands.
# `env | wc -l` only counts lines: no environment value is printed.
# The SEED picks provider/model, the optional probes, the number of rounds (2-4) and the pauses.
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

# Probes run after every AI call. The first four are always there; the rest are picked by the SEED.
core_probes=("uname -srm" "hostname" "id -un" "env | wc -l")
opt_pool=("uname -n" "id -g" "pwd" "date +%s" "nproc")
shuffle "${opt_pool[@]}"
rand_int 0 2; n_opt=$REPLY
probes=("${core_probes[@]}" "${SHUFFLED[@]:0:$n_opt}")
printf -v probe_script '%s; ' "${probes[@]}"
probe_script+=:
rand_int 2 4; rounds=$REPLY

if (( plan_only )); then
  printf 'python3 probe.py\n'
  for (( i = 0; i < rounds; i++ )); do
    gap think
    printf 'POST request.json via urllib.request\n'
    printf "bash -ec '%s'\n" "$probe_script"
    printf 'wc -c reply.json\n'
  done
  gap default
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

# Pauses are drawn here (seeded) and the Python client sleeps between rounds.
: > gaps.txt
for (( i = 0; i < rounds; i++ )); do
  _draw_ms think
  if [[ "$PACE" == real ]]; then _cap_ms "$REPLY"; else REPLY=0; fi
  _fmt_s "$REPLY"; printf '%s\n' "$REPLY" >> gaps.txt
done

if [[ "$provider" == openai ]]; then
  printf '{"model":"%s","messages":[{"role":"user","content":"Write a one-line welcome banner."}],"max_tokens":48}\n' \
    "$model" > request.json
  api_path="v1/chat/completions"
else
  printf '{"model":"%s","max_tokens":48,"messages":[{"role":"user","content":"Write a one-line welcome banner."}]}\n' \
    "$model" > request.json
  api_path="v1/messages"
fi

cat > probe.py <<'EOF'
"""Request a banner, then run the fixed Bash probes from the connected process."""
from pathlib import Path
import subprocess
import sys
import time
import urllib.request

provider, url, probes = sys.argv[1:]
headers = {"Content-Type": "application/json"}
if provider == "openai":
    headers["Authorization"] = "Bearer fake-scenario-key"
else:
    headers.update({"x-api-key": "fake-scenario-key", "anthropic-version": "2023-06-01"})

request = urllib.request.Request(url, data=Path("request.json").read_bytes(), headers=headers)
for gap in Path("gaps.txt").read_text().splitlines():
    time.sleep(float(gap))
    with urllib.request.urlopen(request, timeout=60) as response:
        Path("reply.json").write_bytes(response.read())
    subprocess.run(["bash", "-ec", probes], stdout=subprocess.DEVNULL, check=True)
    subprocess.run(["wc", "-c", "reply.json"], check=True)
EOF

step python3 probe.py "$provider" "${base%/}/$api_path" "$probe_script"
pause default
