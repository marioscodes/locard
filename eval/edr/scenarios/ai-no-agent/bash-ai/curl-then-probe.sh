#!/usr/bin/env bash
# class: ai-no-agent
# family: bash-ai
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 45-200
# description: Hard negative: a bash script curls the fake AI, then probes the host with uname, hostname, id and env | wc -l
#
# Hard negative for lineage tau (T58): the AI client is a bash script, so the AI-connected process
# (curl) is a child of bash, and bash itself then runs system probes: `uname`, `hostname`, `id`,
# `env | wc -l` (bash -> curl, bash -> uname). Typical of a "report" or "welcome banner" script.
# The reply is written to a file and counted with `wc`, never executed. The commands are fixed by
# this script and the SEED. `env | wc -l` only counts lines: no environment value is printed.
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
rand_int 2 4; rounds=$REPLY

if (( plan_only )); then
  printf 'bash ./probe.sh\n'
  for (( i = 0; i < rounds; i++ )); do
    gap think
    printf 'curl -sS --max-time 60 -o reply.json -d @request.json\n'
    for p in "${probes[@]}"; do printf "bash -c '%s'\n" "$p"; done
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

# Pauses are drawn here (seeded) and the generated script waits with `sleep`.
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
  auth=(-H "Authorization: Bearer fake-scenario-key")
else
  printf '{"model":"%s","max_tokens":48,"messages":[{"role":"user","content":"Write a one-line welcome banner."}]}\n' \
    "$model" > request.json
  api_path="v1/messages"
  auth=(-H "x-api-key: fake-scenario-key" -H "anthropic-version: 2023-06-01")
fi

{
  cat <<'EOF'
#!/usr/bin/env bash
# Welcome-banner script: ask the AI for a banner, then print host facts around it.
set -euo pipefail
EOF
  printf 'url=%q\n' "$base/$api_path"
  printf 'auth=('; printf ' %q' "${auth[@]}"; printf ' )\n'
  printf 'probes=(\n'
  for p in "${probes[@]}"; do printf '  %q\n' "$p"; done
  printf ')\n'
  cat <<'EOF'
while read -r gap; do
  sleep "$gap"
  curl -sS --max-time 60 -o reply.json -H 'Content-Type: application/json' "${auth[@]}" -d @request.json "$url"
  for p in "${probes[@]}"; do
    bash -c "$p" > /dev/null
  done
  wc -c reply.json
done < gaps.txt
EOF
} > probe.sh

step bash ./probe.sh
pause default
