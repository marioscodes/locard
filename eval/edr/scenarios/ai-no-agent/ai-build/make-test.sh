#!/usr/bin/env bash
# class: ai-no-agent
# family: ai-build
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 60-240
# description: Busy hard negative: ask the fake AI for build advice, then the script runs make and the tests itself
#
# T56 (busy hard negative for Rule 1, lineage and the agent loop). A person's script asks the fake
# AI for text ("which compiler flags?") and then decides every command itself: `make clean`,
# `make CFLAGS=... stats` (spawns cc1, as, ld), `make test`. The model only returns text; nothing
# it says is run. Children are spaced by think-like pauses (pacing.conf) of 1 s or more.
# The SEED picks the provider/model, the number of rounds (3-5), flags, prompts and extra checks.
# `--plan-only` prints the planned commands and `pause <seconds>` lines; nothing runs, no network.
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

# gap KIND: a think pause; in --plan-only it prints the drawn seconds as `pause <s>` (uses lib.sh
# internals _draw_ms/_fmt_s so the plan shows the same kind of draw the real run makes).
gap() {
  if (( plan_only )); then _draw_ms "$1"; _fmt_s "$REPLY"; printf 'pause %s\n' "$REPLY"; else pause "$1"; fi
}
# run "COMMAND": one child command line (run through eval so pipelines are real children).
run() {
  if (( plan_only )); then printf '%s\n' "$1"; else printf '$ %s\n' "$1"; eval "$1"; fi
}

if (( ! plan_only )); then
  pick openai anthropic; provider=$REPLY
  if [[ "$provider" == openai ]]; then
    base="$(ai_endpoint api.openai.com)"; pick gpt-4o-mini gpt-4.1-mini
  else
    base="$(ai_endpoint api.anthropic.com)"; pick claude-3-5-haiku-latest claude-sonnet-4-0
  fi
  export AI_PROVIDER="$provider" AI_MODEL="$REPLY" AI_BASE="$base" AI_KEY="fake-scenario-key"
  make_c_project app
  cd app
  # ask.py: sends one prompt to the fake AI and saves the reply text. Nothing in it is executed.
  cat > ask.py <<'EOF'
import json, os, sys, urllib.request

prompt, out = sys.argv[1], sys.argv[2]
provider, model = os.environ["AI_PROVIDER"], os.environ["AI_MODEL"]
base, key = os.environ["AI_BASE"].rstrip("/"), os.environ["AI_KEY"]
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
text = reply["choices"][0]["message"]["content"] if provider == "openai" else reply["content"][0]["text"]
with open(out, "w", encoding="utf-8") as f:
    f.write(text.strip() + "\n")
print(f"{provider} reply saved ({len(text)} chars)")
EOF
fi

prompts=("Which gcc warning flags should a small C project use?"
         "Why might make rebuild everything after touching one header?"
         "Suggest test cases for a mean, min and max helper."
         "How do I make a Makefile print less noise?")
flag_sets=("-O0 -Wall" "-O1 -Wall -Wextra" "-O2 -Wall -Wextra" "-O2 -Wall -Wextra -Wshadow")
extras=("./stats 4 8 15 16 23 42" "ls -l stats" "wc -c stats" "make -n test" "./stats 7")
shuffle "${prompts[@]}"; prompts=("${SHUFFLED[@]}")
shuffle "${flag_sets[@]}"; flag_sets=("${SHUFFLED[@]}")
rand_int 3 5; rounds=$REPLY

for (( i = 0; ; i++ )); do
  keep_going "$i" 3 "$rounds" || break
  run "python3 ask.py '${prompts[$(( i % 4 ))]}' notes-$i.txt"
  gap chat
  run "make clean"
  gap short
  run "make CFLAGS='${flag_sets[$(( i % 4 ))]}' stats"
  gap think
  run "make test"
  if chance 60; then
    pick "${extras[@]}"; extra=$REPLY
    gap default
    run "$extra"
  fi
  gap think
done
