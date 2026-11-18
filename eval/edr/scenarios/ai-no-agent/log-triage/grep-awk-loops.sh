#!/usr/bin/env bash
# class: ai-no-agent
# family: log-triage
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 60-240
# description: Busy hard negative: ask the fake AI about a log, then the script runs grep/awk/sort pipelines itself
#
# T56 (busy hard negative). Log triage: the script writes a seeded application log, asks the fake
# AI which errors matter, then runs its own loops of `grep`, `awk`, `sort`, `uniq` pipelines over
# the log (several real children per pipeline). The SEED picks the log, patterns and round count.
# Children are spaced by think-like pauses (pacing.conf) of 1 s or more; the model only returns
# text and nothing it says is run. `--plan-only` prints the planned commands and `pause <seconds>`
# lines; nothing runs, no network. Runs as dev because a person runs this (dev/vm/README.md).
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
  # A seeded application log: 300-600 lines of `DAY HH:MM LEVEL service message`.
  levels=(INFO INFO INFO WARN ERROR DEBUG)
  services=(api db cache auth queue)
  msgs=("request done" "slow query" "timeout talking to upstream" "login failed" "retry scheduled" "disk almost full")
  rand_int 300 600; lines=$REPLY
  for (( j = 0; j < lines; j++ )); do
    rand_int 0 23; h=$REPLY; rand_int 0 59; m=$REPLY
    pick "${levels[@]}"; lv=$REPLY; pick "${services[@]}"; sv=$REPLY; pick "${msgs[@]}"
    printf '2026-01-01 %02d:%02d %s %s %s\n' "$h" "$m" "$lv" "$sv" "$REPLY"
  done > app.log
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

prompts=("Which log levels should page someone at night?"
         "How do I find the noisiest service in a log file?"
         "What is a sensible way to rank repeated errors?")
shuffle "${prompts[@]}"; prompts=("${SHUFFLED[@]}")
patterns=(ERROR WARN "timeout" "login failed" "slow query" "disk almost full")
shuffle "${patterns[@]}"; patterns=("${SHUFFLED[@]}")
rand_int 3 5; rounds=$REPLY

for (( i = 0; ; i++ )); do
  keep_going "$i" 3 "$rounds" || break
  p="${patterns[$(( i % 6 ))]}"
  run "python3 ask.py '${prompts[$(( i % 3 ))]}' advice-$i.txt"
  gap chat
  run "grep -c '$p' app.log || true"
  gap short
  run "grep '$p' app.log | awk '{print \$4}' | sort | uniq -c | sort -rn | head -n 5 || true"
  gap think
  run "grep '$p' app.log | awk '{split(\$2, t, \":\"); n[t[1]]++} END {for (h in n) print h, n[h]}' | sort -n | tail -n 3 || true"
  if chance 50; then
    gap default
    run "awk '\$3 == \"ERROR\" {c[\$4]++} END {for (s in c) print s, c[s]}' app.log | sort -k2 -rn"
  fi
  gap think
done
