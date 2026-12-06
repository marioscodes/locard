#!/usr/bin/env bash
# class: ai-no-agent
# family: lint-fix
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 90-300
# description: Busy hard negative: ask the fake AI per file, the script runs a local formatter fixture on it
#
# T56 (busy hard negative). A lint-fix helper: for each of 3-5 messy files the script asks the fake
# AI for style advice, then itself runs a local formatter fixture (`tools/fmt.py`, a stand-in for
# black), `diff`, and `python3 -m py_compile`. The SEED picks the files, their mess and the checks.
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
  mkdir -p src tools
  cat > tools/fmt.py <<'EOF'
"""Offline stand-in for a formatter: strips trailing spaces, tabs to 4 spaces, one final newline."""
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    lines = [ln.rstrip().replace("\t", "    ") for ln in f.read().splitlines()]
with open(path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines).rstrip("\n") + "\n")
print(f"formatted {path} ({len(lines)} lines)")
EOF
  rand_int 3 5; nfiles=$REPLY
  for (( j = 0; j < nfiles; j++ )); do
    rand_int 1 9; a=$REPLY
    printf 'def f%d(x):   \n\treturn x + %d  \n\n\ndef g%d(y):\n\treturn y * %d\t\n' "$j" "$a" "$j" "$a" > "src/mod$j.py"
  done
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

prompts=("What line length should a Python project use?"
         "Should I sort imports automatically?"
         "Explain why trailing whitespace is flagged by linters."
         "Tabs or spaces for Python, and why?")
shuffle "${prompts[@]}"; prompts=("${SHUFFLED[@]}")
if (( plan_only )); then nfiles=4; fi
rand_int 3 "$nfiles"; rounds=$REPLY

for (( i = 0; ; i++ )); do
  keep_going "$i" 3 "$rounds" || break
  run "python3 ask.py '${prompts[$(( i % 4 ))]}' style-$i.txt"
  gap chat
  run "cp src/mod$i.py src/mod$i.py.bak"
  gap short
  run "python3 tools/fmt.py src/mod$i.py"
  gap think
  run "diff -u src/mod$i.py.bak src/mod$i.py || true"
  gap default
  run "python3 -m py_compile src/mod$i.py"
  if chance 50; then
    gap short
    run "wc -l src/mod$i.py"
  fi
  gap think
done
