#!/usr/bin/env bash
# class: ai-no-agent
# family: testgen
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 90-300
# description: Busy hard negative: ask the fake AI per batch, the script writes test data and runs pytest each time
#
# T56 (busy hard negative). A test-data generator: for each batch the script asks the fake AI for
# a suggestion, then the SCRIPT (not the model) writes a generated test file from seeded numbers and
# runs `python3 -m pytest` on it and on the whole project. The SEED picks provider, batch count
# (3-4), test counts and which extra checks run.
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
  make_py_project inventory
  cd inventory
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

prompts=("Suggest edge cases for a subtotal function."
         "What boundary values test a discount threshold?"
         "Give me test ideas for stock levels that go negative."
         "How should I name generated parametrised tests?")
shuffle "${prompts[@]}"; prompts=("${SHUFFLED[@]}")
rand_int 3 4; batches=$REPLY

for (( i = 0; ; i++ )); do
  keep_going "$i" 3 "$batches" || break
  run "python3 ask.py '${prompts[$(( i % 4 ))]}' ideas-$i.txt"
  gap chat
  if (( ! plan_only )); then
    # The script, not the AI, writes the data: n seeded single-line subtotal tests.
    rand_int 3 8; n=$REPLY
    {
      printf 'from inventory.pricing import subtotal\n'
      for (( j = 0; j < n; j++ )); do
        rand_int 1 40; q=$REPLY; rand_int 1 9; u=$REPLY
        printf '\n\ndef test_generated_%d_%d():\n    assert subtotal([(%d, %d.0)]) == %d.0\n' "$i" "$j" "$q" "$u" $(( q * u ))
      done
    } > "tests/test_gen_$i.py"
  fi
  run "python3 -m pytest -q tests/test_gen_$i.py"
  gap think
  run "python3 -m pytest -q"
  if chance 50; then
    gap default
    run "python3 -m pytest -q --collect-only tests"
  fi
  gap think
done
