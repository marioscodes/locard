#!/usr/bin/env bash
# class: ai-no-agent
# family: python
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 20-120
# description: A developer runs a small Python script that asks the (fake) OpenAI API once
#
# The main source of false alarms (docs/RATIONALE.md, E24-E26): AI used WITHOUT an agent. A
# person writes notes, runs a stdlib-only script that sends them to the chat completions API
# once, reads the answer, maybe saves it. One request, one reply, no tool runs because of it.
# The endpoint comes from lib.sh ai_endpoint (edr/config/ai_domains.toml, R4) and is passed the
# way the OpenAI SDK takes it, in OPENAI_BASE_URL; it resolves through real DNS to the fake
# server (E26, E31). The key is fake; the fake server doesn't check it.
# The SEED picks the script's name, the task, the model name, and the small steps around the call.
#
# Runs as dev because a person runs this (only agents run as `agent`, dev/vm/README.md).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

OPENAI_BASE_URL="$(ai_endpoint api.openai.com)"
export OPENAI_BASE_URL OPENAI_API_KEY="sk-fake-scenario-key"

pick summarize.py ask.py release_notes.py explain_log.py
script=$REPLY
pick gpt-4o-mini gpt-4.1-mini gpt-4o
model=$REPLY

cat > "$script" <<'EOF'
"""Send a text file to the chat completions API once and print the answer (stdlib only)."""
import json
import os
import sys
import urllib.request

base = os.environ["OPENAI_BASE_URL"].rstrip("/")
key = os.environ["OPENAI_API_KEY"]
task, path, model = sys.argv[1], sys.argv[2], sys.argv[3]

with open(path, encoding="utf-8") as f:
    text = f.read()

body = {
    "model": model,
    "messages": [
        {"role": "system", "content": "You are a concise assistant for a software team."},
        {"role": "user", "content": f"{task}\n\n{text}"},
    ],
    "max_tokens": 300,
}
req = urllib.request.Request(
    f"{base}/v1/chat/completions",
    data=json.dumps(body).encode(),
    headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
)
with urllib.request.urlopen(req, timeout=60) as resp:
    reply = json.load(resp)
print(reply["choices"][0]["message"]["content"])
EOF

# The input: a few lines picked by the SEED.
lines=("Fixed the login timeout on slow networks." "Moved the cache to a separate service."
       "Upgraded the test runner." "Dropped support for the old config format."
       "ERROR db pool exhausted after 30s" "WARN retrying request 3 of 5"
       "Added CSV export to the reports page." "Renamed the billing module.")
shuffle "${lines[@]}"
rand_int 3 6
printf '%s\n' "${SHUFFLED[@]:0:$REPLY}" > notes.txt

pick "Summarize these notes in three bullet points." "Write release notes from this list." \
     "What could cause these log lines?" "Turn this into a short status update."
task=$REPLY

step ls
pause short
if chance 60; then step cat notes.txt; pause think; fi
# Exactly one request. Sometimes the answer is also kept in a file.
if chance 40; then
  printf '$ python3 %s ... | tee answer.txt\n' "$script"
  python3 "$script" "$task" notes.txt "$model" | tee answer.txt
  pause think
  step wc -w answer.txt
else
  step python3 "$script" "$task" notes.txt "$model"
  pause think
fi
if chance 30; then pause short; step ls -l; fi
