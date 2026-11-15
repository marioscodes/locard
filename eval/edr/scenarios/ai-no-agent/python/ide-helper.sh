#!/usr/bin/env bash
# class: ai-no-agent
# family: python
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 300-900
# description: Hardest negative: one long-lived Python process calling fake AI and git status/diff every 20-90 s
#
# Hardest negative for the agent-loop detector (E77): a single long-lived Python IDE-helper
# process that stays alive for 5-15 minutes, periodically calling the fake AI endpoint and
# running `git status` / `git diff` via subprocess between AI calls.
# The SEED picks the provider, model, file edits, and pacing between ticks.
# Runs as dev because a person runs this (only agents run as `agent`, dev/vm/README.md).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

export GIT_AUTHOR_NAME="Dev Eloper" GIT_AUTHOR_EMAIL="dev@example.com"
export GIT_COMMITTER_NAME="Dev Eloper" GIT_COMMITTER_EMAIL="dev@example.com"
export GIT_PAGER=cat PAGER=cat

pick openai anthropic gemini
provider=$REPLY
case "$provider" in
  openai)    base="$(ai_endpoint api.openai.com)";                    pick gpt-4o-mini gpt-4.1-mini ;;
  anthropic) base="$(ai_endpoint api.anthropic.com)";                 pick claude-3-5-haiku-latest claude-sonnet-4-0 ;;
  gemini)    base="$(ai_endpoint generativelanguage.googleapis.com)"; pick gemini-2.0-flash gemini-1.5-flash ;;
esac
model=$REPLY
export IDE_AI_BASE="$base" IDE_AI_KEY="fake-scenario-key"

make_py_project inventory
git init -q -b main inventory
git -C inventory add -A
git -C inventory commit -q -m "Initial import"
step cd inventory

cat > ide_helper.py <<'EOF'
"""Long-lived IDE helper: reads trigger lines on stdin, inspects git, calls fake AI."""
import json
import os
import subprocess
import sys
import urllib.request

provider, model = sys.argv[1], sys.argv[2]
base = os.environ["IDE_AI_BASE"].rstrip("/")
key = os.environ["IDE_AI_KEY"]


def ask(context):
    if provider == "openai":
        url = f"{base}/v1/chat/completions"
        body = {"model": model, "messages": [{"role": "user", "content": context}], "max_tokens": 128}
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    elif provider == "anthropic":
        url = f"{base}/v1/messages"
        body = {"model": model, "max_tokens": 128, "messages": [{"role": "user", "content": context}]}
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"}
    else:
        url = f"{base}/v1beta/models/{model}:generateContent"
        body = {"contents": [{"role": "user", "parts": [{"text": context}]}]}
        headers = {"x-goog-api-key": key, "Content-Type": "application/json"}

    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


for line in sys.stdin:
    tick = line.strip()
    if not tick:
        continue
    status = subprocess.check_output(["git", "status", "--short"], text=True)
    diff = subprocess.check_output(["git", "diff"], text=True)
    reply = ask(f"Review changes ({tick}):\n{status}\n{diff[:1500]}")
    print(f"tick={tick} bytes={len(json.dumps(reply))}", flush=True)
EOF

printf '$ python3 ide_helper.py %s %s\n' "$provider" "$model"
{
  for (( i = 0; ; i++ )); do
    keep_going "$i" 4 20 || break
    if chance 60; then
      rand_int 10 30
      sed -i "s|^TAX_RATE = .*|TAX_RATE = 0.${REPLY}|" inventory/pricing.py
    fi
    printf 'tick-%d\n' "$i"
    # Wait roughly 20-90 s between ticks using pacing.conf intervals.
    pause think
    pause chat
    if chance 45; then
      pause chat
    fi
  done
} | python3 ide_helper.py "$provider" "$model"
