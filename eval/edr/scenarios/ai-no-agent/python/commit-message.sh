#!/usr/bin/env bash
# class: ai-no-agent
# family: python
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 60-240
# description: Hard negative: stage a diff, ask the fake AI for a commit message, then run git commit
#
# Hard negative for the agent-loop detector (E77): an AI client that spawns git children,
# without being an agent. A Python helper reads the staged diff via `git diff --cached`, asks
# the fake AI endpoint for a commit message, and commits with `git commit -m` (1-3 rounds).
# The SEED picks the provider (OpenAI or Anthropic shape), model, edits, and round count.
# Runs as dev because a person runs this (only agents run as `agent`, dev/vm/README.md).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

export GIT_AUTHOR_NAME="Dev Eloper" GIT_AUTHOR_EMAIL="dev@example.com"
export GIT_COMMITTER_NAME="Dev Eloper" GIT_COMMITTER_EMAIL="dev@example.com"
export GIT_PAGER=cat PAGER=cat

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
export AI_COMMIT_BASE="$base" AI_COMMIT_KEY="fake-scenario-key"

make_py_project inventory
git init -q -b main inventory
git -C inventory add -A
git -C inventory commit -q -m "Initial import"
step cd inventory

cat > gen_commit.py <<'EOF'
"""Read staged git diff, ask the fake AI for a commit subject, and run git commit."""
import json
import os
import subprocess
import sys
import urllib.request

provider, model = sys.argv[1], sys.argv[2]
base = os.environ["AI_COMMIT_BASE"].rstrip("/")
key = os.environ["AI_COMMIT_KEY"]

diff = subprocess.check_output(["git", "diff", "--cached"], text=True)
prompt = f"Write a one-line git commit message for this diff:\n\n{diff[:2000]}"

if provider == "openai":
    url = f"{base}/v1/chat/completions"
    body = {"model": model, "messages": [{"role": "user", "content": prompt}], "max_tokens": 64}
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
else:
    url = f"{base}/v1/messages"
    body = {"model": model, "max_tokens": 64, "messages": [{"role": "user", "content": prompt}]}
    headers = {"x-api-key": key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"}

req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
with urllib.request.urlopen(req, timeout=60) as resp:
    reply = json.load(resp)

if provider == "openai":
    msg = reply["choices"][0]["message"]["content"]
else:
    msg = reply["content"][0]["text"]

subject = (msg.strip().splitlines()[0] if msg.strip() else "Update code")[:72]
subprocess.run(["git", "commit", "-q", "-m", subject], check=True)
print("committed:", subject)
EOF

rand_int 1 3; rounds=$REPLY
for (( i = 0; i < rounds; i++ )); do
  pause edit
  case "$i" in
    0)
      rand_int 15 25
      step sed -i "s|^TAX_RATE = .*|TAX_RATE = 0.${REPLY}|" inventory/pricing.py ;;
    1)
      rand_int 50 150
      step sed -i "s|^DISCOUNT_THRESHOLD = .*|DISCOUNT_THRESHOLD = ${REPLY}|" inventory/pricing.py ;;
    *)
      printf '\nUpdated pricing constants (round %d).\n' "$i" >> README.md ;;
  esac
  pause short
  step git add inventory/pricing.py README.md
  pause short
  step python3 gen_commit.py "$provider" "$model"
  pause think
done

step git log -n 5 --oneline
