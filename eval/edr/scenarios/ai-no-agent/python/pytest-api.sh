#!/usr/bin/env bash
# class: ai-no-agent
# family: python
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 60-300
# description: Hard negative: pytest rounds where one test calls the fake AI and another spawns git
#
# Hard negative for the agent-loop detector (E77): a single `python3 -m pytest` process
# connects to the fake AI endpoint (enrolling the tree) and also spawns `git` subprocesses in
# another test, repeated across 2-5 dev rounds.
# The SEED picks the provider, model, edits between test runs, and number of rounds.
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
export AI_TEST_PROVIDER="$provider" AI_TEST_MODEL="$model"
export AI_TEST_BASE="$base" AI_TEST_KEY="fake-scenario-key"

make_py_project inventory
git init -q -b main inventory
git -C inventory add -A
git -C inventory commit -q -m "Initial import"
step cd inventory

cat > tests/test_ai_client.py <<'EOF'
import json
import os
import urllib.request


def test_fake_ai_completion_roundtrip():
    provider = os.environ["AI_TEST_PROVIDER"]
    model = os.environ["AI_TEST_MODEL"]
    base = os.environ["AI_TEST_BASE"].rstrip("/")
    key = os.environ["AI_TEST_KEY"]
    if provider == "openai":
        url = f"{base}/v1/chat/completions"
        body = {"model": model, "messages": [{"role": "user", "content": "ping"}], "max_tokens": 32}
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        expected_key = "choices"
    else:
        url = f"{base}/v1/messages"
        body = {"model": model, "max_tokens": 32, "messages": [{"role": "user", "content": "ping"}]}
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"}
        expected_key = "content"
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.load(resp)
    assert expected_key in data and data[expected_key]
EOF

cat > tests/test_git_metadata.py <<'EOF'
import subprocess


def test_git_head_and_status():
    head = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], text=True).strip()
    assert len(head) >= 7
    status = subprocess.check_output(["git", "status", "--porcelain"], text=True)
    assert isinstance(status, str)
EOF

step python3 -m pytest -q
pause think

for (( i = 0; ; i++ )); do
  keep_going "$i" 2 5 || break
  pause edit
  rand_int 1 9
  printf '\n\ndef test_extra_subtotal_%d():\n    assert %d > 0\n' "$i" "$REPLY" >> tests/test_pricing.py
  pause short
  step python3 -m pytest -q
  pause think
done
