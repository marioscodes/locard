#!/usr/bin/env bash
# class: ai-no-agent
# family: python
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 60-300
# description: Tricky case: a terminal chat with the (fake) AI, several questions, no actions between
#
# Hard case for the agent detectors: the SAME process asks the AI again and again (like an
# agent's loop), but nothing is ever executed because of an answer: a person reads the reply and
# types the next question. A long-lived python3 chat client (stdlib only, keeps the history like
# real chat clients) reads questions from its standard input. The "person" is a subshell of this
# script that writes a question, then waits with lib.sh pause (no process started: think time is
# invisible, as with a real person typing) and writes the next one. Between 3 and 8 questions,
# until the session's target length.
# The SEED picks the provider (OpenAI, Anthropic or Gemini API shape, all served by the fake
# endpoint, E26), the model name and the questions. Endpoints come from lib.sh ai_endpoint (R4).
#
# Runs as dev because a person runs this (only agents run as `agent`, dev/vm/README.md).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

pick openai anthropic gemini
provider=$REPLY
case "$provider" in
  openai)    base="$(ai_endpoint api.openai.com)";                    pick gpt-4o-mini gpt-4.1-mini ;;
  anthropic) base="$(ai_endpoint api.anthropic.com)";                 pick claude-3-5-haiku-latest claude-sonnet-4-0 ;;
  gemini)    base="$(ai_endpoint generativelanguage.googleapis.com)"; pick gemini-2.0-flash gemini-1.5-flash ;;
esac
model=$REPLY
export CHAT_BASE_URL="$base" CHAT_API_KEY="fake-scenario-key"

cat > chat.py <<'EOF'
"""Minimal terminal chat client: one line in, one answer out, history kept (stdlib only)."""
import json
import os
import sys
import urllib.request

provider, model = sys.argv[1], sys.argv[2]
base = os.environ["CHAT_BASE_URL"].rstrip("/")
key = os.environ["CHAT_API_KEY"]
history = []


def post(url, body, headers):
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


def ask(question):
    history.append({"role": "user", "content": question})
    if provider == "openai":
        r = post(f"{base}/v1/chat/completions", {"model": model, "messages": history},
                 {"Authorization": f"Bearer {key}"})
        answer = r["choices"][0]["message"]["content"]
    elif provider == "anthropic":
        r = post(f"{base}/v1/messages", {"model": model, "max_tokens": 512, "messages": history},
                 {"x-api-key": key, "anthropic-version": "2023-06-01"})
        answer = r["content"][0]["text"]
    else:
        contents = [{"role": "user" if m["role"] == "user" else "model", "parts": [{"text": m["content"]}]}
                    for m in history]
        r = post(f"{base}/v1beta/models/{model}:generateContent", {"contents": contents},
                 {"x-goog-api-key": key})
        answer = r["candidates"][0]["content"]["parts"][0]["text"]
    history.append({"role": "assistant", "content": answer})
    return answer


print(f"chat ({provider}, {model}). Ctrl-D to quit.", flush=True)
while True:
    print("> ", end="", flush=True)
    line = sys.stdin.readline()
    if not line:
        break
    question = line.strip()
    if question:
        print(question, flush=True)
        print(ask(question), flush=True)
print("bye", flush=True)
EOF

questions=("What does 'git rebase --onto' do?"
           "Can you give an example with three branches?"
           "How is that different from cherry-pick?"
           "What's a good way to structure a small Flask app?"
           "Should config live in env vars or a file?"
           "Explain Python's GIL in two sentences."
           "When would I use asyncio instead of threads?"
           "What does EXPLAIN ANALYZE show in Postgres?"
           "Why is my index not used for LIKE '%foo'?"
           "Write a haiku about flaky tests.")
shuffle "${questions[@]}"
rand_int 3 8; n=$REPLY

step ls
pause short
printf '$ python3 chat.py %s %s\n' "$provider" "$model"
{
  pause                                   # typing the first question
  for (( i = 0; ; i++ )); do
    keep_going "$i" 3 "$n" || break
    printf '%s\n' "${SHUFFLED[$i]}"
    pause chat                            # read the reply, type the next question
  done
} | python3 chat.py "$provider" "$model"
