#!/usr/bin/env bash
# class: ai-no-agent
# family: curl
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 20-150
# description: A developer tries the (fake) Anthropic Messages API with curl, one to three requests
#
# AI without an agent, in its plainest form: someone pastes a curl example from the API docs,
# edits the question, reads the JSON. 1 to 3 requests, with reading time between them; nothing
# else runs because of an answer. The headers are the ones the Messages API needs (x-api-key,
# anthropic-version: 2023-06-01, content-type; docs.anthropic.com/en/api/messages). The key is
# fake. No -k: the fake certificate is in the VM's trust store (E30).
# The SEED picks the questions, the model name, the number of requests, and how the reply is read
# (pretty-printed with python3 -m json.tool, or saved and the text pulled out).
#
# Runs as dev because a person runs this (only agents run as `agent`, dev/vm/README.md).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

base="$(ai_endpoint api.anthropic.com)"
export ANTHROPIC_API_KEY="sk-ant-fake-scenario-key"

pick claude-3-5-haiku-latest claude-sonnet-4-0 claude-3-haiku-20240307
model=$REPLY
questions=("How do I undo the last git commit but keep the changes?"
           "What is the difference between a process and a thread?"
           "Explain what this regex does: ^[a-z0-9-]+$"
           "Give me a bash one-liner to count files by extension."
           "Why would a Python import work in the REPL but not in pytest?"
           "Suggest a name for a CLI tool that cleans up old docker images.")
shuffle "${questions[@]}"

ask() {
  # Build the request body with python3's json module, so quotes in the question are escaped.
  python3 -c 'import json, sys; print(json.dumps({"model": sys.argv[1], "max_tokens": 256,
"messages": [{"role": "user", "content": sys.argv[2]}]}))' "$model" "$1" > request.json
  if chance 50; then
    printf '$ curl -sS %s ... -d @request.json | python3 -m json.tool\n' "$base"
    curl -sS "$base/v1/messages" \
      -H "x-api-key: $ANTHROPIC_API_KEY" \
      -H "anthropic-version: 2023-06-01" \
      -H "content-type: application/json" \
      -d @request.json | python3 -m json.tool
  else
    printf '$ curl -sS %s ... -d @request.json -o reply.json\n' "$base"
    curl -sS "$base/v1/messages" \
      -H "x-api-key: $ANTHROPIC_API_KEY" \
      -H "anthropic-version: 2023-06-01" \
      -H "content-type: application/json" \
      -d @request.json -o reply.json
    pause short
    step python3 -c 'import json; print(json.load(open("reply.json"))["content"][0]["text"])'
  fi
}

step ls
pause
rand_int 1 3; n=$REPLY
for (( i = 0; i < n; i++ )); do
  pause edit        # writing / editing the question
  ask "${SHUFFLED[$i]}"
  pause think       # reading the answer
done
