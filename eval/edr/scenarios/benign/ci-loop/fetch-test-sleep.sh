#!/usr/bin/env bash
# class: benign
# family: ci-loop
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 90-300
# description: Busy benign: CI-like loop that fetches small JSON with curl, runs tests, sleeps, repeats
#
# T56 (busy benign negative, real :443 traffic). A CI-like loop of 3-5 rounds: `curl` a small JSON
# document from a public registry (PyPI or npm, over HTTPS), check it parses with python3, run the
# project's tests (`python3 -m pytest`, `make test`), then sleep with the real `sleep` program as a
# poller does (poll_sleep, lib.sh). The SEED picks the URLs, the round count and the extra checks.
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
# nap: a program's own sleep (the real `sleep` program in a real run), shown as a pause in the plan.
nap() {
  if (( plan_only )); then _draw_ms "$1"; _fmt_s "$REPLY"; printf 'pause %s\n' "$REPLY"; else poll_sleep "$1"; fi
}
# run "COMMAND": one child command line (run through eval so pipelines are real children).
run() {
  if (( plan_only )); then printf '%s\n' "$1"; else printf '$ %s\n' "$1"; eval "$1"; fi
}

urls=(
  "https://pypi.org/pypi/six/json"
  "https://pypi.org/pypi/toml/json"
  "https://pypi.org/pypi/idna/json"
  "https://registry.npmjs.org/ms/latest"
  "https://registry.npmjs.org/picocolors/latest"
)
shuffle "${urls[@]}"; urls=("${SHUFFLED[@]}")
rand_int 3 5; rounds=$REPLY

if (( ! plan_only )); then
  make_py_project py-app
  make_c_project c-app
fi

for (( i = 0; ; i++ )); do
  keep_going "$i" 3 "$rounds" || break
  run "curl -fsS --max-time 30 -o fetched-$i.json ${urls[$i]}"
  gap short
  run "python3 -c \"import json; d = json.load(open('fetched-$i.json')); print(sorted(d)[:3])\""
  gap default
  run "(cd py-app && python3 -m pytest -q)"
  gap think
  run "(cd c-app && make test)"
  if chance 40; then
    gap default
    run "ls -l fetched-$i.json"
  fi
  nap watch
  gap default
done
