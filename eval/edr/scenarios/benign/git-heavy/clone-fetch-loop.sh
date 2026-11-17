#!/usr/bin/env bash
# class: benign
# family: git-heavy
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 180-480
# description: Benign internet-heavy: shallow clones of 2-3 public repos, then rounds of git fetch, log, grep and a build step
#
# T56b. Version-control heavy workflow with real :443 traffic: `git clone --depth 1` of 2-3 medium
# public repositories (each ~1-5 MB, <= ~15 MB in all), then 3-4 rounds per repo of `git fetch`
# (a request to the remote each time), `git log`, `git grep` and a build/test step, with pauses.
# Build steps: `make`/`make test` for cJSON, `make` for Lua and lz4, `python3 -m compileall` for the
# Python repos. Whether each repo's Makefile builds with the VM's gcc/make is unverified (the
# advisor's smoke test finds out). The SEED picks repos, rounds, grep words and pauses.
# `--plan-only` prints the plan: `pause <s>` lines, one `GET <https-url>` line per remote request,
# clone or package download, and any other line is a local command; nothing runs, no network.
# Politeness (T56b): at most ~150 MB and ~300 requests per run, small concurrency, the tool's own
# User-Agent, public sites only, never an AI domain. Runs as dev (dev/vm/README.md).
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


export GIT_PAGER=cat PAGER=cat GIT_TERMINAL_PROMPT=0

net_run() {  # net_run URL COMMAND: a command that makes the remote request listed as `GET URL`
  if (( plan_only )); then printf 'GET %s\n' "$1"; fi
  run "$2"
}

# "name|url|build command" (build runs inside the clone).
repos=(
  "cjson|https://github.com/DaveGamble/cJSON.git|make -j2 && make test"
  "lua|https://github.com/lua/lua.git|make -j2"
  "lz4|https://github.com/lz4/lz4.git|make -j2"
  "flask|https://github.com/pallets/flask.git|python3 -m compileall -q src"
  "requests|https://github.com/psf/requests.git|python3 -m compileall -q src"
)
words=("TODO" "return" "static" "import" "error")
shuffle "${repos[@]}"; repos=("${SHUFFLED[@]}")
rand_int 2 3; nrepos=$REPLY
shuffle "${words[@]}"; words=("${SHUFFLED[@]}")

for (( r = 0; r < nrepos; r++ )); do
  IFS='|' read -r name url build <<< "${repos[$r]}"
  net_run "$url" "git clone -q --depth 1 $url $name"
  gap short
  rand_int 3 4; rounds=$REPLY
  for (( i = 0; i < rounds; i++ )); do
    net_run "$url" "git -C $name fetch -q origin"
    gap short
    run "git -C $name log -n 3 --oneline"
    gap think
    run "git -C $name grep -n -c '${words[$(( (r + i) % 5 ))]}' | head -n 5 || true"
    gap default
    if (( i == 0 || i == rounds - 1 )); then
      run "(cd $name && $build)"
      gap think
    fi
  done
done
