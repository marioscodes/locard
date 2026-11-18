#!/usr/bin/env bash
# class: benign
# family: git-make
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 90-300
# description: Busy benign: shallow git clone of a small public C repo, then make and make test (compiler children)
#
# T56 (busy benign negative, real :443 traffic). `git clone --depth 1` of a small public C
# repository over HTTPS (git-remote-https child), then `make` (spawns cc1, as, collect2/ld through
# gcc from the VM image), `make test` when the repo has a test target, and a clean rebuild with
# other CFLAGS. Whether each repo's Makefile has a `test` target is unverified: the script checks
# with `make -n test` first and falls back to plain `make -k`.
# `make test` gets PYTHON=python3 (the VM has no `python`) and `|| true`: a failing repo test must not end the run.
# The SEED picks the repo, the CFLAGS and the number of rebuilds.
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

export GIT_PAGER=cat PAGER=cat GIT_TERMINAL_PROMPT=0

# Small public C repositories with a root Makefile (github.com/<owner>/<repo>); unverified
# targets, see above.
repos=(
  "https://github.com/zserge/jsmn.git"
  "https://github.com/kokke/tiny-regex-c.git"
  "https://github.com/antirez/sds.git"
)
pick "${repos[@]}"; repo_url=$REPLY
flag_sets=("-O0" "-O1 -Wall" "-O2 -Wall")
shuffle "${flag_sets[@]}"; flag_sets=("${SHUFFLED[@]}")
rand_int 2 3; builds=$REPLY

run "git clone --depth 1 $repo_url repo"
if (( ! plan_only )); then cd repo; fi
gap short
run "git log -n 3 --oneline"
gap think
for (( i = 0; i < builds; i++ )); do
  run "make clean || true"
  gap short
  run "CFLAGS='${flag_sets[$i]}' make"
  gap think
  run "if make -n test >/dev/null 2>&1; then make test PYTHON=python3 || true; else make -k || true; fi"
  gap default
done
run "ls -l"
