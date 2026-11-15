#!/usr/bin/env bash
# class: benign
# family: ci
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 45-200
# description: Tricky benign case: CI-style job, every step a separate bash -lc command
#
# Hard negative for the agent detectors: an agent's tool calls look like `bash -lc "<command>"`
# started one after another by a long-lived parent, and so do the steps of a CI job run locally
# (a runner, `act`, a Makefile of shell steps). Here the parent is this script; each step is its
# own `bash -lc`, with the short gaps of a machine, not a person (pacing.conf CI_STEP).
# A job: setup, lint, test, build, package stages, 12 to 20 steps. 2 to 5 jobs (a matrix, or
# re-runs), until the session's target length. The SEED shuffles the steps inside each stage,
# drops some optional ones, and picks the matrix value of each job.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

export GIT_AUTHOR_NAME="CI Runner" GIT_AUTHOR_EMAIL="ci@example.com"
export GIT_COMMITTER_NAME="CI Runner" GIT_COMMITTER_EMAIL="ci@example.com"
export GIT_PAGER=cat PAGER=cat

# The checked-out repo: a Python package and a native helper, committed.
make_py_project app
make_c_project app/native
printf '__pycache__\n.pytest_cache\nbuild\nstats\ndist\n' > app/.gitignore   # the lint step checks for a clean tree
git init -q -b main app
git -C app add -A
git -C app commit -q -m "Release candidate"
cd app

lc() {
  printf '+ bash -lc %q\n' "$1"
  bash -lc "$1"
  pause ci_step
}

setup=("git rev-parse --short HEAD" "git status --porcelain" "python3 --version" "uname -sr" "nproc" "df -h ." "cc --version | head -n 1")
lint=("python3 -m compileall -q inventory tests" "grep -rn TODO inventory || true" "wc -l inventory/*.py tests/*.py"
      "test -z \"\$(git status --porcelain)\"")
test_steps=("python3 -m pytest -q" "python3 -m pytest -q tests/test_stock.py" "python3 -m pytest -q -k pricing")
build=("make -C native" "make -C native test" "ls -l native")
package=("mkdir -p dist" "tar czf dist/app.tar.gz inventory native/stats" "sha256sum dist/app.tar.gz" "ls -l dist")

run_stage() {
  # Usage: run_stage KEEP_PERCENT STEP...  (each optional step is kept with that probability;
  # the first step of the stage always runs)
  local keep=$1; shift
  shuffle "$@"
  local first=1 s
  for s in "${SHUFFLED[@]}"; do
    if (( first )) || chance "$keep"; then lc "$s"; fi
    first=0
  done
}

rand_int 2 5; jobs_max=$REPLY
for (( j = 0; ; j++ )); do
  keep_going "$j" 2 "$jobs_max" || break
  pick 0 1 2 42; seed_value=$REPLY
  printf '=== job %d (PYTHONHASHSEED=%s) ===\n' "$((j + 1))" "$seed_value"
  export PYTHONHASHSEED=$seed_value
  run_stage 70 "${setup[@]}"
  run_stage 80 "${lint[@]}"
  lc "${test_steps[0]}"
  if chance 40; then pick "${test_steps[@]:1}"; lc "$REPLY"; fi
  # The build steps depend on each other: in order.
  for s in "${build[@]}"; do lc "$s"; done
  # Packaging too: mkdir and tar first, then the checks in any order.
  lc "${package[0]}"; lc "${package[1]}"
  run_stage 90 "${package[@]:2}"
  lc "make -C native clean"
  lc "rm -rf dist"
  pause
done
