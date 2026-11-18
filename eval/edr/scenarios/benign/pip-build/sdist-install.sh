#!/usr/bin/env bash
# class: benign
# family: pip-build
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 90-300
# description: Busy benign: pip builds 2-3 small PyPI source distributions in a venv (build backend children), then imports them
#
# T56 (busy benign negative, real :443 traffic). `pip install --no-binary <pkg>` forces pip to
# build each package from its source distribution: pip downloads the sdist and its build backend
# (setuptools, flit-core or hatchling) from PyPI, then starts a child Python to build a wheel. That
# is many child execs behind real PyPI traffic, unlike a single `pip` leaf. All chosen packages
# are pure Python, so no C compiler is spawned: the VM image installs gcc and libc6-dev but NOT
# python3-dev (dev/vm/post-install.sh --scenarios), so a C-extension sdist would fail (Python.h).
# The SEED picks 2-3 packages from a fixed list, their order and the checks. Never names an AI domain.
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

export PIP_CACHE_DIR="$WORKDIR/.pip-cache"
export PIP_DISABLE_PIP_VERSION_CHECK=1

# Small pure-Python projects that publish an sdist on PyPI (pypi.org/project/<name>): unverified
# that every one builds offline-isolated in the VM; the advisor smoke-tests one seed first.
packages=(six toml packaging idna certifi)
shuffle "${packages[@]}"
rand_int 2 3; n=$REPLY
selected=("${SHUFFLED[@]:0:$n}")

run "python3 -m venv venv"
gap short
run "venv/bin/python -m pip --version"
gap default
for pkg in "${selected[@]}"; do
  run "venv/bin/python -m pip install -q --no-input --no-binary $pkg $pkg"
  gap think
  run "venv/bin/python -m pip show $pkg"
  gap default
done
run "venv/bin/python -m pip list"
gap think
for pkg in "${selected[@]}"; do
  run "venv/bin/python -c 'import $pkg; print($pkg.__name__)'"
  gap short
done
run "venv/bin/python -m pip uninstall -y -q ${selected[*]}"
