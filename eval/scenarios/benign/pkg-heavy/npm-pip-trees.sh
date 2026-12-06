#!/usr/bin/env bash
# class: benign
# family: pkg-heavy
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 180-480
# description: Benign internet-heavy: npm install of a large dependency tree and pip download of 3-5 larger wheels, then npm test and imports
#
# T56b. Package managers with real :443 traffic: `npm install` of a larger tree (express,
# typescript, eslint: 2 or 3 of them, roughly 70-200 packages, unverified) and `pip download` of
# 3-5 larger binary wheels (numpy, pandas, matplotlib, pillow, cryptography, lxml: about 5-17 MB
# each, <= ~60 MB), then `npm ls`, `npm test`, node imports and an offline `pip install`
# of the wheels. The plan lists the registry/index URL of each requested top-level package; the
# transitive downloads (npm dependencies, wheel files on the PyPI file host) are not enumerable
# in advance and add up to an estimated 100-250 requests (unverified), within the 300 budget.
# The SEED picks the packages and the pauses.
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


net_run() {  # net_run URL COMMAND: a command that makes the remote request listed as `GET URL`
  if (( plan_only )); then printf 'GET %s\n' "$1"; fi
  run "$2"
}

export npm_config_cache="$WORKDIR/.npm-cache"
export npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
export PIP_CACHE_DIR="$WORKDIR/.pip-cache" PIP_DISABLE_PIP_VERSION_CHECK=1

npm_sets=("express typescript" "eslint typescript" "express eslint typescript")
pick "${npm_sets[@]}"; npm_pkgs=$REPLY
wheels=(numpy pandas matplotlib pillow cryptography lxml)
shuffle "${wheels[@]}"
rand_int 3 5; nwheels=$REPLY
selected=("${SHUFFLED[@]:0:$nwheels}")

if (( ! plan_only )); then
  make_node_project app
fi

run "python3 -m venv venv"
gap short
run "venv/bin/python -m pip --version"
gap default
for w in "${selected[@]}"; do
  net_run "https://pypi.org/simple/$w/" "venv/bin/python -m pip download -q --no-deps --only-binary :all: -d wheels $w"
  gap think
done
run "ls -l wheels"
gap default

if (( ! plan_only )); then cd app; fi
for p in $npm_pkgs; do
  if (( plan_only )); then printf 'GET https://registry.npmjs.org/%s\n' "$p"; fi
done
run "npm install --no-audit --no-fund $npm_pkgs"
gap think
run "npm ls --depth=0"
gap default
run "npm test"
gap default
for p in $npm_pkgs; do
  run "node -e \"require('$p'); console.log('$p loads')\""
  gap short
done
if (( ! plan_only )); then cd ..; fi
gap default
for w in "${selected[@]}"; do
  run "venv/bin/python -m pip install -q --no-index --no-deps --find-links wheels $w"
  gap short
done
run "venv/bin/python -m pip list"
