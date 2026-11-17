#!/usr/bin/env bash
# class: benign
# family: npm-postinstall
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 90-300
# description: Busy benign: npm install with a postinstall script that spawns children, then npm test and npm run build
#
# T56 (busy benign negative, real :443 traffic). A small Node project whose package.json has a
# `postinstall` script: `npm install` fetches 2-3 packages from the public npm registry, then runs
# the script, which starts child processes (`node`, `sh`, `git`/`ls` via execSync). Then
# `npm test` and `npm run build`. Uses nodejs and npm from the VM image (post-install.sh --scenarios).
# The SEED picks the packages (zero-dependency, from a fixed list), the order of checks and the rounds.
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

export npm_config_cache="$WORKDIR/.npm-cache"
export npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false

packages=(ms picocolors escape-html bytes minimist)   # zero-dependency packages on npmjs.com
shuffle "${packages[@]}"
rand_int 2 3; n=$REPLY
selected=("${SHUFFLED[@]:0:$n}")

if (( ! plan_only )); then
  make_node_project app
  cd app
  cat > package.json <<'EOF'
{
  "name": "slugify-lite",
  "version": "1.2.0",
  "private": true,
  "main": "lib/slugify.js",
  "scripts": {
    "postinstall": "node scripts/postinstall.js",
    "test": "node --test",
    "build": "node scripts/build.js",
    "start": "node index.js"
  },
  "license": "MIT"
}
EOF
  cat > scripts/postinstall.js <<'EOF'
'use strict';
// A typical postinstall: check the toolchain by running a few small commands.
const { execSync } = require('node:child_process');
for (const cmd of ['node --version', 'ls lib', 'wc -c package.json']) {
  console.log(`postinstall: ${cmd} -> ${execSync(cmd).toString().trim()}`);
}
EOF
fi

run "cat package.json"
gap short
run "npm install --no-audit --no-fund ${selected[*]}"
gap think
run "npm ls --depth=0"
gap default
run "npm test"
gap think
run "npm run build"
gap default
if chance 50; then
  run "npm install --no-audit --no-fund"
  gap think
fi
run "npm test"
