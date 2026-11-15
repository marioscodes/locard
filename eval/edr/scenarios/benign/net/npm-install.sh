#!/usr/bin/env bash
# class: benign
# family: net
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 60-240
# description: Install 2-4 small npm packages from the registry, run npm ls, load them, and remove
#
# Benign real-network workload (E77): exercises npm CDN traffic and node child processes on a
# small local project. npm caches and config flags keep everything inside WORKDIR.
# The SEED picks 2-4 zero-dependency packages from a fixed npm list and the order of checks.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

export npm_config_cache="$WORKDIR/.npm-cache"
export npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false

# Small, stable, zero-dependency packages on the public npm registry (npmjs.com/package/<name>).
packages=(ms picocolors escape-html bytes minimist)
shuffle "${packages[@]}"
rand_int 2 4; n=$REPLY
selected=("${SHUFFLED[@]:0:$n}")

make_node_project app
step cd app
pause short
step cat package.json
pause

if chance 50; then
  step npm install --no-audit --no-fund "${selected[@]}"
  pause think
else
  for pkg in "${selected[@]}"; do
    step npm install --no-audit --no-fund "$pkg"
    pause
  done
fi

step npm ls --depth=0
pause think

for pkg in "${selected[@]}"; do
  step node -e "import('${pkg}').then(m => console.log('${pkg}:', Object.keys(m).slice(0, 5)))"
  pause short
done

step npm test
pause
step npm uninstall --no-audit --no-fund "${selected[@]}"
pause short
step npm ls --depth=0
