#!/usr/bin/env bash
# class: benign
# family: net
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 60-300
# description: Shallow git clone of a small public repo, inspect log and files with grep, optional make
#
# Benign real-network workload (E77): everyday developer workflow fetching a public repository
# over HTTPS and inspecting it with git and shell tools, sometimes compiling with make.
# The SEED picks the repository from a fixed list, which checks run, and whether make runs.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

export GIT_PAGER=cat PAGER=cat GIT_TERMINAL_PROMPT=0

# Small, stable public C repositories on GitHub (shallow clone is under 1 MiB each):
# - antirez/sds: Simple Dynamic Strings library (github.com/antirez/sds)
# - zserge/jsmn: minimalistic JSON parser (github.com/zserge/jsmn)
# - kokke/tiny-regex-c: small regex engine (github.com/kokke/tiny-regex-c)
# - benhoyt/inih: simple .INI parser (github.com/benhoyt/inih)
repos=(
  "https://github.com/antirez/sds.git"
  "https://github.com/zserge/jsmn.git"
  "https://github.com/kokke/tiny-regex-c.git"
  "https://github.com/benhoyt/inih.git"
)
pick "${repos[@]}"
repo_url=$REPLY

step git clone --depth 1 "$repo_url" repo
step cd repo
pause short
step ls -la
pause

step git log -n 5 --oneline
pause think
step git status --short
pause short

pick "int " "char " "return" "TODO"
step grep -rn "$REPLY" . || true
pause think

if chance 70; then
  step find . -maxdepth 2 -type f
  pause
fi
if chance 60; then
  step git show --stat HEAD
  pause think
fi
if [[ -f Makefile ]] && chance 65; then
  step make || true
  pause short
  step ls -la
fi
