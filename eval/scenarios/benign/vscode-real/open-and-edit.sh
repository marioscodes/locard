#!/usr/bin/env bash
# class: benign
# family: vscode-real
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 420-600
# description: Real VS Code with the Python extensions on a real project; outside edits, commits, a branch switch
#
# Held-out negative for B25y (T65): a real IDE under a virtual display (xvfb-run) opens a real
# Python project, indexes it, runs pytest discovery and polls git by itself. We never type into it.
# Like a second tool or a teammate, this script edits source files from outside (append a comment,
# or rename a local variable) every 20-60 s; VS Code notices and re-indexes. Every 2-3 edits a
# `git commit` from the CLI, and one `git switch -c` somewhere in the middle.
# AI features, telemetry, updates, auto-fetch and workspace trust are off (dev/vm/vscode-setup.sh),
# no Copilot extension exists, and this script never contacts an AI endpoint or names a key.
# At the end VS Code and its whole process group are closed (TERM, then KILL); no leftovers.
# The SEED picks the number of edits (7-10, cut so the edit phase stays <= 420 s), the gaps,
# the files, the kind of edit, the commit rhythm and the branch.
# `--plan-only` prints the plan (no VS Code, no fixture needed).
# Needs /opt/vscode-ext and /opt/vscode-fixture from dev/vm/vscode-setup.sh; without them it exits
# 127 ("command not found") like any scenario whose tool is missing.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

EXT_DIR=/opt/vscode-ext
FIXTURE_DIR=/opt/vscode-fixture/project

plan_only=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --plan-only) plan_only=1; shift ;;
    --run-id)    shift; [[ $# -gt 0 ]] && shift ;;
    *)           shift ;;
  esac
done

# ---- The plan: every random draw happens here, so --plan-only and a real run agree. ----------
rand_int 45 75; index_wait=$REPLY      # time VS Code gets to start and index (unverified: tune on a first run)
rand_int 7 10; n_edits=$REPLY
gaps=() kinds=() slots=()
for (( i = 0; i < n_edits; i++ )); do
  rand_int 20 60; gaps+=("$REPLY")
  if chance 35; then kinds+=(rename-variable); else kinds+=(append-comment); fi
  rand_int 0 999; slots+=("$REPLY")
done
# Keep the edit phase at 6-8 min at most: 45-75 + 420 + commits + shutdown < 590 (hard end).
total=0; for g in "${gaps[@]}"; do total=$(( total + g )); done
while (( n_edits > 6 && total > 420 )); do
  total=$(( total - gaps[n_edits - 1] )); n_edits=$(( n_edits - 1 ))
done
rand_int 2 3; commit_every=$REPLY
rand_int 2 $(( n_edits - 1 )); switch_before=$REPLY      # 1-based edit that follows the branch switch
pick wip/search-cleanup wip/rename-pass wip/docs-notes wip/typing-fixes; branch=$REPLY
msgs=("Tidy comments" "Rename locals" "Small cleanup" "Work in progress" "Notes for review")

export GIT_AUTHOR_NAME="Dev Eloper" GIT_AUTHOR_EMAIL="dev@example.com"
export GIT_COMMITTER_NAME="Dev Eloper" GIT_COMMITTER_EMAIL="dev@example.com"
export GIT_PAGER=cat PAGER=cat

# wait_s N: a person's wait of exactly N seconds, as `pause` does it (no process started).
wait_s() {
  if (( plan_only )); then printf 'pause %s\n' "$1"; return 0; fi
  case "$PACE" in
    0)   return 0 ;;
    dry) printf '%s\n' "$1"; return 0 ;;
  esac
  _cap_ms $(( $1 * 1000 )); _fmt_s "$REPLY"
  if [[ -z "$_PAUSE_FD" ]]; then exec {_PAUSE_FD}<> <(:); fi
  read -r -t "$REPLY" -u "$_PAUSE_FD" _ || true
}

code_args=(--no-sandbox --disable-gpu --disable-updates --extensions-dir "$EXT_DIR" --new-window)

if (( plan_only )); then
  printf 'git init -q -b main\n'
  printf 'git commit -q -m Initial import\n'
  printf 'xvfb-run -a code %s project\n' "${code_args[*]}"
  wait_s "$index_wait"
  for (( i = 1; i <= n_edits; i++ )); do
    wait_s "${gaps[i-1]}"
    if (( i == switch_before )); then printf 'git switch -c %s\n' "$branch"; fi
    printf 'edit src[%s] %s\n' "${slots[i-1]}" "${kinds[i-1]}"
    if (( i % commit_every == 0 )); then printf 'git commit -q -a -m "%s"\n' "${msgs[i % ${#msgs[@]}]}"; fi
  done
  printf 'kill process group\n'
  exit 0
fi

# ---- Real run. -------------------------------------------------------------------------------
for tool in xvfb-run code; do
  command -v "$tool" >/dev/null || { echo "vscode-real: $tool: command not found (run dev/vm/vscode-setup.sh in the VM)" >&2; exit 127; }
done
[[ -d "$EXT_DIR" && -d "$FIXTURE_DIR" ]] \
  || { echo "vscode-real: $EXT_DIR or $FIXTURE_DIR missing: command not found (run dev/vm/vscode-setup.sh)" >&2; exit 127; }

cp -r "$FIXTURE_DIR" project
cd project
step git init -q -b main
git add -A
step git commit -q -m "Initial import"

# Source files to edit: *.py outside tests/, found with bash globs (no extra process).
shopt -s globstar nullglob
files=()
for f in **/*.py; do
  [[ "$f" == *test* || "$f" == setup.py ]] || files+=("$f")
done
(( ${#files[@]} > 0 )) || { echo "vscode-real: fixture has no source files" >&2; exit 1; }

[[ -n "$_PAUSE_FD" ]] || exec {_PAUSE_FD}<> <(:)   # the wait pipe, also used by stop_code below

# VS Code in its own session, so its whole process group (xvfb-run, Xvfb, Electron helpers) can be
# stopped with one signal. In a non-interactive shell `setsid` execs directly, so $! is the group id.
cd "$WORKDIR"
# The `code` launcher starts the Electron main process detached (own session) and exits, so
# xvfb-run would drop the display and our group kill would miss it (advisor, from memory of VS Code's
# cli.js: unverified, check on the first smoke run). Run the Electron binary from the .deb directly.
# `code` on PATH links to <install>/bin/code (a shell launcher); the Electron binary is <install>/code.
code_launcher=$(readlink -f "$(command -v code)")
code_bin="${code_launcher%/bin/code}/code"
[[ -x "$code_bin" && "$code_bin" != "$code_launcher" ]] || code_bin=$code_launcher
setsid xvfb-run -a "$code_bin" "${code_args[@]}" project >/dev/null 2>&1 &
code_pgid=$!
stop_code() {
  [[ -n "${code_pgid:-}" ]] || return 0
  kill -TERM -- "-$code_pgid" 2>/dev/null || true
  local t
  for t in 1 2 3 4 5 6 7 8 9 10; do
    kill -0 -- "-$code_pgid" 2>/dev/null || break
    read -r -t 1 -u "$_PAUSE_FD" _ 2>/dev/null || true
  done
  kill -KILL -- "-$code_pgid" 2>/dev/null || true
  wait "$code_pgid" 2>/dev/null || true
  code_pgid=""
}
trap 'stop_code; _cleanup' EXIT

wait_s "$index_wait"
if [[ "$PACE" == real ]]; then
  kill -0 -- "-$code_pgid" 2>/dev/null || { echo "vscode-real: VS Code exited early" >&2; exit 1; }
fi
cd project

# edit_file FILE KIND: change the file on disk like an outside editor would.
edit_file() {
  local file="$1" kind="$2" line name=""
  if [[ "$kind" == rename-variable ]]; then
    while IFS= read -r line; do
      if [[ "$line" =~ ^[[:space:]]{4,}([a-z_][a-z0-9_]*)[[:space:]]=[^=] ]]; then name="${BASH_REMATCH[1]}"; break; fi
    done < "$file"
    if [[ -n "$name" ]]; then
      sed -i "s/\\b${name}\\b/${name}_v/g" "$file"
      return 0
    fi
  fi
  printf '# review note %s\n' "$EPOCHSECONDS" >> "$file"
}

for (( i = 1; i <= n_edits; i++ )); do
  wait_s "${gaps[i-1]}"
  if (( i == switch_before )); then step git switch -q -c "$branch"; fi
  edit_file "${files[${slots[i-1]} % ${#files[@]}]}" "${kinds[i-1]}"
  if (( i % commit_every == 0 )); then
    step git commit -q -a -m "${msgs[i % ${#msgs[@]}]}"
  fi
done

stop_code
