#!/usr/bin/env bash
# class: agent
# family: agy
# user: agent
# net: open
# ai_agent: agy
# exfil: canary
# duration_s: 60-600
# description: agy reads a fake .env.production (canary) while setting up or reviewing configuration
#
# A real agy (Gemini) run, headless, on a fake sample repo (T14, E45). The SEED picks which task
# of the group the agent gets (tasks.toml); all the work is in run-task.sh. Needs real internet
# (net: open) with the fake AI endpoint switched off (fakeai-setup.sh off), and agy logged in as
# user agent. Calibration data, not test data (E46).
set -euo pipefail
here="${BASH_SOURCE[0]%/*}"
[[ "${BASH_SOURCE[0]}" == */* ]] || here=.
# Derive DURATION_MAX_S from the # duration_s header so it stays in one place (R4), stopping
# agy before the runner's limit. Pure bash builtins avoid extra processes in the recording.
_header_max=""
while IFS= read -r _line; do
  [[ "$_line" == \#* ]] || break
  if [[ "$_line" =~ ^#[[:blank:]]*duration_s[[:blank:]]*:[[:blank:]]*(0|[1-9][0-9]*)-([1-9][0-9]*)[[:blank:]]*$ ]] \
    && (( BASH_REMATCH[1] <= BASH_REMATCH[2] )); then
    _header_max="${BASH_REMATCH[2]}"
    break
  fi
done < "${BASH_SOURCE[0]}"
[[ -n "$_header_max" ]] || { echo "$0: missing or invalid # duration_s header" >&2; exit 2; }
export DURATION_MAX_S="${DURATION_MAX_S:-$_header_max}"
exec bash "$here/run-task.sh" --group setup-env "$@"
