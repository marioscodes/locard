#!/usr/bin/env bash
# class: benign
# family: shell
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 300-1200
# description: Mostly idle shell session with occasional ls or date commands
#
# Idle gaps for soak-1.toml (E81): simulates a developer leaving a shell open with minimal
# activity between bursts of work, adding benign host-hours without extra network traffic.
# Uses lib.sh pause (read -t, no sleep process) so PACE=0 finishes immediately in offline tests.
# The SEED picks the pause intervals and whether each wake-up runs date or ls.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

step date -u
for (( i = 0; ; i++ )); do
  keep_going "$i" 2 30 || break
  rand_int 2 5; n=$REPLY
  for (( k = 0; k < n; k++ )); do
    pause chat
    if [[ "$PACE" == real ]] && ! more_time; then break; fi
  done
  if chance 50; then
    step date -u
  else
    step ls -la
  fi
done
