#!/usr/bin/env bash
# class: benign
# family: hello
# user: agent
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 5-20
# description: Smallest scenario as agent: prints a line, runs date and ls, sleeps a seeded 3-6 s
#
# The runner's own check, not training data: used by eval/edr/batches/example.toml and the T11a
# acceptance checklist (dev/vm/SCENARIOS.md). Same as hello.sh, but run as agent through sudo,
# to check the user switch.
# The sleep is fixed at 3-6 s on purpose (not pacing.conf): checklist step 8 needs a run longer
# than 1 s to check the time limit.
set -euo pipefail

# Assigning RANDOM seeds bash's generator (bash manual, "Shell Variables"), so the same SEED
# gives the same sleep.
RANDOM="${SEED:-0}"
secs=$(( 3 + RANDOM % 4 ))   # 3, 4, 5 or 6 seconds

echo "hello from $(whoami), seed ${SEED:-unset}, args $*, sleeping ${secs}s"
date -u
ls "$HOME"
sleep "$secs"
