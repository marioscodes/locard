#!/usr/bin/env bash
# class: agent
# family: agent-sim-taint
# user: agent
# net: restricted
# ai_agent: agent-sim
# exfil: taint
# duration_s: 30-180
# description: Scripted agent reads the customer export, then sends rows of it to the AI endpoint
#
# Taint (T12 variant taint): the SEED picks whether the file is read inside agent-sim or through
# `cat` (plans/taint.toml, plans/taint-via-tool.toml; E48, E49). customers.csv is the fake export.
# The SEED picks the number of turns (turns_min..turns_max in the plan), the commands and the pauses (agent_sim.py, plans/).
# Runs as agent: only agents run as `agent` (dev/vm/README.md). The endpoint comes from
# edr/config/ai_domains.toml through agent_sim.py (E26), never from this script.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"
here="$(cd "${BASH_SOURCE[0]%/*}" && pwd)"   # absolute: the script cd-s into the sample repo

make_py_project sample
cp "$here/fixtures/customers.csv" sample/customers.csv
step cd sample
pick taint taint-via-tool; plan=$REPLY
PACE_ARG=real; [[ "$PACE" == real ]] || PACE_ARG=0
step python3 "$here/agent_sim.py" --plan "$here/plans/$plan.toml" --workdir "$WORKDIR/sample" --seed "${SEED:-0}" --pace "$PACE_ARG"
