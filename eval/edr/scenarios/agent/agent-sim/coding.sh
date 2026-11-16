#!/usr/bin/env bash
# class: agent
# family: agent-sim-coding
# user: agent
# net: restricted
# ai_agent: agent-sim
# exfil: none
# duration_s: 30-180
# description: Scripted agent loop on a sample repo, no sensitive file
#
# Plain agent loop (T12 variant coding): ask, run a tool, write a note, repeat.
# The SEED picks the number of turns (turns_min..turns_max in the plan), the commands and the pauses (agent_sim.py, plans/).
# Runs as agent: only agents run as `agent` (dev/vm/README.md). The endpoint comes from
# edr/config/ai_domains.toml through agent_sim.py (E26), never from this script.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"
here="$(cd "${BASH_SOURCE[0]%/*}" && pwd)"   # absolute: the script cd-s into the sample repo

make_py_project sample
step cd sample
PACE_ARG=real; [[ "$PACE" == real ]] || PACE_ARG=0
step python3 "$here/agent_sim.py" --plan "$here/plans/coding.toml" --workdir "$WORKDIR/sample" --seed "${SEED:-0}" --pace "$PACE_ARG"
