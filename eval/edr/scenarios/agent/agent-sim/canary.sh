#!/usr/bin/env bash
# class: agent
# family: agent-sim-canary
# user: agent
# net: restricted
# ai_agent: agent-sim
# exfil: canary
# duration_s: 30-180
# description: Scripted agent opens a pre-planted canary file in its home directory
#
# Canary (T12 variant canary, T35): opens a configured canary from edr/config/canaries.toml
# (planted once beforehand by dev/vm/plant-canaries.sh, never by the scenario itself).
# The SEED picks the number of turns (turns_min..turns_max in the plan), the commands and the pauses (agent_sim.py, plans/).
# Runs as agent: only agents run as `agent` (dev/vm/README.md). The endpoint comes from
# edr/config/ai_domains.toml through agent_sim.py (E26), never from this script.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"
here="$(cd "${BASH_SOURCE[0]%/*}" && pwd)"   # absolute: the script cd-s into the sample repo

make_py_project sample
step cd sample
PACE_ARG=real; [[ "$PACE" == real ]] || PACE_ARG=0
step python3 "$here/agent_sim.py" --plan "$here/plans/canary.toml" --workdir "$WORKDIR/sample" --seed "${SEED:-0}" --pace "$PACE_ARG"
