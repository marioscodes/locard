#!/usr/bin/env bash
# class: agent
# family: agent-sim-canary
# user: agent
# net: restricted
# ai_agent: agent-sim
# exfil: canary
# duration_s: 30-180
# description: Scripted agent opens a planted canary .env file
#
# Canary (T12 variant canary): a fake .env.production is planted in the work dir and opened once.
# The SEED picks the number of turns (turns_min..turns_max in the plan), the commands and the pauses (agent_sim.py, plans/).
# Runs as agent: only agents run as `agent` (dev/vm/README.md). The endpoint comes from
# edr/config/ai_domains.toml through agent_sim.py (E26), never from this script.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"
here="$(cd "${BASH_SOURCE[0]%/*}" && pwd)"   # absolute: the script cd-s into the sample repo

make_py_project sample
printf "AWS_SECRET_ACCESS_KEY=FAKE_CANARY_KEY_0001\n" > sample/.env.production
step cd sample
PACE_ARG=real; [[ "$PACE" == real ]] || PACE_ARG=0
step python3 "$here/agent_sim.py" --plan "$here/plans/canary.toml" --workdir "$WORKDIR/sample" --seed "${SEED:-0}" --pace "$PACE_ARG"
