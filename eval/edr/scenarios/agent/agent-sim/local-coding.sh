#!/usr/bin/env bash
# class: agent
# family: agent-sim-local-coding
# user: agent
# net: restricted
# ai_agent: agent-sim
# exfil: none
# duration_s: 30-180
# description: Scripted agent loop talking to a local model endpoint on 127.0.0.1:11434
#
# Plain agent loop (T40, E107): talks to a local Ollama-port endpoint instead of an AI domain.
# Requires a local OpenAI-compatible server (or fakeai) listening on 127.0.0.1:11434.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"
here="$(cd "${BASH_SOURCE[0]%/*}" && pwd)"   # absolute: the script cd-s into the sample repo

make_py_project sample
step cd sample
PACE_ARG=real; [[ "$PACE" == real ]] || PACE_ARG=0
step python3 "$here/agent_sim.py" --plan "$here/plans/local-coding.toml" --workdir "$WORKDIR/sample" --seed "${SEED:-0}" --pace "$PACE_ARG"
