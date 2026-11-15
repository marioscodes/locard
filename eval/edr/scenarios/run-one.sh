#!/usr/bin/env bash
# run-one.sh: run ONE scenario inside the dev VM, as the right user, with a time limit (T11a).
#
#   bash eval/edr/scenarios/run-one.sh --run-id ID --user dev|agent --seed N \
#        --timeout-s SECONDS --kill-after-s SECONDS SCENARIO
#
# SCENARIO is a path under eval/edr/scenarios/, e.g. benign/git/feature-branch.sh.
# Normally started by the laptop runner (dev/vm/scenarios.sh batch), as dev, from ~/panopticon,
# while tracee.sh is recording. Run it by hand the same way to debug one scenario.
#
# What it does, and why:
#  - Copies eval/edr/scenarios/ and edr/config/ to a fresh /tmp/scenario-run.XXXXXX, readable by
#    everyone, and runs the copy. `agent` can't read /home/dev (Ubuntu's default home mode is
#    0750; unverified in this VM), and dev runs use the same kind of copy so file paths in a
#    recording don't give away which user ran it. Scenarios must only need files in those two
#    folders. The copy is deleted afterwards.
#  - Starts `bash SCRIPT --run-id ID` with SEED=N in its environment. The run id in the
#    scenario's own command line is how evaluation finds its process tree in the recording
#    (find_scenario_root in edr/tools/scenarios.py). Scenarios ignore their arguments.
#  - --user agent: through `sudo -iu agent` (a login shell, as when a person switches user).
#    --user dev: directly, from dev's home folder.
#  - `timeout` enforces the limit: TERM to the scenario's process group at --timeout-s, KILL
#    --kill-after-s later (GNU coreutils timeout; it runs the command in its own process group).
#
# Exit status: the scenario's own; 124 when the time limit stopped it; 2 for bad usage.
set -euo pipefail

die() { printf 'run-one: %s\n' "$*" >&2; exit 2; }
info() { printf 'run-one: %s\n' "$*" >&2; }

run_id="" user="" seed="" timeout_s="" kill_after="" scenario=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --run-id)       run_id="${2:-}"; shift 2 || die "--run-id needs a value" ;;
    --user)         user="${2:-}"; shift 2 || die "--user needs a value" ;;
    --seed)         seed="${2:-}"; shift 2 || die "--seed needs a value" ;;
    --timeout-s)    timeout_s="${2:-}"; shift 2 || die "--timeout-s needs a value" ;;
    --kill-after-s) kill_after="${2:-}"; shift 2 || die "--kill-after-s needs a value" ;;
    -*)             die "unknown option $1 (see the top of this file)" ;;
    *)              [[ -z "$scenario" ]] || die "only one SCENARIO"; scenario="$1"; shift ;;
  esac
done

[[ "$run_id" =~ ^[A-Za-z0-9_-]+$ ]] || die "--run-id: letters, digits, - and _ only"
[[ "$user" == dev || "$user" == agent ]] || die "--user must be dev or agent"
[[ "$seed" =~ ^[0-9]+$ ]] || die "--seed must be a whole number"
[[ "$timeout_s" =~ ^[1-9][0-9]*$ ]] || die "--timeout-s must be a whole number > 0"
[[ "$kill_after" =~ ^[1-9][0-9]*$ ]] || die "--kill-after-s must be a whole number > 0"
[[ -n "$scenario" && "$scenario" != /* && "$scenario" != *..* ]] \
  || die "SCENARIO must be a path under eval/edr/scenarios/"
[[ "$(id -u)" != 0 ]] || die "run as dev, not root (it uses sudo itself for --user agent)"

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
[[ -f "$REPO/eval/edr/scenarios/$scenario" ]] || die "no such scenario: eval/edr/scenarios/$scenario"

# The readable copy (see the top of this file).
stage="$(mktemp -d /tmp/scenario-run.XXXXXX)"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/eval/edr" "$stage/edr"
cp -r "$REPO/eval/edr/scenarios" "$stage/eval/edr/scenarios"
if [[ -d "$REPO/edr/config" ]]; then cp -r "$REPO/edr/config" "$stage/edr/config"; fi
chmod -R a+rX "$stage"

cmd=(timeout --kill-after="$kill_after" "$timeout_s"
     env SEED="$seed" bash "$stage/eval/edr/scenarios/$scenario" --run-id "$run_id")

info "$scenario as $user, seed $seed, limit ${timeout_s}s, run id $run_id"
cd "$HOME"
set +e
if [[ "$user" == agent ]]; then
  # -n: never wait for a password (dev has NOPASSWD sudo, user-data.yaml); fail instead.
  sudo -n -iu agent -- "${cmd[@]}"
else
  "${cmd[@]}"
fi
rc=$?
set -e

# timeout exits 124 when it sent TERM, 128+9=137 when it had to send KILL (coreutils manual).
if [[ $rc == 124 || $rc == 137 ]]; then
  info "time limit reached (${timeout_s}s): stopped"
  exit 124
fi
info "exit status $rc"
exit "$rc"
