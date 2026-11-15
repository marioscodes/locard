#!/usr/bin/env bash
# scenarios.sh: scripted, labelled Tracee recordings. Runs on the LAPTOP; drives the VM via vm.sh.
#
#   ./dev/vm/scenarios.sh batch FILE [--dry-run]   record every run of a batch (eval/edr/batches/)
#   ./dev/vm/scenarios.sh list                     scenarios and their headers
#   ./dev/vm/scenarios.sh verify NAME              find the scenario root in edr/recordings/NAME
#
# Used by `batch` itself (you can also run them by hand):
#   ./dev/vm/scenarios.sh net open|restricted      restart the VM in that network mode
#   ./dev/vm/scenarios.sh vm COMMAND [ARG...]      run a command in the VM, from ~/panopticon
#
# A thin wrapper: everything happens in edr/tools/scenarios.py. Guide: dev/vm/SCENARIOS.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v python3 >/dev/null || die "python3 not found"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' \
  || die "needs Python 3.11 or newer (tomllib)"

cd "$ROOT"
PYTHONPATH="$ROOT/edr${PYTHONPATH:+:$PYTHONPATH}" exec python3 -m tools.scenarios "$@"
