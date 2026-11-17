#!/usr/bin/env bash
# plant-canaries.sh: thin wrapper over `python3 -m sentinel_edr canaries plant` (T35, E40, T42).
# Usage:
#   sudo ./dev/vm/plant-canaries.sh dev agent        # inside the VM, once before canary recordings
#   ./dev/vm/plant-canaries.sh --home-root DIR USER...  # test / custom home root
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ -d "$REPO/edr/sentinel_edr" ]]; then
  export PYTHONPATH="$REPO/edr${PYTHONPATH:+:$PYTHONPATH}"
fi

exec python3 -m sentinel_edr canaries plant "$@"
