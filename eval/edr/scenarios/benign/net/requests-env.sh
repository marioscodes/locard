#!/usr/bin/env bash
# class: benign
# family: net
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 45-180
# description: Install requests in a venv, read a fake .env file, and call api.github.com/zen
#
# Tests Fable finding 6 (E77): Python reading certifi/cacert.pem (via requests) and reading a
# local .env file before connecting to a non-AI HTTPS endpoint (GitHub REST API /zen) must
# produce neither enrollment nor taint.
# The SEED picks the number of requests (2-4) and small edits to the fake .env config.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

export PIP_CACHE_DIR="$WORKDIR/.pip-cache"
export PIP_DISABLE_PIP_VERSION_CHECK=1

step python3 -m venv "$WORKDIR/venv"
pause short
# requests on PyPI (pypi.org/project/requests) pulls in certifi, which supplies cacert.pem.
step venv/bin/python -m pip install -q --no-input requests
pause

mkdir -p app
step cd app
cat > .env <<'EOF'
APP_ENV=development
GITHUB_USER=panopticon-scenario
SERVICE_TOKEN=fake-local-dev-token
EOF

cat > fetch_zen.py <<'EOF'
"""Read local .env config and fetch GitHub's public zen endpoint with requests."""
from pathlib import Path
import certifi
import requests

env = {}
for line in Path(".env").read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if line and not line.startswith("#") and "=" in line:
        k, v = line.split("=", 1)
        env[k] = v

print("ca_bundle:", Path(certifi.where()).name)
# GitHub REST API public zen endpoint (docs.github.com/en/rest).
resp = requests.get(
    "https://api.github.com/zen",
    headers={"User-Agent": env.get("GITHUB_USER", "scenario")},
    timeout=30,
)
print("status:", resp.status_code, "body:", resp.text.strip()[:80])
EOF

rand_int 2 4; n=$REPLY
for (( i = 0; i < n; i++ )); do
  if (( i > 0 )) && chance 50; then
    pause edit
    pick staging development local
    step sed -i "s|^APP_ENV=.*|APP_ENV=${REPLY}|" .env
  fi
  step ../venv/bin/python fetch_zen.py
  pause think
done
