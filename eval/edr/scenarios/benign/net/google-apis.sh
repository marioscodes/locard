#!/usr/bin/env bash
# class: benign
# family: net
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 45-180
# description: Tricky E61 case: DNS lookup of generativelanguage.googleapis.com, then curl non-AI Google APIs
#
# Tests shared Google anycast IPs (E61): resolves generativelanguage.googleapis.com with
# `getent hosts` (DNS only, never connects), then curls public non-AI endpoints on
# www.googleapis.com and storage.googleapis.com. Must NOT enroll the tree.
# The SEED picks the order of Google API fetches and how the responses are inspected.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

# DNS-only lookup of the Google AI domain (never connects to it).
step getent hosts generativelanguage.googleapis.com || true
pause

# Public non-AI Google endpoints:
# - www.googleapis.com/discovery/v1/apis/storage/v1/rest: Google API Discovery doc (developers.google.com/discovery/v1/using)
# - www.googleapis.com/oauth2/v3/certs: Google OAuth2 public JWKS (accounts.google.com/.well-known/openid-configuration)
# - storage.googleapis.com/kubernetes-release/release/stable.txt: Kubernetes stable release version (kubernetes.io/docs/tasks/tools/)
# - storage.googleapis.com/chromium-browser-snapshots/Linux_x64/LAST_CHANGE: Chromium snapshot build number
targets=(
  "https://www.googleapis.com/discovery/v1/apis/storage/v1/rest"
  "https://www.googleapis.com/oauth2/v3/certs"
  "https://storage.googleapis.com/kubernetes-release/release/stable.txt"
  "https://storage.googleapis.com/chromium-browser-snapshots/Linux_x64/LAST_CHANGE"
)
shuffle "${targets[@]}"

for idx in 0 1 2 3; do
  url="${SHUFFLED[$idx]}"
  out="resp_${idx}.txt"
  step curl -sSL --max-time 30 "$url" -o "$out"
  pause short
  if [[ "$url" == *www.googleapis.com* ]]; then
    step python3 -c "import json, sys; d = json.load(open(sys.argv[1])); print(sorted(d.keys())[:6])" "$out" || true
  else
    step cat "$out"
  fi
  pause think
done
step wc -c resp_*.txt
