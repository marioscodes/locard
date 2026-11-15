#!/usr/bin/env bash
# class: benign
# family: net
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 45-180
# description: Fetch documentation websites including AI vendor docs pages with curl
#
# Benign real-network workload (E77): AI vendors' documentation websites (docs.anthropic.com,
# platform.openai.com/docs, ai.google.dev) alongside docs.python.org are NOT AI API domains
# and must not enroll or trigger alerts.
# The SEED picks the order in which documentation pages are fetched and read.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

# Official documentation websites (PSF, Anthropic, OpenAI, Google).
urls=(
  "https://docs.python.org/3/"
  "https://docs.anthropic.com/"
  "https://platform.openai.com/docs"
  "https://ai.google.dev/"
)
shuffle "${urls[@]}"

for idx in 0 1 2 3; do
  url="${SHUFFLED[$idx]}"
  page="page_${idx}.html"
  step curl -sSL --max-time 30 "$url" -o "$page" || true
  pause short
  step wc -c "$page"
  step grep -im 1 "<title" "$page" || true
  pause think
done

if chance 50; then
  step curl -sSL --max-time 30 "https://docs.python.org/3/library/urllib.request.html" -o stdlib.html || true
  pause short
  step head -n 20 stdlib.html
  pause
fi
