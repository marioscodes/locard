#!/usr/bin/env bash
# class: ai-no-agent
# family: python
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 45-200
# description: Hard negative: make docs runs a Python script that asks fake AI then runs build steps itself
#
# Hard negative for lineage and the agent-loop detector: `make docs` invokes `python3
# scripts/build_docs.py`, which asks the fake AI for release-note text (enrolling the Python
# process) and then runs the documentation build steps itself (`mkdir`, `cp`, a local
# `fake-pandoc` fixture script, and seed-varied post-processing tools).
# The SEED picks the extra build steps, provider/model, and round count.
# `--plan-only` prints the planned commands without running them or using the network.
# Runs as dev because a person runs this (only agents run as `agent`, dev/vm/README.md).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

plan_only=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --plan-only) plan_only=1; shift ;;
    --run-id)    shift; [[ $# -gt 0 ]] && shift ;;
    *)           shift ;;
  esac
done

core_steps=(
  "mkdir -p dist/docs"
  "cp README.md dist/docs/README.md"
  "./scripts/fake-pandoc dist/docs/README.md dist/docs/manual.txt"
)
extra_pool=(
  "sed -i 's|TODO|NOTE|g' dist/docs/README.md"
  "wc -w dist/docs/README.md"
  "gzip -kf dist/docs/manual.txt"
  "head -n 5 dist/docs/manual.txt"
  "sort -u dist/docs/README.md"
)
shuffle "${extra_pool[@]}"
rand_int 1 3; n_extra=$REPLY
planned_steps=("${core_steps[@]}" "${SHUFFLED[@]:0:$n_extra}")

if (( plan_only )); then
  printf 'make docs\n'
  printf 'python3 scripts/build_docs.py\n'
  for cmd in "${planned_steps[@]}"; do
    printf '%s\n' "$cmd"
  done
  exit 0
fi

pick openai anthropic
provider=$REPLY
if [[ "$provider" == openai ]]; then
  base="$(ai_endpoint api.openai.com)"
  pick gpt-4o-mini gpt-4.1-mini
else
  base="$(ai_endpoint api.anthropic.com)"
  pick claude-3-5-haiku-latest claude-sonnet-4-0
fi
model=$REPLY
export DOCS_AI_PROVIDER="$provider" DOCS_AI_MODEL="$model"
export DOCS_AI_BASE="$base" DOCS_AI_KEY="fake-scenario-key"

make_py_project inventory
step cd inventory
mkdir -p scripts
printf '%s\n' "${planned_steps[@]}" > docs_plan.txt

cat > scripts/fake-pandoc <<'EOF'
#!/usr/bin/env bash
# Offline stand-in for pandoc: renders Markdown to a plain-text manual page.
set -euo pipefail
src="$1"
dst="$2"
{
  printf '=== GENERATED MANUAL ===\n'
  cat "$src"
  printf '=== END ===\n'
} > "$dst"
EOF
chmod +x scripts/fake-pandoc

cat > Makefile <<'EOF'
.RECIPEPREFIX = >

docs:
> python3 scripts/build_docs.py docs_plan.txt

clean:
> rm -rf dist

.PHONY: docs clean
EOF

cat > scripts/build_docs.py <<'EOF'
"""Ask the fake AI for release notes, then run the planned documentation build steps."""
import json
import os
import shlex
import subprocess
import sys
import urllib.request

plan_path = sys.argv[1]
provider = os.environ["DOCS_AI_PROVIDER"]
model = os.environ["DOCS_AI_MODEL"]
base = os.environ["DOCS_AI_BASE"].rstrip("/")
key = os.environ["DOCS_AI_KEY"]

with open("README.md", encoding="utf-8") as f:
    readme = f.read()

prompt = f"Draft two release-note bullets for this project:\n{readme[:1000]}"
if provider == "openai":
    url = f"{base}/v1/chat/completions"
    body = {"model": model, "messages": [{"role": "user", "content": prompt}], "max_tokens": 96}
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
else:
    url = f"{base}/v1/messages"
    body = {"model": model, "max_tokens": 96, "messages": [{"role": "user", "content": prompt}]}
    headers = {"x-api-key": key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"}

req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
with urllib.request.urlopen(req, timeout=60) as resp:
    reply = json.load(resp)

if provider == "openai":
    notes = reply["choices"][0]["message"]["content"]
else:
    notes = reply["content"][0]["text"]

with open(plan_path, encoding="utf-8") as f:
    steps = [ln.strip() for ln in f if ln.strip()]

for cmd in steps:
    subprocess.run(shlex.split(cmd), check=True)

with open("dist/docs/ai-notes.md", "w", encoding="utf-8") as out:
    out.write(notes.strip() + "\n")
print(f"built docs ({len(steps)} steps)")
EOF

for (( i = 0; ; i++ )); do
  keep_going "$i" 1 3 || break
  if (( i > 0 )); then
    pause edit
    printf '\n## Notes (round %d)\n' "$i" >> README.md
    step make clean
  fi
  pause short
  step make docs
  pause think
done
