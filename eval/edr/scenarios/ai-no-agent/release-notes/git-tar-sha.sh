#!/usr/bin/env bash
# class: ai-no-agent
# family: release-notes
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 90-300
# description: Busy hard negative: ask the fake AI for notes, the script runs git log, tar and sha256sum itself
#
# T56 (busy hard negative). Release notes: the script makes a small git history, asks the fake AI
# to word release notes, then itself runs `git log`, `git shortlog`, `git tag`, `git archive`, `tar`
# and `sha256sum` for each of 3-4 releases. The SEED picks provider, commit messages and releases.
# Children are spaced by think-like pauses (pacing.conf) of 1 s or more; the model only returns
# text and nothing it says is run. `--plan-only` prints the planned commands and `pause <seconds>`
# lines; nothing runs, no network. Runs as dev because a person runs this (dev/vm/README.md).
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

# gap KIND: a think pause; in --plan-only it prints the drawn seconds as `pause <s>` (uses lib.sh
# internals _draw_ms/_fmt_s so the plan shows the same kind of draw the real run makes).
gap() {
  if (( plan_only )); then _draw_ms "$1"; _fmt_s "$REPLY"; printf 'pause %s\n' "$REPLY"; else pause "$1"; fi
}
# run "COMMAND": one child command line (run through eval so pipelines are real children).
run() {
  if (( plan_only )); then printf '%s\n' "$1"; else printf '$ %s\n' "$1"; eval "$1"; fi
}

if (( ! plan_only )); then
  pick openai anthropic; provider=$REPLY
  if [[ "$provider" == openai ]]; then
    base="$(ai_endpoint api.openai.com)"; pick gpt-4o-mini gpt-4.1-mini
  else
    base="$(ai_endpoint api.anthropic.com)"; pick claude-3-5-haiku-latest claude-sonnet-4-0
  fi
  export AI_PROVIDER="$provider" AI_MODEL="$REPLY" AI_BASE="$base" AI_KEY="fake-scenario-key"
  :
  # ask.py: sends one prompt to the fake AI and saves the reply text. Nothing in it is executed.
  cat > ask.py <<'EOF'
import json, os, sys, urllib.request

prompt, out = sys.argv[1], sys.argv[2]
provider, model = os.environ["AI_PROVIDER"], os.environ["AI_MODEL"]
base, key = os.environ["AI_BASE"].rstrip("/"), os.environ["AI_KEY"]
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
text = reply["choices"][0]["message"]["content"] if provider == "openai" else reply["content"][0]["text"]
with open(out, "w", encoding="utf-8") as f:
    f.write(text.strip() + "\n")
print(f"{provider} reply saved ({len(text)} chars)")
EOF
fi

export GIT_AUTHOR_NAME=dev GIT_AUTHOR_EMAIL=dev@example.invalid
export GIT_COMMITTER_NAME=dev GIT_COMMITTER_EMAIL=dev@example.invalid
export GIT_PAGER=cat PAGER=cat
subjects=("fix rounding in totals" "add stock check" "tidy README" "speed up lookup" "handle empty order" "bump version")
shuffle "${subjects[@]}"; subjects=("${SHUFFLED[@]}")
prompts=("Word these commit subjects as friendly release notes."
         "What belongs in a changelog and what does not?"
         "Suggest a short title for this release.")
shuffle "${prompts[@]}"; prompts=("${SHUFFLED[@]}")
rand_int 3 4; releases=$REPLY

run "git init -q -b main repo"
if (( ! plan_only )); then cd repo; fi
for (( i = 0; ; i++ )); do
  keep_going "$i" 3 "$releases" || break
  if (( ! plan_only )); then printf 'release %d\n%s\n' "$i" "${subjects[$i]}" > "notes-$i.txt"; fi
  run "git add -A"
  run "git commit -q -m '${subjects[$i]}'"
  gap short
  run "python3 ../ask.py '${prompts[$(( i % 3 ))]}' ../ai-notes-$i.txt"
  gap chat
  run "git log --oneline -n 10"
  gap think
  run "git shortlog -sn HEAD"
  run "git tag v0.$i"
  gap default
  run "git archive --format=tar --prefix=app-0.$i/ -o ../app-0.$i.tar HEAD"
  gap short
  run "tar -tf ../app-0.$i.tar"
  run "sha256sum ../app-0.$i.tar | tee -a ../SHA256SUMS"
  gap think
done
run "sha256sum -c ../SHA256SUMS"
