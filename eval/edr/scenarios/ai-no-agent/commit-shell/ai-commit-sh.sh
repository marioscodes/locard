#!/usr/bin/env bash
# class: ai-no-agent
# family: commit-shell
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 45-200
# description: Hard negative: a Node commit tool runs shell commands (git diff --stat, git log, uname), asks fake AI, then git commit
#
# Hard negative for lineage tau (T58): a Node commit-message tool shells out with
# `child_process.execSync` (which runs `/bin/sh -c`; documented Node behaviour): `git diff --stat HEAD` (the edit is staged first),
# `git log -n 5 --oneline` and `uname -sr` (put in the User-Agent header, as many CLIs do). It asks
# the fake AI for a commit subject and runs `git commit -F` with it. The reply is only used as the
# message text, never as a command; commands are fixed by this script and the SEED.
# `uname -sr | tr -d` is a pipeline so the shell must fork for uname (a lone `sh -c 'uname -sr'`
# may be exec-optimised into a direct exec; unverified).
# The SEED picks provider/model, the edits, the number of commits (1-3) and the pauses.
# `--plan-only` prints the planned commands and `pause <seconds>` lines; nothing runs.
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

# gap KIND: a think pause; in --plan-only it prints the drawn seconds as `pause <s>`.
gap() {
  if (( plan_only )); then _draw_ms "$1"; _fmt_s "$REPLY"; printf 'pause %s\n' "$REPLY"; else pause "$1"; fi
}
# run "COMMAND": one child command line (eval, so pipelines are real children).
run() {
  if (( plan_only )); then printf '%s\n' "$1"; else printf '$ %s\n' "$1"; eval "$1"; fi
}

rand_int 1 3; rounds=$REPLY

if (( plan_only )); then
  for (( i = 0; i < rounds; i++ )); do
    gap edit
    printf 'git add -A\n'
    gap default
    printf "node commit_tool.js\n"
    printf "sh -c 'git diff --stat HEAD'\n"
    printf "sh -c 'git log -n 5 --oneline'\n"
    printf "sh -c 'uname -sr | tr -d \"\\\\n\"'\n"
    printf 'git commit -q -F .git/AI_MSG\n'
    gap think
  done
  exit 0
fi

export GIT_AUTHOR_NAME="Dev Eloper" GIT_AUTHOR_EMAIL="dev@example.com"
export GIT_COMMITTER_NAME="Dev Eloper" GIT_COMMITTER_EMAIL="dev@example.com"
export GIT_PAGER=cat PAGER=cat

# Node ignores the system CA store (dev/vm/SCENARIOS.md); pass the VM's fakeai cert if present.
fakeai_crt="${FAKEAI_CA_ROOT:-}/etc/fakeai/tls/fakeai.crt"
if [[ -z "${NODE_EXTRA_CA_CERTS:-}" && -f "$fakeai_crt" ]]; then
  export NODE_EXTRA_CA_CERTS="$fakeai_crt"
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
export CM_AI_PROVIDER="$provider" CM_AI_MODEL="$model"
export CM_AI_BASE="$base" CM_AI_KEY="fake-scenario-key"

make_py_project inventory
cd inventory
git init -q -b main
git config user.name "Dev Eloper"
git config user.email "dev@example.com"
git add -A
git commit -q -m "Initial import"

cat > commit_tool.js <<'EOF'
'use strict';
// Commit-message tool: gather context through the shell, ask the AI, commit with the reply as text.
const fs = require('node:fs');
const https = require('node:https');
const { execSync } = require('node:child_process');

const provider = process.env.CM_AI_PROVIDER;
const model = process.env.CM_AI_MODEL;
const base = process.env.CM_AI_BASE.replace(/\/+$/, '');
const key = process.env.CM_AI_KEY;

function post(urlStr, payload, headers) {
  return new Promise((resolve, reject) => {
    const data = Buffer.from(JSON.stringify(payload), 'utf8');
    const req = https.request(new URL(urlStr), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': data.length, ...headers },
      timeout: 60000,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode < 200 || res.statusCode >= 300) return reject(new Error(`HTTP ${res.statusCode}`));
        try { resolve(JSON.parse(body)); } catch (err) { reject(err); }
      });
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('request timeout')));
    req.write(data);
    req.end();
  });
}

async function main() {
  // execSync runs each string through /bin/sh -c.
  const stat = execSync('git diff --stat HEAD', { encoding: 'utf8' });
  const log = execSync('git log -n 5 --oneline', { encoding: 'utf8' });
  const platform = execSync('uname -sr | tr -d "\\n"', { encoding: 'utf8' });
  const prompt = `One-line commit message for this change:\n${stat}\nRecent commits:\n${log}`;
  const ua = { 'User-Agent': `commit-tool/0.1 (${platform})` };
  let raw;
  if (provider === 'openai') {
    const r = await post(`${base}/v1/chat/completions`,
      { model, messages: [{ role: 'user', content: prompt }], max_tokens: 64 },
      { Authorization: `Bearer ${key}`, ...ua });
    raw = r.choices?.[0]?.message?.content || '';
  } else {
    const r = await post(`${base}/v1/messages`,
      { model, max_tokens: 64, messages: [{ role: 'user', content: prompt }] },
      { 'x-api-key': key, 'anthropic-version': '2023-06-01', ...ua });
    raw = r.content?.[0]?.text || '';
  }
  const subject = (raw.trim().split('\n')[0] || 'Update inventory').slice(0, 72);
  fs.writeFileSync('.git/AI_MSG', `${subject}\n`, 'utf8');
  execSync('git commit -q -F .git/AI_MSG', { encoding: 'utf8' });
}

main().catch((err) => { console.error(err); process.exit(1); });
EOF

for (( i = 0; i < rounds; i++ )); do
  gap edit
  case "$i" in
    0) rand_int 21 39; run "sed -i 's|^TAX_RATE = .*|TAX_RATE = 0.${REPLY}|' inventory/pricing.py" ;;
    1) rand_int 101 199; run "sed -i 's|^DISCOUNT_THRESHOLD = .*|DISCOUNT_THRESHOLD = ${REPLY}|' inventory/pricing.py" ;;
    *) run "printf '\\nUpdated pricing constants (round %d).\\n' $i >> README.md" ;;
  esac
  run "git add -A"
  gap default
  run "node commit_tool.js"
  gap think
done
run "git log -n 5 --oneline"
