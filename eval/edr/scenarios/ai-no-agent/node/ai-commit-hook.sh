#!/usr/bin/env bash
# class: ai-no-agent
# family: node
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 45-200
# description: Hard negative: git commit runs a Node hook that asks fake AI for a message and runs post-AI helpers
#
# Hard negative for lineage and the agent-loop detector: `git commit` invokes a Node
# `prepare-commit-msg` hook that reads `git diff --cached` and `git status --short`, asks
# the fake AI endpoint for a commit subject, writes it, and then runs post-AI steps inside
# the hook (`git interpret-trailers`, optional `node scripts/format_check.js`, `git config --get`,
# and local text/lint checks varied by SEED).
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

post_pool=(
  "git config --get user.name"
  "sed -n '1,15p' inventory/pricing.py"
  "wc -l inventory/pricing.py"
  "grep -rn TODO inventory"
  "head -n 10 README.md"
  "tail -n 8 inventory/pricing.py"
  "sort -u README.md"
  "cut -d= -f1 inventory/pricing.py"
  "cat -n README.md"
)
planned_post=("git interpret-trailers --in-place --trailer Generated-by=ai-commit-hook .git/COMMIT_EDITMSG")
if chance 60; then
  planned_post+=("node scripts/format_check.js inventory/pricing.py")
fi
shuffle "${post_pool[@]}"
rand_int 1 3; n_post=$REPLY
planned_post+=("${SHUFFLED[@]:0:$n_post}")

if (( plan_only )); then
  printf 'git add inventory/pricing.py README.md\n'
  printf 'git commit -q -m placeholder\n'
  printf 'node .git/hooks/prepare-commit-msg\n'
  printf 'git diff --cached\n'
  printf 'git status --short\n'
  for cmd in "${planned_post[@]}"; do
    printf '%s\n' "$cmd"
  done
  exit 0
fi

export GIT_AUTHOR_NAME="Dev Eloper" GIT_AUTHOR_EMAIL="dev@example.com"
export GIT_COMMITTER_NAME="Dev Eloper" GIT_COMMITTER_EMAIL="dev@example.com"
export GIT_PAGER=cat PAGER=cat

# Node ignores the system CA store (dev/vm/SCENARIOS.md); pass the VM's fakeai cert if present.
# ${FAKEAI_CA_ROOT:-} keeps the static path check from mistaking this system cert for a laptop path.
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
export HOOK_AI_PROVIDER="$provider" HOOK_AI_MODEL="$model"
export HOOK_AI_BASE="$base" HOOK_AI_KEY="fake-scenario-key"

make_py_project inventory
mkdir -p inventory/scripts
cat > inventory/scripts/format_check.js <<'EOF'
'use strict';
const fs = require('node:fs');
const target = process.argv[2];
const lines = fs.readFileSync(target, 'utf8').split('\n');
const trailing = lines.filter((l) => /[ \t]+$/.test(l)).length;
console.log(`format_check ${target}: ${lines.length} lines, ${trailing} trailing-ws`);
EOF

git init -q -b main inventory
git -C inventory config user.name "Dev Eloper"
git -C inventory config user.email "dev@example.com"
git -C inventory add -A
git -C inventory commit -q -m "Initial import"
step cd inventory

printf '%s\n' "${planned_post[@]}" > .git/hook_post_plan.txt

cat > .git/hooks/prepare-commit-msg <<'EOF'
#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const https = require('node:https');
const { URL } = require('node:url');
const { execFileSync } = require('node:child_process');

const msgFile = process.argv[2];
const provider = process.env.HOOK_AI_PROVIDER;
const model = process.env.HOOK_AI_MODEL;
const base = process.env.HOOK_AI_BASE.replace(/\/+$/, '');
const key = process.env.HOOK_AI_KEY;

function splitArgs(line) {
  const out = [];
  let cur = '';
  let quote = null;
  for (const ch of line) {
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) { out.push(cur); cur = ''; }
    } else {
      cur += ch;
    }
  }
  if (cur) out.push(cur);
  return out;
}

function postJson(urlStr, payload, headers) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const data = Buffer.from(JSON.stringify(payload), 'utf8');
    const req = https.request(
      u,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': data.length,
          ...headers,
        },
        timeout: 60000,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          if (res.statusCode < 200 || res.statusCode >= 300) {
            return reject(new Error(`HTTP ${res.statusCode}: ${body.slice(0, 200)}`));
          }
          try {
            resolve(JSON.parse(body));
          } catch (err) {
            reject(err);
          }
        });
      },
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('request timeout')));
    req.write(data);
    req.end();
  });
}

async function main() {
  // Pre-AI inspection (runs before network enrollment, like real commit hooks).
  const diff = execFileSync('git', ['diff', '--cached'], { encoding: 'utf8' });
  const status = execFileSync('git', ['status', '--short'], { encoding: 'utf8' });

  const prompt = `Write a one-line commit message for:\n${status}\n${diff.slice(0, 1500)}`;
  let reply;
  if (provider === 'openai') {
    reply = await postJson(
      `${base}/v1/chat/completions`,
      { model, messages: [{ role: 'user', content: prompt }], max_tokens: 64 },
      { Authorization: `Bearer ${key}` },
    );
  } else {
    reply = await postJson(
      `${base}/v1/messages`,
      { model, max_tokens: 64, messages: [{ role: 'user', content: prompt }] },
      { 'x-api-key': key, 'anthropic-version': '2023-06-01' },
    );
  }

  const raw = provider === 'openai'
    ? (reply.choices?.[0]?.message?.content || '')
    : (reply.content?.[0]?.text || '');
  const subject = (raw.trim().split('\n')[0] || 'Update inventory').slice(0, 72);
  fs.writeFileSync(msgFile, `${subject}\n`, 'utf8');

  // Post-AI steps (run after the AI response, inside the enrolled node process tree).
  const planLines = fs.readFileSync('.git/hook_post_plan.txt', 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
  for (const line of planLines) {
    const argv = splitArgs(line).map((arg) => (arg === '.git/COMMIT_EDITMSG' ? msgFile : arg));
    if (argv.length > 0) {
      execFileSync(argv[0], argv.slice(1), { encoding: 'utf8' });
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
EOF
chmod +x .git/hooks/prepare-commit-msg

rand_int 1 3; rounds=$REPLY
for (( i = 0; i < rounds; i++ )); do
  pause edit
  case "$i" in
    0)
      rand_int 15 25
      step sed -i "s|^TAX_RATE = .*|TAX_RATE = 0.${REPLY}|" inventory/pricing.py ;;
    1)
      rand_int 50 150
      step sed -i "s|^DISCOUNT_THRESHOLD = .*|DISCOUNT_THRESHOLD = ${REPLY}|" inventory/pricing.py ;;
    *)
      printf '\nUpdated pricing constants (round %d).\n' "$i" >> README.md ;;
  esac
  pause short
  step git add inventory/pricing.py README.md
  pause short
  step git commit -q -m placeholder
  pause think
done

step git log -n 5 --oneline
