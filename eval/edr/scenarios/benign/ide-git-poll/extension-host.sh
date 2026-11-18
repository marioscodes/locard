#!/usr/bin/env bash
# class: benign
# family: ide-git-poll
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 180-360
# description: Poll repository state in a Node extension host with a Python language server
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

if [[ "${1:-}" != --plan-only ]]; then
  export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_PAGER=cat
  export GIT_AUTHOR_NAME="Desk Developer" GIT_COMMITTER_NAME="Desk Developer"
  export GIT_AUTHOR_EMAIL="dev@example.invalid" GIT_COMMITTER_EMAIL="dev@example.invalid"
  mkdir desk-ide
  cd desk-ide
  make_py_project inventory
  cd inventory
  git init -q -b main
  git add .
  git commit -qm 'Import inventory package'
  cat > language_server.py <<'PY'
import ast
import sys
from pathlib import Path

# Each notification asks the server to re-index the package's symbols.
for notification in sys.stdin:
    for path in Path("inventory").glob("*.py"):
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
PY
  cat > format_source.py <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text(encoding="utf-8").splitlines()
path.write_text("\n".join(line.rstrip() for line in lines) + "\n", encoding="utf-8")
PY
  printf 'language_server.py\nformat_source.py\n' >> .git/info/exclude
fi

node - "${1:-}" <<'JS'
const { spawn, spawnSync } = require('node:child_process');
const { appendFileSync } = require('node:fs');
const { setTimeout: delay } = require('node:timers/promises');

const planning = process.argv[2] === '--plan-only';
const paced = process.env.PACE !== '0';
const source = 'inventory/pricing.py';
// Same seeded LCG as lib.sh. The upper bits drive poll jitter and save cadence.
let state = (Math.imul(Number(process.env.SEED || 0), 2654435761) + 12345) >>> 0;
function draw(min, max) {
  state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
  return min + (state >>> 8) % (max - min + 1);
}

function run(program, ...args) {
  if (planning) {
    console.log([program, ...args].join(' '));
    return;
  }
  const result = spawnSync(program, args, { stdio: 'inherit' });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`${program} failed (${result.status})`);
}

async function session() {
  const server = planning ? null : spawn('python3', ['language_server.py'], {
    stdio: ['pipe', 'inherit', 'inherit'],
  });
  const closed = server && new Promise((resolve) => {
    server.on('error', (error) => { console.error(error); process.exitCode = 1; });
    server.stdin.on('error', (error) => { console.error(error); process.exitCode = 1; });
    server.on('close', resolve);
  });
  const timer = new AbortController();
  for (const [name, code] of [['SIGINT', 130], ['SIGTERM', 143]]) {
    process.once(name, () => {
      process.exitCode = code;
      timer.abort();
    });
  }

  try {
    if (planning) console.log('python3 language_server.py');
    const target = draw(185, 235);
    let nextSave = draw(4, 9);
    for (let elapsed = 0, poll = 0; elapsed < target; poll++) {
      if (poll === nextSave) {
        if (server) appendFileSync(source, `\n# Review subtotal examples (save ${poll})   \n`);
        else console.log(`printf '\\n# Review subtotal examples (save ${poll})   \\n' >> ${source}`);
        run('python3', 'format_source.py', source);
        nextSave += draw(4, 9);
      }
      if (server) server.stdin.write('index\n');
      run('git', 'status', '--porcelain');
      run('git', 'rev-parse', 'HEAD');
      if (draw(1, 4) === 1) run('git', 'diff', '--stat');
      const gap = draw(2, 5);
      if (planning) console.log(`pause ${gap}`);
      else if (paced) await delay(gap * 1000, undefined, { signal: timer.signal });
      elapsed += gap;
    }
  } finally {
    if (server) {
      server.stdin.end();
      const status = await closed;
      if (status !== 0 && !process.exitCode) process.exitCode = 1;
    }
  }
}

session().catch((error) => {
  if (error.name !== 'AbortError') {
    console.error(error);
    process.exitCode = 1;
  }
});
JS
