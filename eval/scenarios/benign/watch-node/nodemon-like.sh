#!/usr/bin/env bash
# class: benign
# family: watch-node
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 180-360
# description: Watch JavaScript saves and rerun the local npm test suite
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

if [[ "${1:-}" != --plan-only ]]; then
  export npm_config_cache="$WORKDIR/desk-watch/.npm-cache"
  export npm_config_offline=true npm_config_update_notifier=false
  export npm_config_fund=false npm_config_audit=false
  mkdir desk-watch
  cd desk-watch
  make_node_project slugify-lite
  cd slugify-lite
fi

node - "${1:-}" <<'JS'
const { spawnSync } = require('node:child_process');
const { watch, appendFileSync } = require('node:fs');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');

const planning = process.argv[2] === '--plan-only';
const paced = process.env.PACE !== '0';
const filename = 'slugify.js';
const source = `lib/${filename}`;
// Same seeded LCG as lib.sh. The upper bits provide the save intervals.
let state = (Math.imul(Number(process.env.SEED || 0), 2654435761) + 12345) >>> 0;
function draw(min, max) {
  state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
  return min + (state >>> 8) % (max - min + 1);
}

function npmTest() {
  const result = spawnSync('npm', ['test'], { stdio: 'inherit' });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`npm test failed (${result.status})`);
}

async function session() {
  const controller = new AbortController();
  const watcher = planning ? null : watch('lib');
  for (const [name, code] of [['SIGINT', 130], ['SIGTERM', 143]]) {
    process.once(name, () => {
      process.exitCode = code;
      controller.abort();
    });
  }
  const timerOptions = { signal: controller.signal };
  try {
    if (planning) console.log('npm test');
    else npmTest();
    // Allow headroom for the test runs inside the card's six-minute limit.
    const target = draw(185, 220);
    for (let elapsed = 0, save = 1; elapsed < target; save++) {
      const gap = draw(3, 30);
      const comment = `// Review punctuation examples (save ${save})`;
      if (planning) {
        console.log(`pause ${gap}\nprintf '\\n${comment}\\n' >> ${source}\nnpm test`);
      } else {
        if (paced) await delay(gap * 1000, undefined, timerOptions);
        // Arm the listener before writing. Ignore changes to unrelated files.
        let pending = once(watcher, 'change', timerOptions);
        appendFileSync(source, `\n${comment}\n`);
        for (;;) {
          const [, changed] = await pending;
          if (changed === filename || changed === null) break;
          pending = once(watcher, 'change', timerOptions);
        }
        npmTest();
      }
      elapsed += gap;
    }
  } finally {
    if (watcher) watcher.close();
  }
}

session().catch((error) => {
  if (error.name !== 'AbortError') {
    console.error(error);
    process.exitCode = 1;
  }
});
JS
