# lib.sh: shared helpers for scenario scripts (T11b, E24). Source it, don't run it:
#
#   source "$(dirname "${BASH_SOURCE[0]}")/../../lib.sh"     # from <class>/<family>/x.sh
#
# What it gives a scenario, and why it is built this way:
#  - Seeded randomness: `rand_int`, `pick`, `shuffle`, `chance`. All draws come from SEED (set by
#    run-one.sh), so a run can be repeated exactly (E24). The generator is a small LCG written in
#    bash arithmetic instead of bash's $RANDOM, because $RANDOM's algorithm changed between bash
#    versions (5.1), and the laptop and the VM may differ.
#  - Pauses: `pause [KIND]` is a person's think time; `poll_sleep [KIND]` is a program's own sleep
#    (a watch loop). Both draw their length from pacing.conf (R4: numbers live in data files).
#    `pause` waits with bash's `read -t`, so it starts NO process: a person thinking makes no
#    process either, and a `sleep` between every command would be a give-away of scripted sessions
#    in the recordings. `poll_sleep` runs the real `sleep` program, as a shell loop does.
#    PACE=0 skips all waits (tests), PACE=dry prints the drawn seconds instead of waiting.
#  - Session length: the scenario's own header line `# duration_s: MIN-MAX` sets a seeded target
#    length; `keep_going` lets loops run until it is reached, and pauses are cut short near MAX, so
#    the runner's time limit (MAX + margin, schema.toml) is never reached by waiting.
#  - WORKDIR: the only folder a scenario writes to. Taken from the environment when set (tests),
#    else a fresh $HOME/work.XXXXXX that is removed at exit. lib.sh cd's into it.
#  - ai_endpoint DOMAIN: the base URL of a fake AI endpoint, checked against
#    edr/config/ai_domains.toml (T11c), so AI scenarios never write a URL themselves (R4).
#    Benign scenarios never call it (test_benign_scenarios_never_name_ai_domains).
#  - Sample projects (`make_py_project`, `make_c_project`, `make_node_project`): small, offline
#    projects that several scenarios work on. Their contents vary a little with SEED.
#
# Draws are global-variable based (REPLY, SHUFFLED). Never call rand_int/pick/shuffle/pause inside
# $(...): the subshell's draw would be lost and the next draw would repeat it.
#
# Only bash builtins inside the helpers where possible (no `date`, `sed`, `python3`), so the
# helpers add as few processes as possible to the recording.

# ---------------------------------------------------------------------------------------------
# Where things are. lib.sh sits in eval/edr/scenarios/; run-one.sh copies that folder and
# edr/config/ to the same relative places (E30), so these paths work in the repo and in the copy.
_LIB_DIR="${BASH_SOURCE[0]%/*}"
[[ "${BASH_SOURCE[0]}" == */* ]] || _LIB_DIR=.
_LIB_DIR="$(cd "$_LIB_DIR" && pwd)"   # builtins only: no `dirname` process in the recording
_DOMAINS_FILE="$_LIB_DIR/../../../edr/config/ai_domains.toml"

# ---------------------------------------------------------------------------------------------
# Seeded random numbers.
[[ "${SEED:-0}" =~ ^[0-9]+$ ]] || { echo "lib.sh: SEED must be a whole number, got '${SEED}'" >&2; exit 2; }
# Linear congruential generator mod 2^32 with the constants from Numerical Recipes (Press et al.,
# 2nd ed., ch. 7.1: a = 1664525, c = 1013904223). The seed is first spread out by multiplying with
# 2654435761 (Knuth's multiplicative hash, TAOCP vol. 3, 6.4) so seeds 1, 2, 3 start far apart.
# Bash arithmetic is 64-bit, so the products don't overflow before the mask.
_rng=$(( (${SEED:-0} * 2654435761 + 12345) & 0xFFFFFFFF ))

# _rand: next raw value in REPLY, 0 .. 2^24-1. The top 24 bits are used because an LCG's low bits
# repeat with short periods.
_rand() {
  _rng=$(( (_rng * 1664525 + 1013904223) & 0xFFFFFFFF ))
  REPLY=$(( _rng >> 8 ))
}

# rand_int MIN MAX: a whole number MIN..MAX (both included) in REPLY.
# Modulo bias is at most (MAX-MIN+1)/2^24, negligible for the small ranges used here.
rand_int() {
  _rand
  REPLY=$(( $1 + REPLY % ($2 - $1 + 1) ))
}

# chance PERCENT: true with that probability.
chance() {
  rand_int 1 100
  (( REPLY <= $1 ))
}

# pick A B C ...: one of the arguments in REPLY.
pick() {
  local -a _items=("$@")
  rand_int 0 $(( ${#_items[@]} - 1 ))
  REPLY="${_items[$REPLY]}"
}

# shuffle A B C ...: the arguments in a seeded random order, in the array SHUFFLED.
# Fisher-Yates (Knuth, TAOCP vol. 2, 3.4.2, algorithm P).
shuffle() {
  SHUFFLED=("$@")
  local i j tmp
  for (( i = ${#SHUFFLED[@]} - 1; i > 0; i-- )); do
    rand_int 0 "$i"; j=$REPLY
    tmp="${SHUFFLED[$i]}"; SHUFFLED[$i]="${SHUFFLED[$j]}"; SHUFFLED[$j]="$tmp"
  done
}

# ---------------------------------------------------------------------------------------------
# Pacing.
# shellcheck source=pacing.conf
source "$_LIB_DIR/pacing.conf"
PACE="${PACE:-real}"
case "$PACE" in
  real|0|dry) ;;
  *) echo "lib.sh: PACE must be real, 0 or dry, got '$PACE'" >&2; exit 2 ;;
esac

# _to_ms SECONDS: "1.5" -> 1500 in REPLY (at most 3 decimals; pacing.conf's format).
_to_ms() {
  local whole="${1%%.*}" frac=""
  [[ "$1" == *.* ]] && frac="${1#*.}"
  frac="${frac}000"; frac="${frac:0:3}"
  REPLY=$(( 10#$whole * 1000 + 10#$frac ))
}

# _draw_ms KIND: a wait for that kind of pause, in REPLY (milliseconds).
# The smaller of two uniform draws between MIN and MAX: short waits are more common than long ones
# (density falls linearly from MIN to MAX). A simple stand-in for real think-time distributions,
# which are right-skewed (unverified which shape fits our users best; tune on hand sessions).
_draw_ms() {
  local kind="${1^^}" min_var max_var lo hi a b
  min_var="${kind}_MIN_S"; max_var="${kind}_MAX_S"
  [[ -n "${!min_var:-}" && -n "${!max_var:-}" ]] \
    || { echo "lib.sh: pacing.conf has no ${min_var}/${max_var}" >&2; exit 2; }
  _to_ms "${!min_var}"; lo=$REPLY
  _to_ms "${!max_var}"; hi=$REPLY
  rand_int "$lo" "$hi"; a=$REPLY
  rand_int "$lo" "$hi"; b=$REPLY
  REPLY=$(( a < b ? a : b ))
}

# _fmt_s MS: "1500" -> "1.500" in REPLY (what sleep and read -t accept).
_fmt_s() {
  printf -v REPLY '%d.%03d' $(( $1 / 1000 )) $(( $1 % 1000 ))
}

# _cap_ms MS: shorten a wait so it ends before the session's hard end (see "Session length").
_cap_ms() {
  local ms=$1
  if [[ -n "${_HARD_END:-}" ]]; then
    local left=$(( (_HARD_END - EPOCHSECONDS) * 1000 ))
    (( left < 0 )) && left=0
    (( ms > left )) && ms=$left
  fi
  REPLY=$ms
}

_PAUSE_FD=""
# pause [KIND]: a person's think time (KIND from pacing.conf, default DEFAULT). Starts no process.
pause() {
  _draw_ms "${1:-default}"
  local ms=$REPLY
  case "$PACE" in
    0)   return 0 ;;
    dry) _fmt_s "$ms"; echo "$REPLY"; return 0 ;;
  esac
  _cap_ms "$ms"; _fmt_s "$REPLY"
  # read -t on a pipe that never gets data waits for exactly the timeout, without a new process.
  # The pipe is made once (one forked subshell running `:`, no exec), and we keep it open
  # read-write ourselves, so the read never sees end-of-file.
  if [[ -z "$_PAUSE_FD" ]]; then exec {_PAUSE_FD}<> <(:); fi
  read -r -t "$REPLY" -u "$_PAUSE_FD" _ || true
}

# poll_sleep [KIND]: a program's own sleep, e.g. a watch loop (default KIND: WATCH). Runs `sleep`.
poll_sleep() {
  _draw_ms "${1:-watch}"
  local ms=$REPLY
  case "$PACE" in
    0)   return 0 ;;
    dry) _fmt_s "$ms"; echo "$REPLY"; return 0 ;;
  esac
  _cap_ms "$ms"; _fmt_s "$REPLY"
  sleep "$REPLY"
}

# ---------------------------------------------------------------------------------------------
# Session length, from the scenario's own header (`# duration_s: MIN-MAX`; $0 is the script when
# run as `bash SCRIPT`, which is how run-one.sh starts it).
_DUR_MIN="" _DUR_MAX="" _TARGET_END="" _HARD_END=""
_T0=$EPOCHSECONDS
if [[ -f "$0" ]]; then
  while IFS= read -r _line; do
    [[ "$_line" == \#* ]] || break
    if [[ "$_line" =~ ^#\ duration_s:\ *([0-9]+)-([0-9]+) ]]; then
      _DUR_MIN=${BASH_REMATCH[1]} _DUR_MAX=${BASH_REMATCH[2]}
    fi
  done < "$0"
  unset _line
fi
if [[ -n "$_DUR_MAX" ]]; then
  # Target: somewhere in the lower two thirds of MIN..MAX, so the last loop round and the wrap-up
  # still fit before MAX. Hard end: 10 s before MAX; no pause runs past it.
  rand_int "$_DUR_MIN" $(( _DUR_MIN + (_DUR_MAX - _DUR_MIN) * 2 / 3 ))
  _TARGET_END=$(( _T0 + REPLY ))
  _HARD_END=$(( _T0 + _DUR_MAX - 10 ))
fi

# more_time: true while the session has not reached its target length.
# Always false with PACE=0 or dry (no time passes then), so loops run their minimum rounds.
more_time() {
  [[ "$PACE" == real && -n "$_TARGET_END" ]] && (( EPOCHSECONDS < _TARGET_END ))
}

# keep_going I MIN MAX: loop control. True for rounds below MIN, false from MAX on, and in between
# true while there is time left. Use: for (( i = 0; ; i++ )); do keep_going $i 3 12 || break; ...
keep_going() {
  (( $1 < $2 )) && return 0
  (( $1 >= $3 )) && return 1
  more_time
}

# ---------------------------------------------------------------------------------------------
# Output: `step CMD ARGS...` prints the command like a prompt line, then runs it. Only for reading
# the run's log; it changes nothing in the process tree (the command runs as a normal child).
step() {
  printf '$ %s\n' "$*"
  "$@"
}

# ---------------------------------------------------------------------------------------------
# AI endpoints (only for ai-no-agent and agent scenarios).
# ai_endpoint DOMAIN: prints https://DOMAIN if DOMAIN is in edr/config/ai_domains.toml (T11c)
# AND has an `address` (T17, E51), else fails. The name goes through real DNS to the fake server
# (E26), so the URL is the real one; what this check adds is that only configured, faked domains
# are ever contacted. A listed domain with no address is a real endpoint that is never faked, so
# a scenario that used it would hit the real internet.
# Read with a bash loop, not python3, so no extra process opens the file during the recording.
# Tables start with `[domains."name"]`; `address = ` lines before the next table belong to it.
ai_endpoint() {
  local want="[domains.\"$1\"]" line in_entry=0
  [[ -f "$_DOMAINS_FILE" ]] || { echo "lib.sh: missing $_DOMAINS_FILE" >&2; return 1; }
  while IFS= read -r line; do
    line="${line%%#*}"
    if [[ "$line" == "["* ]]; then
      in_entry=0
      [[ "$line" == "$want"* ]] && in_entry=1
    elif (( in_entry )) && [[ "$line" =~ ^[[:space:]]*address[[:space:]]*= ]]; then
      echo "https://$1"
      return 0
    fi
  done < "$_DOMAINS_FILE"
  echo "lib.sh: $1 is not in ai_domains.toml, or has no fake address" >&2
  return 1
}

# ---------------------------------------------------------------------------------------------
# WORKDIR.
_OWN_WORKDIR=0
if [[ -n "${WORKDIR:-}" ]]; then
  mkdir -p "$WORKDIR"
else
  WORKDIR="$(mktemp -d "$HOME/work.XXXXXX")"
  _OWN_WORKDIR=1
fi
WORKDIR="$(cd "$WORKDIR" && pwd)"
export WORKDIR

_cleanup() {
  cd "$HOME" 2>/dev/null || cd "${_LIB_DIR}"
  if [[ "$_OWN_WORKDIR" == 1 && "${KEEP_WORKDIR:-0}" != 1 ]]; then
    rm -rf "$WORKDIR"
  fi
}
trap _cleanup EXIT
# Turn TERM/INT (the runner's time limit) into a normal exit, so the EXIT trap still cleans up.
trap 'exit 143' TERM
trap 'exit 130' INT
cd "$WORKDIR"

# ---------------------------------------------------------------------------------------------
# Sample projects. Each writes a small project into DIR (created). Plain heredocs: no network,
# no dependencies beyond the tools post-install.sh --scenarios installs.

# make_py_project DIR: package `inventory` with pricing code and pytest tests.
make_py_project() {
  local dir="$1"
  mkdir -p "$dir/inventory" "$dir/tests"
  cat > "$dir/pyproject.toml" <<'EOF'
[project]
name = "inventory"
version = "0.3.0"
requires-python = ">=3.10"

[tool.pytest.ini_options]
testpaths = ["tests"]
pythonpath = ["."]
EOF
  cat > "$dir/README.md" <<'EOF'
# inventory

Order-desk helpers: prices, stock levels. Run the tests with `python3 -m pytest`.
EOF
  : > "$dir/inventory/__init__.py"
  cat > "$dir/inventory/pricing.py" <<'EOF'
"""Prices for the order desk."""

TAX_RATE = 0.20
DISCOUNT_THRESHOLD = 100
DISCOUNT_RATE = 0.05


def subtotal(lines):
    """Sum of quantity * unit price."""
    return sum(qty * price for qty, price in lines)


def discount(amount):
    # TODO: discounts per customer group
    if amount >= DISCOUNT_THRESHOLD:
        return round(amount * DISCOUNT_RATE, 2)
    return 0.0


def total(lines):
    amount = subtotal(lines)
    amount -= discount(amount)
    return round(amount * (1 + TAX_RATE), 2)
EOF
  cat > "$dir/inventory/stock.py" <<'EOF'
"""Stock levels per item."""


class Stock:
    def __init__(self):
        self._levels = {}

    def add(self, sku, qty):
        if qty <= 0:
            raise ValueError("qty must be positive")
        self._levels[sku] = self._levels.get(sku, 0) + qty

    def take(self, sku, qty):
        have = self._levels.get(sku, 0)
        if qty > have:
            raise ValueError(f"only {have} of {sku} left")
        self._levels[sku] = have - qty

    def level(self, sku):
        return self._levels.get(sku, 0)
EOF
  cat > "$dir/tests/test_pricing.py" <<'EOF'
from inventory.pricing import discount, subtotal, total


def test_subtotal_sums_lines():
    assert subtotal([(2, 10.0), (1, 5.0)]) == 25.0


def test_no_discount_below_threshold():
    assert discount(99) == 0.0


def test_total_with_discount_and_tax():
    # 10 * 20 = 200, minus 5 % = 190, plus 20 % tax = 228
    assert total([(10, 20.0)]) == 228.0
EOF
  cat > "$dir/tests/test_stock.py" <<'EOF'
import pytest

from inventory.stock import Stock


def test_add_then_take():
    s = Stock()
    s.add("A1", 5)
    s.take("A1", 2)
    assert s.level("A1") == 3


def test_take_too_many_raises():
    s = Stock()
    s.add("A1", 1)
    with pytest.raises(ValueError):
        s.take("A1", 2)
EOF
  # A few seeded extra tests, so projects differ between runs.
  local n i
  rand_int 1 4; n=$REPLY
  for (( i = 1; i <= n; i++ )); do
    rand_int 1 50
    printf '\n\ndef test_subtotal_single_line_%d():\n    assert subtotal([(%d, 1.0)]) == %d.0\n' \
      "$i" "$REPLY" "$REPLY" >> "$dir/tests/test_pricing.py"
  done
}

# make_c_project DIR: `stats`, a small C program (mean, min, max of its arguments) with a Makefile.
make_c_project() {
  local dir="$1"
  mkdir -p "$dir/src" "$dir/include"
  cat > "$dir/Makefile" <<'EOF'
# .RECIPEPREFIX (GNU make >= 3.82) lets recipe lines start with ">" instead of a tab.
.RECIPEPREFIX = >
CFLAGS ?= -O2 -Wall -Wextra
CPPFLAGS += -Iinclude
OBJS = build/main.o build/stats.o

stats: $(OBJS)
> $(CC) $(CFLAGS) -o $@ $(OBJS)

build/%.o: src/%.c include/stats.h | build
> $(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

build:
> mkdir -p build

test: stats
> ./stats 3 1 4 1 5 9 2 6
> ./stats 10 20

clean:
> rm -rf build stats

.PHONY: test clean
EOF
  cat > "$dir/include/stats.h" <<'EOF'
#ifndef STATS_H
#define STATS_H
#define PRECISION 2
double mean(const double *xs, int n);
double min_of(const double *xs, int n);
double max_of(const double *xs, int n);
#endif
EOF
  cat > "$dir/src/stats.c" <<'EOF'
#include "stats.h"

double mean(const double *xs, int n) {
    double sum = 0;
    for (int i = 0; i < n; i++) sum += xs[i];
    return n ? sum / n : 0;
}

double min_of(const double *xs, int n) {
    double m = xs[0];
    for (int i = 1; i < n; i++) if (xs[i] < m) m = xs[i];
    return m;
}

double max_of(const double *xs, int n) {
    double m = xs[0];
    for (int i = 1; i < n; i++) if (xs[i] > m) m = xs[i];
    return m;
}
EOF
  cat > "$dir/src/main.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include "stats.h"

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: stats NUMBER...\n");
        return 2;
    }
    int n = argc - 1;
    double *xs = malloc(sizeof(double) * n);
    if (!xs) return 1;
    for (int i = 0; i < n; i++) xs[i] = atof(argv[i + 1]);
    printf("n=%d mean=%.*f min=%.*f max=%.*f\n", n,
           PRECISION, mean(xs, n), PRECISION, min_of(xs, n), PRECISION, max_of(xs, n));
    free(xs);
    return 0;
}
EOF
}

# make_node_project DIR: `slugify-lite`, a dependency-free npm package with node:test tests.
make_node_project() {
  local dir="$1"
  mkdir -p "$dir/lib" "$dir/test" "$dir/scripts"
  cat > "$dir/package.json" <<'EOF'
{
  "name": "slugify-lite",
  "version": "1.2.0",
  "private": true,
  "description": "Turn titles into URL slugs",
  "main": "lib/slugify.js",
  "scripts": {
    "test": "node --test",
    "build": "node scripts/build.js",
    "start": "node index.js"
  },
  "license": "MIT"
}
EOF
  cat > "$dir/lib/slugify.js" <<'EOF'
'use strict';

const MAX_LENGTH = 60;

// Lower case, keep letters and digits, join words with one dash.
function slugify(title) {
  return String(title)
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, MAX_LENGTH);
}

module.exports = { slugify, MAX_LENGTH };
EOF
  cat > "$dir/index.js" <<'EOF'
'use strict';
const { slugify } = require('./lib/slugify');
const title = process.argv.slice(2).join(' ') || 'Hello World';
console.log(slugify(title));
EOF
  cat > "$dir/scripts/build.js" <<'EOF'
'use strict';
// Copies lib/ to dist/ without comment lines (a stand-in for a real bundler).
const fs = require('node:fs');
const path = require('node:path');
const out = path.join(__dirname, '..', 'dist');
fs.mkdirSync(out, { recursive: true });
for (const name of fs.readdirSync(path.join(__dirname, '..', 'lib'))) {
  const src = fs.readFileSync(path.join(__dirname, '..', 'lib', name), 'utf8');
  const kept = src.split('\n').filter((l) => !l.trim().startsWith('//')).join('\n');
  fs.writeFileSync(path.join(out, name), kept);
  console.log(`built dist/${name} (${kept.length} bytes)`);
}
EOF
  cat > "$dir/test/slugify.test.js" <<'EOF'
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { slugify, MAX_LENGTH } = require('../lib/slugify');

test('lower case and dashes', () => {
  assert.strictEqual(slugify('Hello World'), 'hello-world');
});

test('drops punctuation at the ends', () => {
  assert.strictEqual(slugify('  -- Release 2.0! --'), 'release-2-0');
});

test('respects the maximum length', () => {
  assert.ok(slugify('x'.repeat(200)).length <= MAX_LENGTH);
});
EOF
}
