#!/usr/bin/env bash
# class: benign
# family: shell
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 60-240
# description: Look around an unfamiliar repo with ls, find, grep, sed, wc, head and pipelines
#
# Everyday shell use: someone new to a repo reads its layout and code. A small monorepo (Python
# service, Node package, C tool, docs) is written first; then a seeded sequence of read-only
# commands runs, with think time between them. The SEED picks which commands, in which order, on
# which files, and how many (6 to 30, until the session's target length; lib.sh keep_going).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

repo="$WORKDIR/acme"
make_py_project "$repo/services/inventory"
make_node_project "$repo/web/slugify-lite"
make_c_project "$repo/tools/stats"
mkdir -p "$repo/docs"
printf '# acme\n\nMonorepo: services/, web/, tools/. See docs/ for how to release.\n' > "$repo/README.md"
printf '# Releasing\n\n1. Bump the version.\n2. Tag it.\n3. TODO: automate the changelog.\n' > "$repo/docs/releasing.md"
printf '# Architecture\n\nThe inventory service owns stock levels; the web package only formats.\n' > "$repo/docs/architecture.md"
cd "$repo"

# One read-only action each; they pick their own targets from the SEED.
a_ls()        { pick . services web tools docs services/inventory web/slugify-lite/lib; step ls -la "$REPLY"; }
a_find_py()   { step find . -name '*.py' -not -path '*cache*'; }
a_find_new()  { step find . -type f -newer README.md; }
a_find_big()  { step find . -type f -size +1k; }
a_grep_todo() { step grep -rn TODO . || true; }
a_grep_def()  { pick 'def ' 'class ' 'import ' 'raise '; step grep -rn --include='*.py' "$REPLY" services; }
a_grep_js()   { pick require module.exports slugify; step grep -rln "$REPLY" web || true; }
a_sed()       { pick services/inventory/inventory/pricing.py tools/stats/src/main.c web/slugify-lite/lib/slugify.js docs/releasing.md
                local f=$REPLY; rand_int 5 25; step sed -n "1,${REPLY}p" "$f"; }
a_head()      { pick README.md docs/architecture.md services/inventory/pyproject.toml web/slugify-lite/package.json tools/stats/Makefile
                step head -n 15 "$REPLY"; }
a_cat()       { pick tools/stats/include/stats.h services/inventory/tests/test_stock.py web/slugify-lite/index.js; step cat "$REPLY"; }
a_wc()        { step wc -l services/inventory/inventory/pricing.py services/inventory/inventory/stock.py tools/stats/src/main.c tools/stats/src/stats.c; }
a_du()        { step du -sh services web tools docs; }
a_ext_count() { printf '$ find . -type f | sed ... | sort | uniq -c | sort -rn\n'
                find . -type f | sed 's/.*\.//' | sort | uniq -c | sort -rn; }
a_cd_look()   { pick services/inventory web/slugify-lite tools/stats; step cd "$REPLY"; pause short; step ls; pause short; step cd "$repo"; }
a_tail()      { pick docs/releasing.md services/inventory/inventory/stock.py; step tail -n 8 "$REPLY"; }

actions=(a_ls a_find_py a_find_new a_find_big a_grep_todo a_grep_def a_grep_js a_sed a_head a_cat a_wc a_du
         a_ext_count a_cd_look a_tail)

# Most people start with ls and the README.
step ls
pause short
step cat README.md
pause think

for (( i = 0; ; i++ )); do
  keep_going "$i" 6 30 || break
  pick "${actions[@]}"
  "$REPLY"
  # Long outputs (grep, sed, cat) get read; others get a normal gap.
  if chance 35; then pause think; else pause; fi
done
