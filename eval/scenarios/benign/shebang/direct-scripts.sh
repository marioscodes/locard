#!/usr/bin/env bash
# class: benign
# family: shebang
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 30-150
# description: Run small #! scripts directly (env python3, python3 -u, bash, sh, env node)
#
# Keeps checking E27 (docs/DECISIONS.md, verified Sun 15): a directly run `#!` script appears as
# an Exec of the interpreter; `#!/usr/bin/env X` gives two Execs in one PID (env, then X); a
# shebang argument (`-u`) is kept in argv. Each kind of shebang is here, run three ways: as
# ./bin/NAME, from inside bin/, and by name through PATH (argv then holds the full path).
# The SEED picks the order, the arguments and how many rounds (2 to 6).
#
# `#!/usr/bin/env node` needs Node (post-install.sh --scenarios). Python's -u: unbuffered output.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

mkdir -p bin notes backups
printf 'buy milk\nfix the build\ncall Sam\n' > notes/todo.txt
printf 'standup at 10\nreview PR 42\n' > notes/today.txt

cat > bin/count-lines.py <<'EOF'
#!/usr/bin/env python3
"""Count lines in the files given."""
import sys

for name in sys.argv[1:]:
    with open(name, encoding="utf-8") as f:
        print(f"{sum(1 for _ in f):5d} {name}")
EOF

cat > bin/py-unbuffered <<'EOF'
#!/usr/bin/python3 -u
"""Print the arguments, one per line (shebang with an argument, E27)."""
import sys

for i, arg in enumerate(sys.argv[1:], start=1):
    print(i, arg)
EOF

cat > bin/backup.sh <<'EOF'
#!/bin/bash
# Pack a folder into backups/NAME-N.tar.gz.
set -euo pipefail
src="$1"
n=$(ls backups | wc -l)
tar czf "backups/$(basename "$src")-$n.tar.gz" "$src"
echo "backed up $src"
EOF

cat > bin/today <<'EOF'
#!/bin/sh
# Show today's notes.
echo "== today =="
cat notes/today.txt
EOF

cat > bin/greet.js <<'EOF'
#!/usr/bin/env node
'use strict';
const who = process.argv[2] || 'world';
console.log(`hello, ${who} (node ${process.version})`);
EOF

step chmod +x bin/count-lines.py bin/py-unbuffered bin/backup.sh bin/today bin/greet.js
pause short

names=(Ada Linus Grace Ken Margaret)
run_one() {
  local how
  pick dot inside path; how=$REPLY
  case "$1" in
    count) set -- count-lines.py notes/todo.txt notes/today.txt ;;
    unbuf) pick "${names[@]}"; set -- py-unbuffered "$REPLY" --verbose ;;
    backup) set -- backup.sh notes ;;
    today) set -- today ;;
    greet) pick "${names[@]}"; set -- greet.js "$REPLY" ;;
  esac
  local script=$1; shift
  case "$how" in
    dot)    step "./bin/$script" "$@" ;;
    inside) # From inside bin/, the files the script reads are one level up.
            local -a args=()
            local a
            for a in "$@"; do if [[ -e "$a" ]]; then args+=("../$a"); else args+=("$a"); fi; done
            step cd bin
            if [[ $script == backup.sh || $script == today ]]; then
              step cd ..; step "./bin/$script" "$@"     # these read relative paths: run from the top
            else
              step "./$script" "${args[@]}"
              step cd ..
            fi ;;
    path)   PATH="$WORKDIR/bin:$PATH" step "$script" "$@" ;;
  esac
}

for (( i = 0; ; i++ )); do
  keep_going "$i" 2 6 || break
  shuffle count unbuf backup today greet
  for s in "${SHUFFLED[@]}"; do
    run_one "$s"
    pause
  done
  if chance 40; then step ls -l backups; pause short; fi
done
