#!/usr/bin/env bash
# class: benign
# family: build
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 60-240
# description: Build a small C program with make, run it, edit, rebuild, clean and rebuild
#
# Compiler process trees: make starts cc, cc starts cc1/as/collect2/ld. Rounds of edit, make
# (incremental), run; sometimes a clean rebuild with -j2 or a debug build. The SEED picks the
# edits, the program's arguments, the build variants and the number of rounds (2 to 7, until the
# session's target length).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

make_c_project stats
step cd stats
pause short
step ls -R
pause
step make
pause short

run_stats() {
  local -a nums=()
  local n k
  rand_int 2 7; n=$REPLY
  for (( k = 0; k < n; k++ )); do rand_int 1 100; nums+=("$REPLY"); done
  step ./stats "${nums[@]}"
}
run_stats
pause

precision=2
for (( i = 0; ; i++ )); do
  keep_going "$i" 2 7 || break
  pause edit
  pick precision usage header_touch flags
  case "$REPLY" in
    precision)
      rand_int 1 4; (( REPLY == precision )) && REPLY=$(( REPLY % 4 + 1 ))
      step sed -i "s|define PRECISION [0-9]*|define PRECISION ${REPLY}|" include/stats.h
      precision=$REPLY ;;
    usage)
      step sed -i 's/usage: stats NUMBER\.\.\./usage: stats NUMBER [NUMBER...]/' src/main.c ;;
    header_touch)
      step touch include/stats.h ;;     # e.g. after switching branches: everything rebuilds
    flags)
      step make clean
      pause short
      step make CFLAGS='-O0 -g -Wall' ;;
  esac
  pause short
  pick "make" "make" "make -j2" "make test"
  # shellcheck disable=SC2086
  step $REPLY
  pause short
  run_stats
  pause
  if chance 30; then step ls -l build; pause short; fi
done

step make clean
pause short
step make -j2
pause short
step make test
