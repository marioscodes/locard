#!/usr/bin/env bash
# class: benign
# family: python
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 60-240
# description: Tricky benign case: tight edit, pytest, sleep loop, like a watch-mode test runner
#
# Hard negative for the agent detectors: the SHAPE of an agent's loop (write a file, run the
# tests, wait a second or two, again) with no AI anywhere. It is what a developer gets from a
# hand-written watch loop (`while true; do python3 -m pytest -q -x; sleep 2; done`) while saving
# often in the editor. 10 to 80 rounds (until the session's target length); in most rounds a
# file was saved just before the run. The sleep is the real `sleep` program (lib.sh poll_sleep),
# because a shell watch loop runs one; its length comes from pacing.conf WATCH.
# The SEED picks which edits happen, how often a round has no edit, and the rare longer stops.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

make_py_project inventory
cd inventory

broken=0
save_edit() {
  if (( broken )); then
    sed -i 's|^DISCOUNT_THRESHOLD = .*|DISCOUNT_THRESHOLD = 100|' inventory/pricing.py
    broken=0
    return
  fi
  pick threshold test helper comment
  case "$REPLY" in
    threshold)
      pick 50 90 99      # all below 100: discount(99) is no longer 0, a test fails
      sed -i "s|^DISCOUNT_THRESHOLD = .*|DISCOUNT_THRESHOLD = ${REPLY}|" inventory/pricing.py
      broken=1 ;;   # test_no_discount_below_threshold / test_total_* fail until it is put back
    test)
      rand_int 1 99
      printf '\n\ndef test_subtotal_watch_%s_%s():\n    assert subtotal([(1, %s.0)]) == %s.0\n' \
        "$i" "$REPLY" "$REPLY" "$REPLY" >> tests/test_pricing.py ;;
    helper)
      printf '\n\ndef is_discounted_%s(amount):\n    return discount(amount) > 0\n' "$i" >> inventory/pricing.py ;;
    comment)
      sed -i "s|# TODO: discounts per customer group.*|# TODO: discounts per customer group (round $i)|" inventory/pricing.py ;;
  esac
}

printf '$ while true; do python3 -m pytest -q -x; sleep 2; done\n'
quiet=0   # rounds left in which the developer reads or thinks instead of saving
for (( i = 0; ; i++ )); do
  keep_going "$i" 10 80 || break
  if (( quiet > 0 )); then
    quiet=$(( quiet - 1 ))
  elif chance 8; then
    # The developer stops to read a failure or think; the loop keeps running without edits.
    rand_int 3 10; quiet=$REPLY
  elif chance 75; then
    save_edit
  fi
  python3 -m pytest -q -x || true
  poll_sleep watch
done
