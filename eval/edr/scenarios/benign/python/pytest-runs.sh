#!/usr/bin/env bash
# class: benign
# family: python
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 60-300
# description: Edit a Python package and run pytest by hand, a few rounds, some runs failing
#
# The common dev loop at human speed: change code in the editor, run the tests, read the result,
# fix what broke. Between 3 and 8 rounds (until the session's target length). The SEED picks each
# edit (break a constant, fix it, add a test, add a function), the pytest options, and the
# occasional quick check in `python3 -c`. Ends with a passing run, as people usually do.
#
# Tests run as `python3 -m pytest`, which works with Ubuntu's python3-pytest whether or not it
# ships a plain `pytest` command (unverified which it does on 24.04), and puts the project on
# sys.path.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

make_py_project inventory
step cd inventory
pause short
step ls
pause
step python3 -m pytest -q || true
pause think

broken=0
run_tests() {
  pick "-q" "-q" "-x -q" "-v" "-k pricing -q" "tests/test_stock.py -q" "--lf -q"
  # Word splitting of the picked options is intended (each is a list of pytest arguments).
  # shellcheck disable=SC2086
  if step python3 -m pytest $REPLY; then pause; else pause think; fi
}

for (( i = 0; ; i++ )); do
  keep_going "$i" 3 8 || break
  pause edit
  if (( broken )) && chance 80; then
    step sed -i 's|^TAX_RATE = .*|TAX_RATE = 0.20|' inventory/pricing.py
    broken=0
  else
    pick break add_test add_function docstring
    case "$REPLY" in
      break)
        pick 0.19 0.21 0.25 0.2O
        # 0.2O (letter O) is the typo case: the tests fail with a NameError, not a wrong number.
        step sed -i "s|^TAX_RATE = .*|TAX_RATE = ${REPLY}|" inventory/pricing.py
        broken=1 ;;
      add_test)
        rand_int 2 20
        printf '\n\ndef test_discount_at_%s_items():\n    assert discount(%s * 10) >= 0\n' "$i" "$REPLY" >> tests/test_pricing.py ;;
      add_function)
        printf '\n\ndef net_price_%s(price):\n    return round(price / (1 + TAX_RATE), 2)\n' "$i" >> inventory/pricing.py ;;
      docstring)
        step sed -i 's/^def total(lines):/def total(lines):\n    """Total with discount and tax."""/' inventory/pricing.py ;;
    esac
  fi
  if chance 25; then
    step python3 -c 'from inventory.pricing import total; print(total([(3, 9.99), (1, 120.0)]))' || true
    pause short
  fi
  run_tests || true
done

# Leave it green.
if (( broken )); then
  pause edit
  step sed -i 's|^TAX_RATE = .*|TAX_RATE = 0.20|' inventory/pricing.py
fi
step python3 -m pytest -q
