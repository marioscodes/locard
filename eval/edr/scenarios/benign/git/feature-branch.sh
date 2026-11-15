#!/usr/bin/env bash
# class: benign
# family: git
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 60-240
# description: Clone a local bare repo, work on a feature branch with several commits, merge, push
#
# The usual feature-branch flow, all local (a bare repo in WORKDIR stands in for the team's
# server, so no network): clone, branch, 2-6 edit/commit rounds with status and diff, log, push,
# merge into main with --no-ff, push, delete the branch. The SEED picks the branch name, the
# edits, the commit messages, how often the developer looks at status/diff, and optional extras
# (stash, show, blame).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

# Identity through the environment (git's documented variables), so nothing is written outside
# WORKDIR (no git config --global). A pager would wait for a key if the runner has a terminal.
export GIT_AUTHOR_NAME="Dev Eloper" GIT_AUTHOR_EMAIL="dev@example.com"
export GIT_COMMITTER_NAME="Dev Eloper" GIT_COMMITTER_EMAIL="dev@example.com"
export GIT_PAGER=cat PAGER=cat

# The "server" (set up once, before the developer's session).
mkdir -p seed
make_py_project seed
git init -q -b main seed
git -C seed add -A
git -C seed commit -q -m "Initial import"
git clone -q --bare seed origin.git
rm -rf seed

# The developer's session.
step git clone origin.git inventory
cd inventory
pause short
step git log --oneline -n 5
pause

pick feature/stock-report fix/discount-rounding feature/customer-groups chore/readme-usage feature/low-stock-alert
branch=$REPLY
step git switch -c "$branch"
pause

# Every edit really changes a file (the state below makes sure), so every commit has something in it.
rate=5          # DISCOUNT_RATE is 0.05 in the sample project
wordings=(qty quantity amount)   # the stock error message cycles through these, starting at
w=0                              # "qty must be positive"; a 3-cycle, so two edits never undo each other
edit_once() {
  pick discount readme report stock test
  case "$REPLY" in
    discount)
      rand_int 1 8; (( REPLY >= rate )) && REPLY=$(( REPLY + 1 ))   # any digit but the current one
      step sed -i "s|^DISCOUNT_RATE = .*|DISCOUNT_RATE = 0.0${REPLY}|" inventory/pricing.py
      rate=$REPLY ;;
    readme)
      rand_int 1 999
      printf '\nUsage: `python3 -m inventory` (see issue #%s).\n' "$REPLY" >> README.md ;;
    report)
      printf '\n\ndef report(stock, skus):\n    return {s: stock.level(s) for s in skus}\n' >> inventory/stock.py ;;
    stock)
      local old=${wordings[$w]} new=${wordings[$(( (w + 1) % 3 ))]}
      step sed -i "s/$old must be positive/$new must be positive/" inventory/stock.py
      w=$(( (w + 1) % 3 )) ;;
    test)
      rand_int 2 9
      printf '\n\ndef test_level_after_add_%s():\n    s = Stock()\n    s.add("B%s", %s)\n    assert s.level("B%s") == %s\n' \
        "$REPLY" "$REPLY" "$REPLY" "$REPLY" "$REPLY" >> tests/test_stock.py ;;
  esac
}

messages=("Add stock report helper" "Fix discount rounding" "Update README usage" "Clarify error message"
          "Add tests for stock levels" "Tweak discount rate" "Refactor pricing helpers" "WIP: customer groups")

rand_int 2 6; rounds=$REPLY
for (( i = 0; ; i++ )); do
  keep_going "$i" 2 "$rounds" || break
  pause edit
  edit_once
  if chance 50; then edit_once; fi
  if chance 80; then step git status --short; pause short; fi
  if chance 60; then step git diff --stat; pause; fi
  if chance 40; then step git diff; pause think; fi
  if chance 50; then step git add -A; else step git add inventory tests README.md; fi
  pause short
  pick "${messages[@]}"
  step git commit -q -m "$REPLY"
  pause
done

if chance 30; then
  edit_once
  step git stash
  pause short
  step git stash list
  pause
  step git stash pop
  step git commit -qam "Small follow-up"
  pause
fi

step git log --oneline -n 8
pause think
step git push -u origin "$branch"
pause

if chance 40; then step git show --stat HEAD; pause think; fi
if chance 25; then step git blame -L 1,12 inventory/pricing.py; pause think; fi

step git switch main
pause short
step git pull --ff-only
pause short
step git merge --no-ff -m "Merge branch '$branch'" "$branch"
pause short
step git push origin main
pause short
step git branch -d "$branch"
if chance 50; then pause short; step git push origin --delete "$branch"; fi
pause short
step git log --oneline --graph -n 10
