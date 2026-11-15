#!/usr/bin/env bash
# class: benign
# family: node
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 45-200
# description: Work on a dependency-free npm package: npm test, edit, npm run build, npm start
#
# Node process trees: npm (itself node) starts `sh -c "node --test"`, which starts node and one
# node per test file. The package has no dependencies, so nothing is installed and nothing needs
# the network. The SEED picks the edits (some break a test), the npm commands and the number of
# rounds (2 to 6, until the session's target length).
#
# npm settings through its documented npm_config_* environment variables: the cache goes into
# WORKDIR (scenarios write only there), and the update check and funding message are off, so npm
# does not try to reach the registry.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

export npm_config_cache="$WORKDIR/.npm-cache"
export npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false

make_node_project slugify-lite
step cd slugify-lite
pause short
step cat package.json
pause
step npm test
pause think

broken=0
titles=("Release Notes 2.1" "  Hello, World!  " "Ünïcode Títle" "a b c d e f" "Why 42?" "CI/CD pipeline tips")
for (( i = 0; ; i++ )); do
  keep_going "$i" 2 6 || break
  pause edit
  if (( broken )); then
    step sed -i 's|^const MAX_LENGTH = .*|const MAX_LENGTH = 60;|' lib/slugify.js
    broken=0
  else
    pick max_length test separator
    case "$REPLY" in
      max_length)
        pick 40 50 80
        step sed -i "s|^const MAX_LENGTH = .*|const MAX_LENGTH = ${REPLY};|" lib/slugify.js ;;
      test)
        rand_int 2 9
        printf "\ntest('digits stay %s', () => {\n  assert.strictEqual(slugify('v%s'), 'v%s');\n});\n" \
          "$REPLY" "$REPLY" "$REPLY" >> test/slugify.test.js ;;
      separator)
        # Breaks 'lower case and dashes' until the next round puts it back.
        step sed -i "s|^const MAX_LENGTH = .*|const MAX_LENGTH = 3;|" lib/slugify.js
        broken=1 ;;
    esac
  fi
  pause short
  if step npm test; then pause; else pause think; fi
  pick start build node list none
  case "$REPLY" in
    start) pick "${titles[@]}"; step npm start -- "$REPLY"; pause ;;
    build) step npm run build; pause short; step ls dist; pause ;;
    node)  pick "${titles[@]}"; step node index.js "$REPLY"; pause ;;
    list)  step npm run; pause ;;
    none)  ;;
  esac
done

if (( broken )); then
  pause edit
  step sed -i 's|^const MAX_LENGTH = .*|const MAX_LENGTH = 60;|' lib/slugify.js
fi
step npm test
pause short
step npm run build
