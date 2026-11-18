#!/usr/bin/env bash
# class: benign
# family: git-hooks
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 180-360
# description: Review small edits and commit them through parallel pre-commit checks
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

plan=0
[[ "${1:-}" != --plan-only ]] || plan=1

command_step() {
  if (( plan )); then
    printf '%q ' "$@"
    printf '\n'
  else
    step "$@"
  fi
}

# Spread a seeded 185–225 s of reading and editing across four pauses per
# round. Keep enough time in reserve for all remaining gaps to stay in 2–20 s.
rand_int 4 8; rounds=$REPLY
rand_int 185 225; budget=$REPLY
gaps=$((rounds * 4))
think() {
  local low=$(( budget - 20 * (gaps - 1) ))
  local high=$(( budget - 2 * (gaps - 1) ))
  (( low >= 2 )) || low=2
  (( high <= 20 )) || high=20
  rand_int "$low" "$high"
  local seconds=$REPLY
  budget=$((budget - seconds))
  gaps=$((gaps - 1))
  if (( plan )); then
    printf 'pause %s\n' "$seconds"
  elif [[ "$PACE" == real ]]; then
    if [[ -z "$_PAUSE_FD" ]]; then exec {_PAUSE_FD}<> <(:); fi
    read -r -t "$seconds" -u "$_PAUSE_FD" _ || true
  fi
}

if (( ! plan )); then
  export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_PAGER=cat
  export GIT_AUTHOR_NAME="Desk Developer" GIT_COMMITTER_NAME="Desk Developer"
  export GIT_AUTHOR_EMAIL="dev@example.invalid" GIT_COMMITTER_EMAIL="dev@example.invalid"
  mkdir desk-hooks
  cd desk-hooks
  printf 'PAGE_SIZE = 20\n' > settings.py
  printf '#!/usr/bin/env bash\nprintf "checking settings\\n"\n' > check.sh
  git init -q -b main
  git add settings.py check.sh
  git commit -qm 'Import report settings'

  cat > .git/hooks/pre-commit <<'HOOK'
#!/usr/bin/env bash
set -u
secret_check() {
  grep -En 'PRIVATE[ _]KEY|password[[:space:]]*=' settings.py check.sh
  local status=$?
  # grep returns 1 when no prohibited strings are found.
  [[ "$status" == 1 ]]
}
python3 -m py_compile settings.py &
checks=("$!")
bash -n check.sh &
checks+=("$!")
secret_check &
checks+=("$!")
python3 -c 'from pathlib import Path; p = Path("settings.py"); assert p.read_text() == "".join(line.rstrip() + "\n" for line in p.read_text().splitlines())' &
checks+=("$!")
failed=0
for pid in "${checks[@]}"; do
  wait "$pid" || failed=1
done
exit "$failed"
HOOK
  chmod +x .git/hooks/pre-commit
fi

size=20
for ((round=1; round<=rounds; round++)); do
  think
  rand_int 1 9; size=$((size + REPLY))
  command_step sed -i "s|^PAGE_SIZE = .*|PAGE_SIZE = $size|" settings.py
  command_step git diff -- settings.py
  think
  command_step git add settings.py
  command_step git diff --cached --check
  think
  command_step git commit -qm "Set report page size to $size"
  command_step git show --stat --oneline HEAD
  think
done
