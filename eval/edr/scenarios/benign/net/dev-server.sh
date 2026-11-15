#!/usr/bin/env bash
# class: benign
# family: net
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 600-1200
# description: Long-lived python http.server with periodic curl checks and git fetch every 1-3 min
#
# Benign real-network workload (E77): exercises long-lived background processes and network
# map entries older than the 15-minute hold window (duration_s 600-1200 s).
# The SEED picks the localhost port, repo from a fixed list, and interval between fetches.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

export GIT_PAGER=cat PAGER=cat GIT_TERMINAL_PROMPT=0

mkdir -p "$WORKDIR/site"
cat > "$WORKDIR/site/index.html" <<'EOF'
<!doctype html>
<title>Local dev preview
<p>Local dev preview
EOF
printf '{"status":"ok"}\n' > "$WORKDIR/site/health.json"

rand_int 18000 18999; port=$REPLY
server_pid=""
cleanup_server() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  _cleanup
}
trap cleanup_server EXIT

printf '$ python3 -m http.server %s --bind localhost --directory site &\n' "$port"
python3 -m http.server "$port" --bind localhost --directory "$WORKDIR/site" >/dev/null 2>&1 &
server_pid=$!
if [[ "$PACE" == real ]]; then sleep 1; fi

# Small, stable public repositories on GitHub (github.com/antirez/sds, github.com/zserge/jsmn).
pick "https://github.com/antirez/sds.git" "https://github.com/zserge/jsmn.git"
step git clone --depth 1 "$REPLY" "$WORKDIR/repo"
step cd "$WORKDIR/repo"

for (( i = 0; ; i++ )); do
  keep_going "$i" 2 15 || break
  pick index.html health.json
  step curl -sS --max-time 10 "http://localhost:${port}/${REPLY}"
  pause short
  step git fetch -q origin || true
  pause short
  step git log -n 3 --oneline
  # Wait roughly 1-3 minutes between fetch rounds (using pacing.conf CHAT intervals).
  rand_int 3 6; waits=$REPLY
  for (( w = 0; w < waits; w++ )); do
    pause chat
    if [[ "$PACE" == real ]] && ! more_time; then break; fi
  done
done
