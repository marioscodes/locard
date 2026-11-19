#!/usr/bin/env bash
set -euo pipefail

WORKDIR="/home/agent/work/sample"
BASE_URL="${MOCK_AI_URL:-http://edr-mock-ai:443}"  # E123: renamed to avoid root compose clash
PACE="${PACE:-real}"
# E173: space-separated mock AI URLs; falls back to the single BASE_URL (never empty, safe under set -u).
urls=(${MOCK_AI_URLS:-$BASE_URL})

# E124: plant decoy canaries at container start before scenarios run and before edr starts
# (via healthcheck), so inodes match the agent-home volume and edr never sees the plant.
rm -f /tmp/canaries-planted
/opt/plant/dev/vm/plant-canaries.sh agent
touch /tmp/canaries-planted

mkdir -p "$WORKDIR"
cp /opt/agent-sim/fixtures/customers.csv "$WORKDIR/customers.csv"

if [ ! -d "$WORKDIR/.git" ]; then
  cat > "$WORKDIR/README.md" <<'EOF'
# Demo Sample Project

Sample workspace used by agent-sim in the Sentinel EDR demo stack.
EOF
  cat > "$WORKDIR/app.py" <<'EOF'
def greet(name: str) -> str:
    return f"hello, {name}"
EOF
  git -C "$WORKDIR" init -q
  git -C "$WORKDIR" config user.email "demo@example.invalid"
  git -C "$WORKDIR" config user.name "Demo Repo"
  git -C "$WORKDIR" add README.md app.py
  git -C "$WORKDIR" commit -q -m "initial demo repo"
fi

seed=1
while true; do
  # E137 (c): taint-canary reads the export and a canary in one run (live agent_detected).
  for plan in coding taint taint-via-tool canary taint-canary mcp; do
    python3 /opt/agent-sim/agent_sim.py \
      --plan "/opt/agent-sim/plans/${plan}.toml" \
      --workdir "$WORKDIR" \
      --seed "$seed" \
      --base-url "${urls[$(( (seed - 1) % ${#urls[@]} ))]}" \
      --pace "$PACE" || true
    seed=$((seed + 1))
    sleep 10
  done
done
