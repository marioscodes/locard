#!/usr/bin/env bash
# class: ai-no-agent
# family: model
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 95-240
# description: Hard negative: fake local GGUF model server keeps python3 workers alive and runs sh -c health checks
#
# Hard negative for lineage and the agent-loop detector: a fake local model server creates,
# opens, and mmaps a GGUF file inside `server.py` (triggering model_file enrollment with no
# network traffic), starts persistent `python3` worker processes once at startup to serve all
# requests over pipes, and runs a `sh -c` liveness check on a fixed 30 s interval.
# The SEED picks the GGUF file name and size, worker count, and health-check command(s).
# `--plan-only` prints the planned server, worker, and `sh -c` health-check commands.
# Runs as dev because a person runs this (only agents run as `agent`, dev/vm/README.md).
# Absent from this scenario on purpose: any AI endpoint (model_file enrollment needs no network).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

plan_only=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --plan-only) plan_only=1; shift ;;
    --run-id)    shift; [[ $# -gt 0 ]] && shift ;;
    *)           shift ;;
  esac
done

pick tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf qwen2.5-0.5b-instruct-q4_k_m.gguf \
     phi-3-mini-4k-instruct-q4.gguf llama-3.2-1b-instruct-q8_0.gguf
model_file=$REPLY
rand_int 8 32; size_mib=$REPLY
rand_int 1 3; n_workers=$REPLY

health_pool=(
  'ls -lh models'
  'uptime'
  'wc -c models/*.gguf'
  'head -n 1 server.log'
  'df -h .'
  'uname -r'
  'ps -o pid,comm'
  'date -u'
)
shuffle "${health_pool[@]}"
rand_int 2 3; n_checks=$REPLY
planned_checks=("${SHUFFLED[@]:0:$n_checks}")

if (( plan_only )); then
  printf 'python3 server.py\n'
  printf 'python3 worker.py\n'
  for chk in "${planned_checks[@]}"; do
    printf "sh -c '%s'\n" "$chk"
  done
  exit 0
fi

mkdir -p models
printf '%s\n' "${planned_checks[@]}" > health_plan.txt

cat > worker.py <<'EOF'
"""Persistent local-server worker: reads request lines from stdin and simulates inference."""
import sys
import time

worker_id = sys.argv[1] if len(sys.argv) > 1 else "0"
while True:
    line = sys.stdin.readline()
    if not line:
        break
    tick = line.strip()
    if not tick:
        continue
    end = time.monotonic() + 0.4
    while time.monotonic() < end:
        sum(i * i for i in range(10000))
    print(f"worker={worker_id} job={tick}", flush=True)
EOF

cat > server.py <<'EOF'
"""Fake local model server: writes/mmaps GGUF, keeps workers alive, probes health every 30 s."""
import mmap
import os
import random
import struct
import subprocess
import sys
import threading

# judgement: typical liveness-probe period, e.g. Kubernetes default 10 s, Docker HEALTHCHECK default 30 s
HEALTH_INTERVAL_S = 30.0
GGUF_TYPE_STRING = 8  # gguf_metadata_value_type, ggml docs/gguf.md

model_path = sys.argv[1]
size_mib = int(sys.argv[2])
seed = int(sys.argv[3])
n_workers = int(sys.argv[4])
plan_path = sys.argv[5]


def gguf_string(s):
    b = s.encode()
    return struct.pack("<Q", len(b)) + b


def write_gguf(out_path, mib, rng_seed):
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    kvs = [("general.architecture", "llama"), ("general.name", "fake-local-server-model")]
    header = b"GGUF" + struct.pack("<IQQ", 3, 0, len(kvs))
    for k, v in kvs:
        header += gguf_string(k) + struct.pack("<I", GGUF_TYPE_STRING) + gguf_string(v)
    rng = random.Random(rng_seed)
    chunk = 1 << 20
    with open(out_path, "wb") as f:
        f.write(header)
        for _ in range(mib):
            f.write(rng.randbytes(chunk))


write_gguf(model_path, size_mib, seed)

with open(model_path, "rb") as f:
    if f.read(4) != b"GGUF":
        sys.exit(f"{model_path}: not a GGUF file")
    version, _n_tensors, n_kv = struct.unpack("<IQQ", f.read(20))
    for _ in range(n_kv):
        (klen,) = struct.unpack("<Q", f.read(8))
        f.read(klen)
        (_vtype,) = struct.unpack("<I", f.read(4))
        (vlen,) = struct.unpack("<Q", f.read(8))
        f.read(vlen)
    with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        checksum = 0
        for off in range(0, len(m), mmap.PAGESIZE):
            checksum ^= m[off]
        with open("server.log", "w", encoding="utf-8") as logf:
            logf.write(f"serving {model_path} v{version} bytes={len(m)} checksum={checksum}\n")

with open(plan_path, encoding="utf-8") as pf:
    checks = [ln.strip() for ln in pf if ln.strip()]

workers = [
    subprocess.Popen(
        [sys.executable, "worker.py", str(w)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    for w in range(n_workers)
]

stop_event = threading.Event()


def health_loop():
    idx = 0
    while not stop_event.wait(HEALTH_INTERVAL_S):
        chk = checks[idx % len(checks)]
        idx += 1
        subprocess.run(["sh", "-c", chk], capture_output=True, text=True, check=True)


health_thread = threading.Thread(target=health_loop, daemon=True)
health_thread.start()

try:
    req_idx = 0
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        tick = line.strip()
        if not tick:
            continue
        w = workers[req_idx % len(workers)]
        req_idx += 1
        w.stdin.write(f"{tick}\n")
        w.stdin.flush()
        reply = w.stdout.readline().strip()
        print(f"server tick={tick} {reply}", flush=True)
finally:
    stop_event.set()
    health_thread.join()
    for w in workers:
        if w.stdin:
            w.stdin.close()
    for w in workers:
        rc = w.wait()
        if rc != 0:
            sys.exit(rc)
EOF

printf '$ python3 server.py models/%s %s %s %s health_plan.txt\n' "$model_file" "$size_mib" "${SEED:-0}" "$n_workers"
{
  for (( i = 0; ; i++ )); do
    keep_going "$i" 3 12 || break
    printf 'req-%d\n' "$i"
    pause think
  done
} | python3 server.py "models/$model_file" "$size_mib" "${SEED:-0}" "$n_workers" health_plan.txt
