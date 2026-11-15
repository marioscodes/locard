#!/usr/bin/env bash
# class: ai-no-agent
# family: model
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 30-180
# description: Get a (fake) GGUF model file, then a local-inference script opens and mmaps it
#
# AI without an agent and without the network: a local model. The model-load signal is a process
# opening a large file that starts with the GGUF magic bytes and mapping it into memory, as
# llama.cpp does. No real model fits the VM's time budget, so a fake one is written first:
# a valid GGUF header (magic "GGUF", version 3, tensor count, metadata count, two metadata
# entries; format from ggml's docs/gguf.md) followed by seeded random bytes, 8 to 48 MiB.
# Then a python3 "runner" checks the magic, reads the metadata, mmaps the whole file, touches
# every page (like loading weights), and "generates" for a moment (CPU work, no network).
# 1 to 4 prompts, each a new run of the runner, with reading time between.
# The SEED picks the model's file name and size, the prompts and how many.
#
# Runs as dev because a person runs this (only agents run as `agent`, dev/vm/README.md).
# Absent from this scenario on purpose: any AI endpoint (the class needs no network).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

pick tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf qwen2.5-0.5b-instruct-q4_k_m.gguf phi-3-mini-4k-instruct-q4.gguf \
     llama-3.2-1b-instruct-q8_0.gguf
model_file=$REPLY
rand_int 8 48; size_mib=$REPLY

mkdir -p models
cat > make_gguf.py <<'EOF'
"""Write a fake GGUF model: a valid header, then seeded random bytes (no real weights)."""
import random
import struct
import sys

out, size_mib, seed = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])


def gguf_string(s):
    b = s.encode()
    return struct.pack("<Q", len(b)) + b


GGUF_TYPE_STRING = 8   # gguf_metadata_value_type, ggml docs/gguf.md
kvs = [("general.architecture", "llama"), ("general.name", "fake-scenario-model")]
header = b"GGUF" + struct.pack("<IQQ", 3, 0, len(kvs))
for k, v in kvs:
    header += gguf_string(k) + struct.pack("<I", GGUF_TYPE_STRING) + gguf_string(v)

rng = random.Random(seed)
chunk = 1 << 20
with open(out, "wb") as f:
    f.write(header)
    for _ in range(size_mib):
        f.write(rng.randbytes(chunk))
print(f"wrote {out} ({size_mib} MiB)")
EOF

cat > run_local.py <<'EOF'
"""Pretend local inference: check a GGUF file, mmap it, touch every page, emit some tokens."""
import mmap
import random
import struct
import sys
import time

path, prompt = sys.argv[1], sys.argv[2]
with open(path, "rb") as f:
    magic = f.read(4)
    if magic != b"GGUF":
        sys.exit(f"{path}: not a GGUF file")
    version, n_tensors, n_kv = struct.unpack("<IQQ", f.read(20))
    meta = {}
    for _ in range(n_kv):
        (klen,) = struct.unpack("<Q", f.read(8))
        key = f.read(klen).decode()
        (vtype,) = struct.unpack("<I", f.read(4))
        (vlen,) = struct.unpack("<Q", f.read(8))
        meta[key] = f.read(vlen).decode()
    print(f"loaded {meta.get('general.name')} ({meta.get('general.architecture')}), GGUF v{version}")
    with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        checksum = 0
        for off in range(0, len(m), mmap.PAGESIZE):
            checksum ^= m[off]
        print(f"mapped {len(m) >> 20} MiB, checksum {checksum}")

rng = random.Random(len(prompt))
words = ["the", "model", "is", "a", "fake", "and", "this", "text", "means", "nothing"]
print(f"> {prompt}")
end = time.monotonic() + rng.uniform(1.0, 4.0)
out = []
while time.monotonic() < end:
    sum(i * i for i in range(20000))  # CPU work standing in for a forward pass
    out.append(rng.choice(words))
print(" ".join(out[:60]))
EOF

prompts=("Write a commit message for a typo fix." "Summarize: the build failed on ARM only."
         "Translate 'good morning' to Greek." "List three uses of a hash map."
         "What is a race condition?")
shuffle "${prompts[@]}"

step ls
pause
step python3 make_gguf.py "models/$model_file" "$size_mib" "${SEED:-0}"
pause short
step ls -lh models
pause
rand_int 1 4; n=$REPLY
for (( i = 0; i < n; i++ )); do
  step python3 run_local.py "models/$model_file" "${SHUFFLED[$i]}"
  pause think
done
