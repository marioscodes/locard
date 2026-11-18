#!/usr/bin/env bash
# class: ai-no-agent
# family: configure-build
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 45-200
# description: Hard negative: a Python helper asks fake AI for build flags, then runs sh ./configure and make itself
#
# Hard negative for lineage tau (T58): build tooling starts a shell and the shell probes the system
# (`uname -m/-s/-r`, `test`, `sed`, `cc`), like autotools does. A Python helper asks the fake AI
# for build flags, then runs `sh ./configure` of a small generated autotools-style project and
# `make`. The AI reply is only saved to a file: the commands are fixed by this script and the SEED,
# never chosen by the reply (that is what makes this ai-no-agent, not an agent).
# The generated configure and config.guess are simplified stand-ins (real GNU autotools output is
# much longer; the shape "shell -> uname, test, sed, cc" is the same). No internet needed.
# The SEED picks provider/model, the configure options, the probe commands and the pauses.
# `--plan-only` prints the planned commands and `pause <seconds>` lines; nothing runs.
# Runs as dev because a person runs this (only agents run as `agent`, dev/vm/README.md).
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

# gap KIND: a think pause; in --plan-only it prints the drawn seconds as `pause <s>`
# (same draw as the real run, via lib.sh internals _draw_ms/_fmt_s).
gap() {
  if (( plan_only )); then _draw_ms "$1"; _fmt_s "$REPLY"; printf 'pause %s\n' "$REPLY"; else pause "$1"; fi
}
# run "COMMAND": one child command line (eval, so pipelines are real children).
run() {
  if (( plan_only )); then printf '%s\n' "$1"; else printf '$ %s\n' "$1"; eval "$1"; fi
}

# Configure options: fixed per run by the SEED, never by the AI reply.
opt_pool=("--enable-debug" "--disable-shared" "--with-zlib=no" "--enable-warnings" "--disable-nls")
shuffle "${opt_pool[@]}"
rand_int 1 3; n_opts=$REPLY
opts="${SHUFFLED[*]:0:$n_opts}"
# Extra probes configure runs after config.guess; picked by the SEED (all offline, read-only).
probe_pool=("sh -c 'uname -v'" "sh -c 'uname -n'" "sh -c 'uname -o'" "sh -c 'id -u'" "sh -c 'pwd'")
shuffle "${probe_pool[@]}"
rand_int 1 3; n_probes=$REPLY
probes=("${SHUFFLED[@]:0:$n_probes}")
rand_int 1 2; rounds=$REPLY

if (( plan_only )); then
  printf 'python3 build_helper.py\n'
  for (( i = 0; i < rounds; i++ )); do
    gap think
    printf 'sh ./configure %s\n' "$opts"
    printf "sh -c 'uname -m'\n"
    printf "sh -c 'uname -s'\n"
    printf "sh -c 'uname -r'\n"
    for p in "${probes[@]}"; do printf '%s\n' "$p"; done
    printf 'test -f Makefile.in\n'
    printf 'sed -e "s,@CFLAGS@,-O2," Makefile.in\n'
    printf 'cc -o conftest conftest.c\n'
    gap default
    printf 'make\n'
    gap think
  done
  exit 0
fi

pick openai anthropic
provider=$REPLY
if [[ "$provider" == openai ]]; then
  base="$(ai_endpoint api.openai.com)"
  pick gpt-4o-mini gpt-4.1-mini
else
  base="$(ai_endpoint api.anthropic.com)"
  pick claude-3-5-haiku-latest claude-sonnet-4-0
fi
model=$REPLY
export CFG_AI_PROVIDER="$provider" CFG_AI_MODEL="$model"
export CFG_AI_BASE="$base" CFG_AI_KEY="fake-scenario-key"

mkdir -p proj
cd proj
cat > hello.c <<'EOF'
#include <stdio.h>
int main(void) { printf("hello from configured build\n"); return 0; }
EOF
cat > Makefile.in <<'EOF'
.RECIPEPREFIX = >
CFLAGS = @CFLAGS@

hello: hello.c
> $(CC) $(CFLAGS) -o hello hello.c

clean:
> rm -f hello conftest

.PHONY: clean
EOF
cat > config.guess <<'EOF'
# Simplified stand-in for GNU config.guess: asks uname through `sh -c` (real autotools
# uses `(uname -m) 2>/dev/null`; the shell -> uname edge is the same).
m=$(sh -c 'uname -m')
s=$(sh -c 'uname -s')
r=$(sh -c 'uname -r')
echo "$m-unknown-$s-$r"
EOF
{
  cat <<'EOF'
# Simplified stand-in for an autoconf-generated configure script.
echo "checking build system type..."
sh ./config.guess
EOF
  for p in "${probes[@]}"; do printf '%s\n' "$p"; done
  cat <<'EOF'
echo "checking for Makefile.in..."
test -f Makefile.in || exit 1
echo "checking whether the C compiler works..."
printf 'int main(void){return 0;}\n' > conftest.c
cc -o conftest conftest.c || exit 1
sed -e 's,@CFLAGS@,-O2 -Wall,' Makefile.in > Makefile
echo "configure: creating Makefile"
EOF
} > configure

cat > build_helper.py <<'EOF'
"""Ask the fake AI for build flags (reply only saved), then run configure and make."""
import json
import os
import subprocess
import sys
import time
import urllib.request

provider = os.environ["CFG_AI_PROVIDER"]
model = os.environ["CFG_AI_MODEL"]
base = os.environ["CFG_AI_BASE"].rstrip("/")
key = os.environ["CFG_AI_KEY"]
opts = sys.argv[1].split()
rounds = int(sys.argv[2])
gaps = [float(x) for x in sys.argv[3:]]

def ask(prompt):
    if provider == "openai":
        url = f"{base}/v1/chat/completions"
        body = {"model": model, "messages": [{"role": "user", "content": prompt}], "max_tokens": 64}
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    else:
        url = f"{base}/v1/messages"
        body = {"model": model, "max_tokens": 64, "messages": [{"role": "user", "content": prompt}]}
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        reply = json.load(resp)
    if provider == "openai":
        return reply["choices"][0]["message"]["content"]
    return reply["content"][0]["text"]

for i in range(rounds):
    time.sleep(gaps[2 * i])
    flags = ask("Suggest compiler flags for a small C project, one line.")
    with open("ai-flags.txt", "w", encoding="utf-8") as f:
        f.write(flags.strip() + "\n")  # saved for reading only; never used as a command
    subprocess.run(["sh", "./configure", *opts], check=True)
    time.sleep(gaps[2 * i + 1])
    subprocess.run(["make"], check=True)
    if i + 1 < rounds:
        subprocess.run(["make", "clean"], check=True)
EOF

# Pauses are drawn here (seeded) and handed to the helper, which sleeps itself.
gaps=()
for (( i = 0; i < rounds; i++ )); do
  _draw_ms think; ms=$REPLY
  if [[ "$PACE" == real ]]; then _cap_ms "$ms"; else REPLY=0; fi
  _fmt_s "$REPLY"; gaps+=("$REPLY")
  _draw_ms default; ms=$REPLY
  if [[ "$PACE" == real ]]; then _cap_ms "$ms"; else REPLY=0; fi
  _fmt_s "$REPLY"; gaps+=("$REPLY")
done
run "python3 build_helper.py '$opts' $rounds ${gaps[*]}"
pause think
run "ls -l hello"
run "./hello"
