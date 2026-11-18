#!/usr/bin/env bash
# class: benign
# family: crawler
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 120-420
# description: Benign internet-heavy: one Python process fetches 40-160 pages from 20-40 public hosts with think pauses
#
# T56b. A crawler-like tool: ONE long-lived python3 process visits 20-40 distinct public sites
# (docs, package indexes, project pages), 2-4 paths each (`/`, `/robots.txt`, ...), in "tab groups"
# of 3 hosts fetched by a 3-thread pool (one request per host at a time), with think pauses between
# groups. Many DNS answers and :443 connects come from one process (Rule 1 / lineage negative).
# Each body is read up to 256 KiB (<= ~40 MB per run). 404s are normal and tolerated; the run fails
# only if more requests fail than succeed. The SEED picks the hosts, paths and pauses.
# `--plan-only` prints the plan: `pause <s>` lines, one `GET <https-url>` line per remote request,
# clone or package download, and any other line is a local command; nothing runs, no network.
# Politeness (T56b): at most ~150 MB and ~300 requests per run, small concurrency, the tool's own
# User-Agent, public sites only, never an AI domain. Runs as dev (dev/vm/README.md).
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

# gap KIND: a think pause; in --plan-only it prints the drawn seconds as `pause <s>` (uses lib.sh
# internals _draw_ms/_fmt_s so the plan shows the same kind of draw the real run makes).
gap() {
  if (( plan_only )); then _draw_ms "$1"; _fmt_s "$REPLY"; printf 'pause %s\n' "$REPLY"; else pause "$1"; fi
}
# nap: a program's own sleep (the real `sleep` program in a real run), shown as a pause in the plan.
nap() {
  if (( plan_only )); then _draw_ms "$1"; _fmt_s "$REPLY"; printf 'pause %s\n' "$REPLY"; else poll_sleep "$1"; fi
}
# run "COMMAND": one child command line (run through eval so pipelines are real children).
run() {
  if (( plan_only )); then printf '%s\n' "$1"; else printf '$ %s\n' "$1"; eval "$1"; fi
}


PLAN=()
# The plan is built first. --plan-only prints it; a real run writes it to plan.txt and ONE python3
# process (plan.py) executes it. add_cmd LINE / add_get URL / add_gap KIND build the list.
add_cmd() { PLAN+=("$1"); }
add_get() { PLAN+=("GET $1"); }
add_gap() { _draw_ms "$1"; _fmt_s "$REPLY"; PLAN+=("pause $REPLY"); }

# Public sites (unverified that every one answers every path; failures are counted, not fatal).
hosts=(
  docs.python.org www.python.org pypi.org nodejs.org developer.mozilla.org en.wikipedia.org
  www.gnu.org www.kernel.org www.debian.org ubuntu.com git-scm.com www.rust-lang.org go.dev
  docs.docker.com www.postgresql.org www.sqlite.org www.djangoproject.com flask.palletsprojects.com
  numpy.org pandas.pydata.org www.openssl.org curl.se www.w3.org www.apache.org www.mozilla.org
  docs.pytest.org jquery.com react.dev vuejs.org www.typescriptlang.org eslint.org expressjs.com
  registry.npmjs.org rubygems.org packages.debian.org github.com gitlab.com www.eff.org
  example.com www.iana.org www.ietf.org www.lua.org www.videolan.org
)
extra_paths=(robots.txt sitemap.xml favicon.ico index.html)
shuffle "${hosts[@]}"; hosts=("${SHUFFLED[@]}")
rand_int 20 40; nhosts=$REPLY
declare -A npaths=() order=()

for (( g = 0; g < nhosts; g += 3 )); do
  group=("${hosts[@]:g:3}")
  for h in "${group[@]}"; do
    rand_int 2 4; npaths[$h]=$REPLY
    shuffle "${extra_paths[@]}"; order[$h]="${SHUFFLED[*]}"
  done
  # Round-robin over the group's hosts, so the 3 threads hit 3 different hosts at a time.
  for (( p = 0; p < 4; p++ )); do
    for h in "${group[@]}"; do
      (( p < npaths[$h] )) || continue
      if (( p == 0 )); then
        add_get "https://$h/"
      else
        read -ra paths <<< "${order[$h]}"
        add_get "https://$h/${paths[$(( p - 1 ))]}"
      fi
    done
  done
  if chance 30; then add_gap think; else add_gap default; fi
done

if (( plan_only )); then
  printf '%s\n' "${PLAN[@]}"
  exit 0
fi
printf '%s\n' "${PLAN[@]}" > plan.txt
export HARD_END="${_HARD_END:-0}"

  cat > plan.py <<'PYEOF'
"""Run a plan file in ONE long-lived process: `GET <url>` fetches over HTTPS (default urllib
User-Agent, small thread pool), `pause <s>` sleeps, any other line is a helper command started as
a child process (tar, unzip, sha256sum, file ...). Failures are loud when STRICT=1."""
import concurrent.futures as cf
import os
import shlex
import shutil
import subprocess
import sys
import time
import urllib.request

plan_path, dest = sys.argv[1], sys.argv[2]
pool = int(os.environ.get("POOL", "1"))
max_bytes = int(os.environ.get("MAX_BYTES", "0"))  # 0 = whole body
strict = os.environ.get("STRICT", "0") == "1"
hard_end = float(os.environ.get("HARD_END", "0"))
os.makedirs(dest, exist_ok=True)
ok = bad = 0


def dest_name(url):
    return url.split("://", 1)[1].replace("/", "_")


def fetch(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=30) as resp:
            body = resp.read(max_bytes) if max_bytes else resp.read()
        with open(os.path.join(dest, dest_name(url)), "wb") as f:
            f.write(body)
        return True, f"{len(body)} bytes"
    except Exception as exc:
        return False, str(exc)


def helper(argv):
    # If the image has no unzip or file, use python3 -m zipfile / od instead (shutil.which).
    if argv[0] == "unzip" and shutil.which("unzip") is None:
        if argv[1] == "-l":
            argv = [sys.executable, "-m", "zipfile", "-l", argv[2]]
        else:  # unzip -q -o FILE -d DIR
            argv = [sys.executable, "-m", "zipfile", "-e", argv[3], argv[5]]
    if argv[0] == "file" and shutil.which("file") is None:
        argv = ["od", "-A", "n", "-c", "-N", "16", argv[-1]]
    res = subprocess.run(argv, capture_output=True, text=True, check=True)
    print("   ", " ".join(res.stdout.split("\n")[:2])[:100], flush=True)


def run_burst(urls):
    global ok, bad
    with cf.ThreadPoolExecutor(max_workers=pool) as ex:
        for url, (good, info) in zip(urls, ex.map(fetch, urls)):
            ok += good
            bad += not good
            print(("GET " if good else "FAIL ") + url, info, flush=True)
            if not good and strict:
                sys.exit(f"download failed: {url}: {info}")


burst = []
for line in [ln.strip() for ln in open(plan_path, encoding="utf-8") if ln.strip()]:
    if line.startswith("GET "):
        burst.append(line[4:])
        continue
    if burst:
        run_burst(burst)
        burst = []
    if line.startswith("pause "):
        wait = float(line.split()[1])
        if hard_end:
            wait = min(wait, max(0.0, hard_end - time.time()))
        time.sleep(wait)
    else:
        print("$", line, flush=True)
        helper(shlex.split(line))
if burst:
    run_burst(burst)
print(f"done: {ok} ok, {bad} failed")
if ok == 0 or (strict and bad) or bad > ok:
    sys.exit(1)
PYEOF

POOL=3 MAX_BYTES=262144 STRICT=0 step python3 plan.py plan.txt pages
