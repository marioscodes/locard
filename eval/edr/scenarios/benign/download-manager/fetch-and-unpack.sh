#!/usr/bin/env bash
# class: benign
# family: download-manager
# user: dev
# net: open
# ai_agent: none
# exfil: none
# duration_s: 120-420
# description: Benign internet-heavy: one long-lived Python process downloads archives over HTTPS and starts tar/unzip/sha256sum/file helpers
#
# T56b. A download manager (the Rule 1 shape without any AI): ONE long-lived python3 process
# downloads 4-6 small archives over HTTPS (GitHub tag archives as .zip/.tar.gz, npm package
# tarballs) and, for each one, starts helper processes one after another with pauses of >= 1.5 s
# (pacing.conf `default`): `sha256sum`, `file`, `tar -tzf`/`unzip -l`, then an extract and `ls`.
# Archives are 0.1-1 MB each. If the image has no `unzip` or `file`, plan.py falls back to
# `python3 -m zipfile` / `od` (the VM image list in dev/vm/post-install.sh has neither: unverified).
# Tag names and package versions below are from memory of the public repos/registry: unverified;
# a wrong one fails the run loudly (STRICT=1), the advisor's smoke test finds it.
# The SEED picks the archives, their order and the pauses.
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

# "kind|url": zip (GitHub tag archive), tgz (GitHub tag archive or npm tarball).
items=(
  "zip|https://github.com/pallets/click/archive/refs/tags/8.1.7.zip"
  "zip|https://github.com/benjaminp/six/archive/refs/tags/1.16.0.zip"
  "zip|https://github.com/pallets/markupsafe/archive/refs/tags/2.1.3.zip"
  "zip|https://github.com/psf/requests/archive/refs/tags/v2.31.0.zip"
  "tgz|https://github.com/pallets/flask/archive/refs/tags/3.0.0.tar.gz"
  "tgz|https://github.com/pallets/jinja/archive/refs/tags/3.1.2.tar.gz"
  "tgz|https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"
  "tgz|https://registry.npmjs.org/picocolors/-/picocolors-1.0.0.tgz"
  "tgz|https://registry.npmjs.org/escape-html/-/escape-html-1.0.3.tgz"
  "tgz|https://registry.npmjs.org/bytes/-/bytes-3.1.2.tgz"
)
shuffle "${items[@]}"; items=("${SHUFFLED[@]}")
rand_int 4 6; n=$REPLY

for (( i = 0; i < n; i++ )); do
  kind="${items[$i]%%|*}"; url="${items[$i]#*|}"
  # plan.py saves a download as dl/<url without https://, with / replaced by _> (same rule here).
  name="${url#https://}"; name="${name//\//_}"
  add_get "$url"
  add_gap default
  add_cmd "sha256sum dl/$name"
  add_gap default
  add_cmd "file dl/$name"
  add_gap default
  if [[ "$kind" == zip ]]; then
    add_cmd "unzip -l dl/$name"
    add_gap default
    add_cmd "unzip -q -o dl/$name -d unpacked/$i"
  else
    add_cmd "tar -tzf dl/$name"
    add_gap default
    add_cmd "mkdir -p unpacked/$i"
    add_gap default
    add_cmd "tar -xzf dl/$name -C unpacked/$i"
  fi
  add_gap default
  add_cmd "ls unpacked/$i"
  add_gap think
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

mkdir -p unpacked
STRICT=1 step python3 plan.py plan.txt dl
