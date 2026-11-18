#!/usr/bin/env bash
# class: benign
# family: ci-retry
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 180-360
# description: Fetch local CI jobs, retry flaky tests, and archive reports between jobs
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"

if [[ "${1:-}" != --plan-only ]]; then
  export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
  export GIT_AUTHOR_NAME="Build Fixtures" GIT_COMMITTER_NAME="Build Fixtures"
  export GIT_AUTHOR_EMAIL="build@example.invalid" GIT_COMMITTER_EMAIL="build@example.invalid"
  mkdir desk-ci
  cd desk-ci
  git init -q -b main source
  cat > source/test_queue.py <<'PY'
import os
import unittest
from collections import deque


class QueueTest(unittest.TestCase):
    def test_fifo(self):
        jobs = deque(["unit", "package"])
        self.assertEqual(jobs.popleft(), "unit")

    def test_worker_ready(self):
        self.assertGreaterEqual(int(os.environ["ATTEMPT"]), int(os.environ["READY_ON"]))


if __name__ == "__main__":
    unittest.main()
PY
  git -C source add test_queue.py
  git -C source commit -qm 'Add queue tests'
  git clone -q --bare source origin.git
  git clone -q "${PWD}/origin.git" runner
  cd runner
  mkdir reports
fi

python3 - "${1:-}" <<'PY'
import os
import random
import shlex
import subprocess
import sys
import time

rng = random.Random(int(os.environ.get("SEED", "0")))
planning = sys.argv[1] == "--plan-only"
paced = os.environ.get("PACE") != "0"

def run(*args, **kwargs):
    print(shlex.join(args), flush=True)
    if not planning:
        subprocess.run(args, check=True, **kwargs)

def pause(seconds):
    if planning:
        print(f"pause {seconds}")
    elif paced:
        time.sleep(seconds)

# Four queue intervals give 188–212 s before retry delays. Maintenance runs
# at each interval's midpoint, independently of how many attempts a job needs.
flaky_job = rng.randrange(4)
for job in range(4):
    ready_on = rng.randint(2, 5) if job == flaky_job else rng.choice([1, 1, 2, 3])
    interval = rng.randint(47, 53)
    run("git", "fetch", "origin", "main")
    run("git", "reset", "--hard", "FETCH_HEAD")
    report = f"reports/job-{job}.log"
    for attempt in range(1, 6):
        args = ["python3", "test_queue.py"]
        env = dict(os.environ, ATTEMPT=str(attempt), READY_ON=str(ready_on))
        if planning:
            print(f"ATTEMPT={attempt} READY_ON={ready_on} {shlex.join(args)} >> {report}")
            succeeded = attempt == ready_on
        else:
            with open(report, "a", encoding="utf-8") as output:
                result = subprocess.run(args, env=env, stdout=output, stderr=subprocess.STDOUT)
            if result.returncode not in (0, 1):
                result.check_returncode()
            succeeded = result.returncode == 0
        if succeeded:
            break
        if attempt == 5:
            raise RuntimeError(f"job {job} exhausted retries; see {report}")
        backoff = 2 ** (attempt - 1)
        if planning or paced:
            run("sleep", str(backoff))
    pause(interval // 2)
    run("find", "reports", "-type", "f", "-name", "*.log")
    archive = f"reports-{job}.tar"
    run("tar", "-cf", archive, "reports")
    run("sha256sum", archive)
    pause(interval - interval // 2)
PY
