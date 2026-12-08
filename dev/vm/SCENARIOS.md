# Scripted recordings (scenarios)

Recordings for the EDR are made by scripts, not by hand (decision E24): a **scenario** is a bash script with a header that says what it is, a **batch** lists scenarios and seeds, and one laptop command records the whole batch in the dev VM with the right labels. Hand recordings still work as before ([TRACEE.md](TRACEE.md)).

Sections: [Recording a batch (T11a)](#recording-a-batch-t11a) · [Writing a scenario (T11b)](#writing-a-scenario-t11b) · [The fake AI endpoint (T11c)](#the-fake-ai-endpoint-t11c).

## Recording a batch (T11a)

### How it fits together

```
laptop: ./dev/vm/scenarios.sh batch FILE
   ├─ restart the VM in the first group's network mode, then vm.sh sync
   ├─ for each run:
   │    tracee.sh record NAME      (in the VM; the session file gets the labels)
   │    run-one.sh ... SCENARIO    (in the VM, as dev or agent, with a time limit)
   │    tracee.sh stop             (in the VM; the session file gets the outcome)
   ├─ when the network mode changes: restart the VM once (vm.sh stop / start / wait)
   └─ vm.sh fetch                  (all recordings → edr/recordings/)
```

| File | What it is |
|---|---|
| `dev/vm/scenarios.sh` | The command you run on the **laptop**. A thin wrapper around `edr/tools/scenarios.py`. |
| `eval/edr/batches/*.toml` | Batches: which scenarios, which seeds. `example.toml` has 2 runs. |
| `eval/edr/scenarios/<class>/<family>/*.sh` | Scenarios. `benign/hello/hello.sh` and `hello-agent.sh` check the runner itself; the real ones are listed in [Writing a scenario (T11b)](#writing-a-scenario-t11b). |
| `eval/edr/scenarios/schema.toml` | Allowed header values, the time-limit margin, the users' uids. |
| `eval/edr/scenarios/run-one.sh` | Runs one scenario **inside the VM**: as the right user, with a time limit. |
| `dev/vm/tracee.sh` | Unchanged, except that it merges `META_EXTRA` (a JSON object) into the session file on `record` and on `stop`, and then drops the hand-filled `label` field. |

Needs on the laptop: Python 3.11 or newer (`python3`), no packages.

### Scenario header

The first comment lines of every scenario script. All keys are required; allowed values are in `schema.toml`.

```bash
#!/usr/bin/env bash
# class: benign
# family: git
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 10-60
# description: Clone, branch, commit, merge in a local repo
```

Everything after `key:` is the value, so don't put comments on these lines. The header ends at the first line that doesn't start with `#`.

| Key | Allowed |
|---|---|
| `class` | `benign`, `ai-no-agent`, `agent` |
| `family` | lower case letters, digits, `-`; evaluation holds out whole families (E25) |
| `user` | `dev`, `agent`: who runs it in the VM |
| `net` | `restricted`, `open`: the VM's network mode for this run |
| `ai_agent` | `none`, `agent-sim`, `claude` |
| `exfil` | `none`, `taint`, `canary` |
| `duration_s` | `MIN-MAX` seconds; the run is stopped at MAX + 30 s (`schema.toml`) |
| `description` | one line of text |

### Writing a scenario: rules the runner relies on

`run-one.sh` starts a scenario as `bash SCRIPT --run-id ID`, with `SEED` in its environment, from a copy in `/tmp/scenario-run.XXXXXX/` that it deletes afterwards. So a scenario must:

- **Find everything it needs in `eval/edr/scenarios/` or `edr/config/`** (rule from E30). Only those two folders are copied, mirrored at the same relative paths under the copy. A file anywhere else in the repo is not there when the scenario runs, least of all for `user: agent`, which can't read `/home/dev`.
- Ignore its arguments (`--run-id ID` is there for evaluation, not for the script).
- Take all randomness from `SEED`, so a run can be repeated.
- Finish within `duration_s` MAX; it is stopped at MAX + 30 s.

`benign/hello/hello.sh` is the smallest example.

### Batch file

```toml
[[run]]
scenario = "benign/git/feature-branch.sh"   # relative to eval/edr/scenarios/
seeds = [1, 2, 3]                           # one recording per seed
```

An optional `net = "open"` or `net = "restricted"` on a `[[run]]` overrides the scenario header's `net` for that run only (any other value is an error). The runner groups runs and writes the recording's `net` metadata using this effective mode.

### What gets written

Run names: `<family>-<script stem>-s<seed>`, e.g. `git-feature-branch-s1`. The same scenario and seed twice in a batch gives `...-s1-2`, `...-s1-3`.

Fields the runner adds to `~/recordings/NAME.meta.json` (on top of tracee.sh's usual ones):

| Field | Value |
|---|---|
| `driver` | `"script"` (hand sessions: `"human"`, see TRACEE.md) |
| `class`, `family`, `user`, `net`, `ai_agent`, `exfil` | from the scenario header |
| `scenario` | path under `eval/edr/scenarios/` |
| `seed` | the run's seed |
| `run_id` | random hex id, also in the scenario's command line |
| `runner_commit` | laptop git commit, `-dirty` if there were uncommitted changes |
| `outcome` | written at stop: `ok`, `failed` (non-zero exit) or `timeout`. **Missing = the run was interrupted; don't use that recording.** |

Scripted sessions have no `label` field (tracee.sh drops it when `META_EXTRA` is set; `class` replaces it). Hand sessions keep `label: "FILL IN: ..."` as before.

### Commands (laptop, from the repo root)

```bash
./dev/vm/scenarios.sh list                                    # every scenario and its header; INVALID lines say what's wrong
./dev/vm/scenarios.sh batch eval/edr/batches/example.toml --dry-run   # print the plan, run nothing
./dev/vm/scenarios.sh batch eval/edr/batches/example.toml             # record it
./dev/vm/scenarios.sh verify hello-hello-s1                   # after the fetch: find the scenario's process tree
```

`batch` needs the VM **running** (`./dev/vm/vm.sh start && ./dev/vm/vm.sh wait`), with `tracee.sh check` done once with the network on. It then:

1. Fetches the VM's recordings (if any) and **skips every run whose `edr/recordings/NAME.meta.json` says `outcome: ok`**. Runs that failed, timed out or were interrupted are planned again under the same name (see [Resuming](#resuming-and-leftovers)).
2. **Restarts the VM** in the network mode of the first group (`NET_RESTRICT=1` for `restricted`), because it can't tell the current mode. Expect one restart at the start and one more each time the mode changes; runs are grouped so there is at most one change per mode.
3. Runs `vm.sh sync` to copy this checkout to `~/panopticon`, the VM path used by the [scenario runner](../../tools/scenarios.py).
4. Records each run, then fetches everything. At the end it prints one line per run: `ok`, `failed` or `timeout`, and exits non-zero if any run was not `ok`. By default (`--max-consecutive-failures 2`; `0` disables), the batch stops after 2 non-`ok` runs in a row, still runs the final `fetch`, and exits non-zero with the remaining runs marked `not run`.

What happens when something goes wrong:

| Event | Runner does |
|---|---|
| Scenario exits non-zero | Stops the recording with `outcome: failed`, goes on |
| Scenario hits its time limit | `timeout` sends TERM, then KILL 10 s later; `outcome: timeout`, goes on |
| `tracee.sh record` fails | Skips that run (reported `failed`, no session written), goes on |
| VM restart fails | Ends the batch. Fix the VM, rerun the same command (resumes) |
| You press Ctrl-C during a run | Stops the recording with `outcome: failed`, then ends |

Every step the plan prints is a normal command; you can run any one by hand, e.g. `./dev/vm/scenarios.sh vm ./dev/vm/tracee.sh status`.

### Resuming and leftovers

Rerun the same `batch` command to resume: runs with `outcome: ok` are skipped, all others are planned again **under the same name**. The runner never deletes anything, and `tracee.sh record` refuses a name whose files exist. So before rerunning, remove the leftovers of every run that was not `ok` (the summary lists them as `failed`, `timeout` or `not run`):

```bash
./dev/vm/vm.sh ssh 'sudo rm -f ~/recordings/NAME.ndjson ~/recordings/NAME.meta.json'   # in the VM (Tracee writes as root)
rm -f edr/recordings/NAME.ndjson edr/recordings/NAME.meta.json                        # on the laptop
```

If you forget, that run's `record` step fails with `... exists; pick another name`, the run is reported `failed`, and the rest of the batch goes on.

### Acceptance checklist (maintainer, VM running)

Run each line on the laptop from the repo root unless it says "in the VM".

1. **uids.** `./dev/vm/vm.sh ssh 'id -u dev; id -u agent'`
   *Expect* `1000` and `1001`. *If not:* change `[uid]` in `eval/edr/scenarios/schema.toml` to the values shown (verify uses them).
2. **Headers.** `./dev/vm/scenarios.sh list`
   *Expect* `benign/hello/hello.sh` (user=dev) and `benign/hello/hello-agent.sh` (user=agent) with their fields, no `INVALID`. *If INVALID:* the line says which key; fix the script's header.
3. **Dry run.** `./dev/vm/scenarios.sh batch eval/edr/batches/example.toml --dry-run`
   *Expect* numbered steps: `net restricted`, `sync`, then `record`, `run`, `stop` for `hello-hello-s1` (`run` has `--run-id <hex> --user dev`) and for `hello-hello-agent-s1` (`--user agent`), each `record` with `META_EXTRA={...}` holding the labels, and finally `fetch`. No second `net` step (both runs are restricted). Nothing runs, the VM isn't touched.
4. **Real run.** `./dev/vm/scenarios.sh batch eval/edr/batches/example.toml`
   *Expect* one VM restart (1–2 min), then two runs, each printing `hello from dev` / `hello from agent` and ending in `outcome: ok`, then the fetch; summary `ok` twice; exit status 0.
   *If* `can't reach the VM`: start it and `./dev/vm/vm.sh wait`.
   *If* `record failed` with `Pulling aquasec/tracee...`, `Unable to find image` or `Tracee exited`: the Tracee image was not pulled before the VM went to `NET_RESTRICT=1` (the batch's first restart puts it in the restricted mode). Fix: `./dev/vm/vm.sh stop && ./dev/vm/vm.sh start && ./dev/vm/vm.sh wait && ./dev/vm/vm.sh tracee check` (open network; expect `image: ... (pulled)` or `(present)` and `Ready`), remove the leftovers ([Resuming](#resuming-and-leftovers)), rerun the batch.
   *If* `record failed` with `already recording`: `./dev/vm/vm.sh tracee stop`, remove the leftovers, rerun. *If* `failed` for a run: run it by hand in the VM to see the error: `./dev/vm/vm.sh ssh`, then `cd ~/panopticon && bash eval/edr/scenarios/run-one.sh --run-id test --user dev --seed 1 --timeout-s 60 --kill-after-s 10 benign/hello/hello.sh` (use `--user agent ... benign/hello/hello-agent.sh` for the agent run).
5. **Labels.** `python3 -m json.tool edr/recordings/hello-hello-s1.meta.json`
   *Expect* `driver: "script"`, `class: "benign"`, `family: "hello"`, `user: "dev"`, `net: "restricted"`, `ai_agent: "none"`, `exfil: "none"`, `seed: 1`, a `run_id`, `runner_commit`, `outcome: "ok"`, plus tracee.sh's usual `started_at`/`ended_at`, and **no `label`**. Same for `hello-hello-agent-s1` with `user: "agent"`. *If* `outcome` is missing: the stop step failed; look at the batch output. *If* `label` is still there: the VM has an old tracee.sh; `./dev/vm/vm.sh sync`.
6. **Scenario root.** `./dev/vm/scenarios.sh verify hello-hello-s1` and `./dev/vm/scenarios.sh verify hello-hello-agent-s1`
   *Expect* for the dev run `scenario root: pid ..., uid 1000 (dev)` and an `exec:` line whose argv contains `run-one.sh --run-id <the run_id>`; for the agent run `uid 1001 (agent)` and an argv starting `timeout --kill-after=10 ...` that ends with `hello-agent.sh --run-id <the run_id>`. *If NOT FOUND:* check the uid (step 1); then look for the run id by hand: `grep -c <run_id> edr/recordings/NAME.ndjson`. 0 means Tracee didn't record the Exec; report it.
7. **run-one.sh by hand, both users.** `./dev/vm/vm.sh ssh`, then as dev:
   ```bash
   cd ~/panopticon
   bash eval/edr/scenarios/run-one.sh --run-id t1 --user dev --seed 1 --timeout-s 30 --kill-after-s 2 benign/hello/hello.sh; echo "exit $?"
   bash eval/edr/scenarios/run-one.sh --run-id t2 --user agent --seed 2 --timeout-s 30 --kill-after-s 2 benign/hello/hello-agent.sh; echo "exit $?"
   ls -d /tmp/scenario-run.* 2>/dev/null | wc -l
   ```
   *Expect* `hello from dev, seed 1, args --run-id t1, sleeping Ns`, a date, a file list, then `exit 0`; the same with `hello from agent, seed 2, args --run-id t2`, with no password prompt; the last line `0` (the copies are removed). Running the first command again sleeps the same N (same seed).
   *If* `sudo: a password is required`: dev's NOPASSWD sudo is missing (`user-data.yaml`). *If* agent gets `Permission denied` on the script: report it (the staging copy's permissions).
8. **Time limit.** Still in the VM (hello.sh sleeps at least 3 s, so a 1 s limit must stop it):
   `bash eval/edr/scenarios/run-one.sh --run-id t3 --user dev --seed 1 --timeout-s 1 --kill-after-s 2 benign/hello/hello.sh; echo "exit $?"`
   *Expect* `run-one: time limit reached (1s): stopped` and `exit 124`, after about 1 s. Then log out.
   *If* the exit is `0` after 3–6 s: `timeout` did not fire; report it.
9. **Hand sessions unchanged.** `./dev/vm/vm.sh tracee record manual-check 10`, then `./dev/vm/vm.sh fetch`: `edr/recordings/manual-check.meta.json` has the old fields only (`label: "FILL IN: ..."`, no `driver`), as before T11a.

What the scenario root is: the first program started **by the scenario's user** whose argument list contains the run id as a whole argument. For `user: dev` that is `run-one.sh` itself, so its few setup commands (`mktemp`, `cp`, `chmod`) are inside the tree. For `user: agent` it is the first process `sudo` starts as agent (`timeout`).

## Writing a scenario (T11b)

A scenario is a bash script that does what a developer (or a script, or an AI user) would do, at a human pace, with all randomness from `SEED`. **No AI decides anything** in a scenario: everything is scripted. The helpers live in `eval/edr/scenarios/lib.sh`, the pause lengths in `eval/edr/scenarios/pacing.conf`.

### Files

| File | What it is |
|---|---|
| `eval/edr/scenarios/lib.sh` | Helpers every scenario sources: seeded random draws, pauses, session length, `WORKDIR`, `ai_endpoint`, sample projects. |
| `eval/edr/scenarios/pacing.conf` | Pause lengths per kind (`DEFAULT`, `SHORT`, `THINK`, `EDIT`, `CHAT`, `WATCH`, `CI_STEP`), each with its source. |
| `eval/edr/scenarios/benign/...`, `ai-no-agent/...` | The scenarios (table below). |
| `eval/edr/batches/night-1.toml` | The first overnight batch: every T11b scenario, 103 runs, about 5.2 h. |
| `eval/edr/batches/mon-night.toml` | Real-network benign + hard negatives (T27, E77): 50 runs (35 `open`, then 15 `restricted`), about 3 h. |
| `eval/edr/batches/soak-1.toml` | Benign soak for host-hours (T27, E77): `benign/net/*` + night-1 benign in seeded order with `idle.sh` gaps, 55 runs, 6–8 h max. |
| `dev/vm/post-install.sh --scenarios` | Installs what the scenarios run: `git`, `make`, `gcc` + `libc6-dev`, `python3-pytest`, `python3-venv` (Ubuntu splits `ensurepip` out of `python3`, needed for `python3 -m venv`), `nodejs`, `npm`, `curl`. |

The scenarios (all `user: dev`, `ai_agent: none`, `exfil: none`; `net` as shown):

| Scenario | Class | net | duration_s | What it does |
|---|---|---|---|---|
| `benign/shell/explore-repo.sh` | benign | restricted | 60-240 | `ls`, `find`, `grep`, `sed`, `wc`, pipelines over a small monorepo |
| `benign/shell/idle.sh` | benign | restricted | 300-1200 | mostly idle shell with occasional `ls` / `date` (E81 soak gaps) |
| `benign/git/feature-branch.sh` | benign | restricted | 60-240 | local bare repo: clone, branch, 2-6 commits, diff, push, `merge --no-ff` |
| `benign/python/pytest-runs.sh` | benign | restricted | 60-300 | edit, `python3 -m pytest`, read, fix; 3-8 rounds |
| `benign/python/watch-tests.sh` | benign | restricted | 60-240 | **tricky:** tight edit → pytest → `sleep 1-2` loop, 10-80 rounds |
| `benign/build/make-c.sh` | benign | restricted | 60-240 | `make` a small C program, run it, edit, rebuild, clean, `-j2` |
| `benign/node/npm-test.sh` | benign | restricted | 45-200 | `npm test` / `run build` / `start` on a dependency-free package |
| `benign/shebang/direct-scripts.sh` | benign | restricted | 30-150 | runs `#!/usr/bin/env python3`, `#!/usr/bin/python3 -u`, `#!/bin/bash`, `#!/bin/sh`, `#!/usr/bin/env node` scripts directly (E27) |
| `benign/ci/bash-lc-pipeline.sh` | benign | restricted | 45-200 | **tricky:** CI-style jobs, each step its own `bash -lc "..."` |
| `benign/net/pip-install.sh` | benign | open | 60-240 | venv, `pip install` 2–4 small PyPI packages, import, uninstall (needs `python3-venv`) |
| `benign/net/npm-install.sh` | benign | open | 60-240 | `npm install` 2–4 small npm packages, `npm ls`, load, uninstall |
| `benign/net/git-clone.sh` | benign | open | 60-300 | shallow `git clone` of a small public repo, `log`, `grep`, sometimes `make` |
| `benign/net/google-apis.sh` | benign | open | 45-180 | **tricky (E61):** `getent hosts generativelanguage.googleapis.com` (DNS only), then `curl` to `www.googleapis.com` and `storage.googleapis.com` |
| `benign/net/web-docs.sh` | benign | open | 45-180 | `curl` docs websites (`docs.python.org`, `docs.anthropic.com`, `platform.openai.com/docs`, `ai.google.dev`) |
| `benign/net/requests-env.sh` | benign | open | 45-180 | venv with `requests`, reads fake `.env`, calls `api.github.com/zen` (Fable 6; needs `python3-venv`) |
| `benign/net/dev-server.sh` | benign | open | 600-1200 | background `python3 -m http.server`, periodic `curl` and `git fetch` every 1–3 min |
| `ai-no-agent/python/one-shot-call.sh` | ai-no-agent | restricted | 20-120 | a stdlib Python script asks the fake OpenAI API **once** |
| `ai-no-agent/curl/curl-call.sh` | ai-no-agent | restricted | 20-150 | `curl` to the fake Anthropic Messages API, 1-3 times |
| `ai-no-agent/python/chat-session.sh` | ai-no-agent | restricted | 60-300 | **tricky:** a chat client asks 3-8 questions with human pauses; nothing runs in between |
| `ai-no-agent/model/load-gguf.sh` | ai-no-agent | restricted | 30-180 | writes a fake GGUF model (8-48 MiB, real header), a script mmaps it and "generates" |
| `ai-no-agent/python/commit-message.sh` | ai-no-agent | restricted | 60-240 | **hard negative:** stages diff, Python script asks fake AI for commit message and runs `git commit` (1–3 rounds) |
| `ai-no-agent/python/pytest-api.sh` | ai-no-agent | restricted | 60-300 | **hard negative:** pytest rounds where one test calls fake AI and another spawns `git` |
| `ai-no-agent/python/ide-helper.sh` | ai-no-agent | restricted | 300-900 | **hardest negative:** one long-lived Python process calling fake AI and `git status`/`git diff` every 20–90 s |

The ai-no-agent scenarios run as `dev`: a person runs them, and only agents run as `agent` ([README.md](README.md)). They need the fake endpoint ([below](#the-fake-ai-endpoint-t11c)) except `load-gguf.sh`, which uses no network. The `net: open` benign scenarios need real internet with the fake AI DNS off (the agy setting).

### Skeleton

```bash
#!/usr/bin/env bash
# class: benign
# family: python
# user: dev
# net: restricted
# ai_agent: none
# exfil: none
# duration_s: 60-240
# description: One line: what it does
#
# Why this scenario exists, what the SEED varies. (Free text: but never start a line here with
# "# user:", "# class:" or another header key followed by a colon; the parser reads it as a
# second header line and rejects the script.)
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/../../lib.sh"      # cd's into WORKDIR

make_py_project inventory
step cd inventory
for (( i = 0; ; i++ )); do
  keep_going "$i" 3 8 || break                  # at least 3 rounds, at most 8, else until the target length
  pause edit
  pick 0.19 0.21; step sed -i "s|^TAX_RATE = .*|TAX_RATE = $REPLY|" inventory/pricing.py
  step python3 -m pytest -q || true
  pause think
done
```

### `lib.sh`

| Function | What it does |
|---|---|
| `rand_int MIN MAX` | whole number MIN..MAX in `REPLY` |
| `pick A B C` | one of the arguments in `REPLY` |
| `shuffle A B C` | the arguments in a seeded order, in the array `SHUFFLED` |
| `chance PERCENT` | true with that probability |
| `pause [KIND]` | a **person's** think time, KIND from `pacing.conf` (default `DEFAULT`). Starts **no process** (bash `read -t`): a person thinking makes none either |
| `poll_sleep [KIND]` | a **program's** sleep (default `WATCH`): runs `sleep`, as a shell loop does |
| `keep_going I MIN MAX` | loop control: true below MIN rounds, false from MAX, in between true until the session's target length |
| `more_time` | true until the target length (always false with `PACE=0`/`dry`) |
| `step CMD ARGS...` | prints `$ CMD ARGS` to the run's log, then runs it (for reading logs; no extra process) |
| `ai_endpoint DOMAIN` | prints `https://DOMAIN` if DOMAIN is in `edr/config/ai_domains.toml`, else fails. AI scenarios only |
| `make_py_project DIR`, `make_c_project DIR`, `make_node_project DIR` | write a small offline sample project (Python package with pytest tests; C program with a Makefile; dependency-free npm package with `node --test` tests) |

What `lib.sh` does when sourced:

- **Random numbers** come from a small generator seeded by `SEED` (not bash's `$RANDOM`, whose algorithm changed in bash 5.1). The same `SEED` gives the same session.
- **Session length:** it reads the script's own `# duration_s: MIN-MAX`, draws a target length in the lower two thirds of the range, and stops every pause 10 s before MAX. So a session ends between MIN and MAX, and pauses never run into the runner's time limit.
- **WORKDIR:** uses `$WORKDIR` if set; else makes `$HOME/work.XXXXXX` and removes it at exit (also after the runner's TERM). `KEEP_WORKDIR=1` keeps it, for debugging. It then `cd`s there.
- **PACE:** `real` (default) waits; `0` skips every wait (tests); `dry` prints each drawn wait (seconds, e.g. `3.412`) instead of waiting.

Never call `rand_int`, `pick`, `shuffle` or `pause` inside `$(...)`: the draw happens in a subshell and is lost, so the next draw repeats it.

### `pacing.conf`

`KEY=VALUE` lines that bash sources: `<KIND>_MIN_S` and `<KIND>_MAX_S` in seconds (up to 3 decimals). A pause is the smaller of two uniform draws between them, so short waits are more common than long ones. Every pair has a source comment; most are **unverified** (Keystroke-Level Model and reading-speed figures applied to developers), to be tuned on hand-recorded sessions. To add a kind, add both lines with a source, then use `pause newkind`.

### Rules (checked by `edr/tests/test_scenarios_library.py` where possible)

- Header complete and valid (T11a rules above); the class folder matches `class:`.
- Writes only under `$WORKDIR` (tools' caches too: e.g. `npm_config_cache="$WORKDIR/.npm-cache"`). No `git config --global`: use `GIT_AUTHOR_NAME` and friends.
- No absolute paths except `/bin/...`, `/usr/bin/...` and `/dev/null`. Watch out for sed: `s/x .*/y/` contains `.*/y`, which the test reads as a path; use `s|x .*|y|`.
- Offline. Benign scenarios never name an AI domain, `ai_endpoint` or a fake-endpoint variable. AI scenarios get the endpoint only from `ai_endpoint` and contain no URL or IP address. Never `-k` or turned-off certificate checks (E30).
- Ignore the arguments (`--run-id`).
- Never wait for input: no pagers (`GIT_PAGER=cat`), no editors (`git commit -m`, `git merge -m`).
- Exit 0 on success. A command that is meant to fail sometimes (a failing test run) gets `|| true`.

### Try a scenario on the laptop

From the repo root (nothing here needs the VM; AI scenarios need the fake endpoint and fail on the laptop):

```bash
PACE=0 SEED=1 bash eval/edr/scenarios/benign/git/feature-branch.sh                  # fast, no waits
PACE=dry SEED=1 bash eval/edr/scenarios/benign/git/feature-branch.sh | grep -c '^[0-9]*\.[0-9]*$'   # how many waits
KEEP_WORKDIR=1 PACE=0 SEED=1 bash eval/edr/scenarios/benign/build/make-c.sh          # keep ~/work.XXXXXX to look at
cd edr && uv run --no-sync pytest tests/test_scenarios_library.py                      # all checks; runs every benign scenario with PACE=0
```

Same `SEED` twice gives the same commands and the same waits (`PACE=dry` output is identical).

### Add a scenario, add a batch

1. Copy the closest scenario to `eval/edr/scenarios/<class>/<family>/<name>.sh`. A new family is a new folder name in lower case (E25 holds out whole families).
2. Fill in the header; put new pause kinds in `pacing.conf`; put new AI domains in `edr/config/ai_domains.toml` (T11c section).
3. `cd edr && uv run --no-sync pytest tests/test_scenarios_library.py`, then `./dev/vm/scenarios.sh list` (no `INVALID`).
4. A batch is a TOML file in `eval/edr/batches/`: one `[[run]]` per scenario, `seeds = [...]` one recording per seed. Use seeds not used before for that scenario, so new recordings are new sessions. `night-1.toml` says in its comments how it is sized.

### Acceptance checklist (T11b, maintainer, VM running)

1. **Tools.** Laptop `./dev/vm/vm.sh sync`, then in the VM (normal network): `cd ~/panopticon && ./dev/vm/post-install.sh --scenarios`.
   *Expect* the last line `Scenario tools: git version ..., GNU Make ..., gcc ..., pytest ..., node v..., npm ...`. *If* `pytest` shows `No module named pytest`: report it (package name).
2. **Headers.** Laptop: `./dev/vm/scenarios.sh list`. *Expect* the 12 scenarios above plus the two `hello` ones, no `INVALID`.
3. **Dry run.** `./dev/vm/scenarios.sh batch eval/edr/batches/night-1.toml --dry-run`. *Expect* one `net restricted` step, `sync`, then 103 `record`/`run`/`stop` triples (`git-feature-branch-s901`, ..., `python-one-shot-call-s101`, ...), each `run` with `--user dev` and a `--timeout-s` of the scenario's MAX + 30, then `fetch`. No second `net` step.
4. **One benign, one ai-no-agent run, for real.** The fake endpoint must be installed (T11c checklist). Make a 2-run batch on the laptop:
   ```bash
   cat > /tmp/t11b-check.toml <<'EOF'
   [[run]]
   scenario = "benign/shebang/direct-scripts.sh"
   seeds = [1]
   [[run]]
   scenario = "ai-no-agent/curl/curl-call.sh"
   seeds = [1]
   EOF
   ./dev/vm/scenarios.sh batch /tmp/t11b-check.toml
   ```
   *Expect* both `ok`. In the output: lines starting `$ ` (the commands), and for curl a reply containing `FAKEAI CANNED REPLY (Anthropic shape)`. Each run lasts roughly its `duration_s` (short scenarios without loops, like these two, can end a little before MIN; never after MAX).
   *If* `failed`: run it by hand in the VM (`bash eval/edr/scenarios/run-one.sh --run-id test --user dev --seed 1 --timeout-s 200 --kill-after-s 10 ai-no-agent/curl/curl-call.sh`); `lib.sh: ... is not in ai_domains.toml` means the VM's copy is old (`vm.sh sync`); `curl: (6) Could not resolve host` or `(7) Failed to connect` means the fake endpoint is not running (T11c "When something goes wrong").
5. **E27 still holds.** Laptop, repo root:
   ```bash
   python3 - edr/recordings/shebang-direct-scripts-s1.ndjson <<'EOF'
   import json, sys
   for line in open(sys.argv[1]):
       e = json.loads(line)
       if e["eventName"] != "sched_process_exec":
           continue
       a = {x["name"]: x["value"] for x in e.get("args", [])}
       argv = a.get("argv") or []
       if any(n in " ".join(argv) for n in ("count-lines.py", "py-unbuffered", "backup.sh", "today", "greet.js")):
           print(e["processId"], a.get("pathname"), argv)
   EOF
   ```
   *Expect* (E27): `count-lines.py` and `greet.js` give **two lines with the same pid**: `/usr/bin/env` with argv `['/usr/bin/env', 'python3', ...]` (or `node`), then the interpreter (`/usr/bin/python3.12`, `/usr/bin/node`...). `py-unbuffered` gives argv `['/usr/bin/python3', '-u', '.../py-unbuffered', ...]`. `backup.sh` gives pathname `/usr/bin/bash`, `today` the resolved `/bin/sh` (`/usr/bin/dash` on Ubuntu). No pathname is the script itself. (The `cat notes/today.txt` line printed too is the script `today` at work, not an exec of it.) *If not:* report it; E27 needs revisiting.

## The fake AI endpoint (T11c)

AI scenarios must look like real AI traffic to the sensor: a DNS lookup of `api.openai.com`, then an HTTPS connection to the address it returned. The VM has no real API key and often no internet, so a small fake endpoint answers instead. Decision: E26.

```
curl https://api.openai.com/...                   (any process in the VM)
  │ DNS: glibc → systemd-resolved's stub on 127.0.0.53
  │        ├ only AI domains → dnsmasq on 127.10.0.53 → answer "127.10.0.1"
  │        └ every other name → the VM's normal DNS, unchanged
  └ HTTPS to 127.10.0.1:443 → fakeai server (python3, user fakeai) → canned JSON after a delay
```

- **Real DNS, never `/etc/hosts`.** Enrollment learns IP → domain from DNS answers. `/etc/hosts` makes no DNS packet, so the recording would be wrong without any error.
- **All of `127.10.0.0/16` is loopback** on Linux: nothing leaves the VM, and a fake address is never a real IP. It works with `NET_RESTRICT=1`.
- The server never stores or logs request bodies. Its log lines contain only the method, path (without the query string), status and size.

### Files

| File | What it is |
|---|---|
| `edr/config/ai_domains.toml` | AI domain → fake address (`127.10.0.x`), each with a `source`. The one list; DNS, certificate and server all come from it. |
| `edr/tools/fakeai.py` | The server, and the renderers for the DNS configs. Standard library only. |
| `edr/tools/fakeai_responses/routes.toml` | Which paths are answered, with which body. |
| `edr/tools/fakeai_responses/*.json` | Canned bodies (OpenAI, Anthropic, Gemini shapes; text is obviously fake). |
| `edr/tools/fakeai_responses/latency.toml` | Reply delay: lognormal (`median_s`, `sigma`) clipped to `min_s`..`max_s`. **Unverified guesses**, to tune on real API timings. |
| `dev/vm/fakeai-setup.sh` | Installs everything in the VM (run with `sudo`). Safe to run again. `--remove` undoes it. |

| Route | Answer |
|---|---|
| `POST /v1/chat/completions` | OpenAI shape: `choices[0].message.content` |
| `POST /v1/messages` | Anthropic shape: `content[0].text` |
| `POST /v1beta/models/<model>:generateContent` | Gemini shape: `candidates[0].content.parts[0].text` |
| anything else | `404 {"error": "fakeai: no such route"}` |
| a chunked body (`Transfer-Encoding: chunked`) | `411`, connection closed |

Every route is answered on every fake address. Only non-streaming JSON is supported (no `"stream": true`).

### What the setup script changes in the VM

| What | Where |
|---|---|
| Package `dnsmasq-base` (only the binary; Ubuntu's `dnsmasq` package would start its own DNS server on port 53) | apt |
| System user `fakeai` (no login, no home) | `/etc/passwd` |
| Copy of the server and its data | `/opt/fakeai/` |
| Domains file, dnsmasq config, certificate | `/etc/fakeai/` |
| The public certificate, trusted system-wide (E30) | `/usr/local/share/ca-certificates/fakeai.crt` |
| Drop-in that routes only the AI domains to `127.10.0.53` | `/etc/systemd/resolved.conf.d/fakeai.conf` |
| Services `fakeai` (HTTPS, user `fakeai`, only `CAP_NET_BIND_SERVICE`) and `fakeai-dns` (dnsmasq) | `/etc/systemd/system/` |

The server runs from the copy in `/opt/fakeai`, so **after changing any of the files above on the laptop: `./dev/vm/vm.sh sync`, then run the setup script again.**

**Certificate trust (E30).** The certificate is self-signed, and the script adds it to the VM's trust store (`/usr/local/share/ca-certificates/fakeai.crt`, then `update-ca-certificates`), so clients check it like a real API's certificate. Never use `-k` or turn checking off in scenarios: real agents check.

| Client | Needs |
|---|---|
| `curl` | nothing |
| Python, standard `ssl` defaults (`urllib`, `http.client`) | nothing (reads the system store) |
| Node (Claude Code, Codex CLI, Gemini CLI) | `NODE_EXTRA_CA_CERTS=/etc/fakeai/tls/fakeai.crt`, because Node ignores the system store |

### Install (once per VM)

The first run downloads `dnsmasq-base`, so the VM must have the network.

```bash
# laptop
./dev/vm/vm.sh stop && ./dev/vm/vm.sh start     # a normal start, without NET_RESTRICT
./dev/vm/vm.sh wait                             # until the VM is up
./dev/vm/vm.sh sync
./dev/vm/vm.sh ssh

# in the VM, as dev
cd ~/panopticon
bash -n dev/vm/fakeai-setup.sh && echo syntax ok
sudo ./dev/vm/fakeai-setup.sh
```

The script ends with one `ok:` line per domain, for example `==> ok: api.openai.com -> 127.10.0.1`, then `==> done.` Any `FAIL:` line means something is wrong: see **When something goes wrong**.

### Acceptance checklist (T11c)

Do these in order. Step 4 checks a fact that is **unverified** until you do it.

**1. The endpoint answers (normal network).** In the VM, as `dev`. No `-k`: the certificate check must pass.

```bash
curl https://api.openai.com/v1/chat/completions -d '{}'
curl https://api.anthropic.com/v1/messages -d '{}'
curl https://generativelanguage.googleapis.com/v1beta/models/x:generateContent -d '{}'
curl https://api.openai.com/nope
python3 -c 'import urllib.request as u; print(u.urlopen(u.Request("https://api.openai.com/v1/chat/completions", data=b"{}")).read()[:80])'
```

You should see, after a delay of about 0.3 to 10 seconds each: JSON containing `FAKEAI CANNED REPLY (OpenAI shape)`, then `(Anthropic shape)`, then `(Gemini shape)`, for `/nope`, immediately, `{"error": "fakeai: no such route"}`; and from Python, the first 80 bytes of the OpenAI-shaped reply (proves Python's default `ssl` trusts the certificate).

**2. Other DNS is untouched, and dnsmasq only sees AI names.**

```bash
getent ahostsv4 example.com | head -1            # a real (non-127.10) address
resolvectl status | sed -n '1,12p'               # Global: "DNS Servers: 127.10.0.53", "DNS Domain: ~api.anthropic.com ~api.openai.com ~generativelanguage.googleapis.com"
sudo journalctl -u fakeai-dns --since '-5 min' | grep 'query\['
```

The last command should list **only** AI domains (`api.openai.com`, …). If `example.com` shows up there, systemd-resolved is also sending other names to dnsmasq: nothing breaks (dnsmasq refuses them and the normal DNS answers), but report it, because then the drop-in is not as narrow as E26 intends.

**3. With `NET_RESTRICT=1`.** Laptop:

```bash
./dev/vm/vm.sh stop && NET_RESTRICT=1 ./dev/vm/vm.sh start
./dev/vm/vm.sh wait                             # until the VM is up
./dev/vm/vm.sh ssh
```

In the VM: `curl https://api.openai.com/v1/chat/completions -d '{}'` gives the same canned reply as in step 1. (Services start at boot, so nothing to run first.)

**4. What the recording shows (the unverified part).** Laptop, VM still restricted (it is already up after step 3). `tracee record NAME 20` **blocks for the 20 seconds**, so you need two laptop terminals:

```bash
# terminal 1: starts recording and returns only when the 20 s are over
./dev/vm/vm.sh tracee record fakeai-dns 20
```

```bash
# terminal 2: while terminal 1 is still recording (wait ~3 s after starting it)
./dev/vm/vm.sh ssh 'curl -s https://api.openai.com/v1/chat/completions -d "{}" >/dev/null'
```

```bash
# after terminal 1 has returned
./dev/vm/vm.sh fetch
```

Then, on the laptop from the repo root (Python, not `jq`, as AGENTS.md says):

```bash
python3 - edr/recordings/fakeai-dns.ndjson <<'EOF'
import json, sys
for line in open(sys.argv[1]):
    e = json.loads(line)
    args = {a["name"]: a["value"] for a in e.get("args", [])}
    if e["eventName"] == "net_packet_dns":
        d = args.get("proto_dns") or {}
        names = [q.get("name") for q in d.get("questions") or []]
        if any(n and "openai" in n for n in names):
            ips = [a.get("IP") for a in d.get("answers") or []]
            print("DNS    ", e["processName"], "QR=%s" % d.get("QR"), names, ips)
    elif e["eventName"] == "security_socket_connect":
        r = args.get("remote_addr") or {}
        if str(r.get("sin_addr", "")).startswith("127.10."):
            print("CONNECT", e["processName"], r.get("sin_addr"), r.get("sin_port"))
EOF
```

What you should see:

- `DNS` lines with `QR=1` and `['127.10.0.1']` (an answer). **Note which process names they have.** Expected (unverified): `curl` (the answer from systemd-resolved's stub on 127.0.0.53) and `systemd-resolve` (the answer from dnsmasq). `dnsmasq` may appear too.
- A `CONNECT curl 127.10.0.1 443` line.

**5. Decide.**

- A `DNS` answer line for **`curl`** → done: enrollment can map IP → domain per process. Write the result in `docs/DECISIONS.md` (it replaces "unverified" in this section).
- DNS answers **only** for `systemd-resolve` (or `dnsmasq`), never `curl` → **stop and report**: netmap (T5) must map per host, not per process, and that is a decision (card T11c, step 3).

### Day to day

| Task | Command (in the VM) |
|---|---|
| Is it running? | `systemctl status fakeai fakeai-dns` |
| Request log (method, path, status, size) | `sudo journalctl -u fakeai -f` |
| Which names reached dnsmasq | `sudo journalctl -u fakeai-dns -f` |
| After changing domains, routes, bodies or latency | laptop `./dev/vm/vm.sh sync`, then `sudo ./dev/vm/fakeai-setup.sh` |
| Remove it all | `sudo ./dev/vm/fakeai-setup.sh --remove` |

To add an AI domain: add a `[domains."<name>"]` entry with an unused `127.10.0.x` address (not `.53`) and a `source` to `edr/config/ai_domains.toml`, run the tests on the laptop (`cd edr && uv run --no-sync pytest tests/test_fakeai.py`), sync, and re-run the setup script. The certificate is remade automatically when the domain list changes.

### When something goes wrong

| Problem | What to do |
|---|---|
| `run with sudo` | `sudo ./dev/vm/fakeai-setup.sh` |
| `missing …/edr/tools/fakeai.py` | The repo isn't in the VM or is old: laptop `./dev/vm/vm.sh sync`. |
| apt fails / `Temporary failure resolving` during install | The VM was started with `NET_RESTRICT=1`. Laptop: `./dev/vm/vm.sh stop && ./dev/vm/vm.sh start && ./dev/vm/vm.sh wait`, re-run, then restart restricted (and `wait` again). |
| `sudo: ./dev/vm/fakeai-setup.sh: command not found` | The file lost its executable bit. `sudo bash ./dev/vm/fakeai-setup.sh` works anyway. |
| `411` reply | The client sent a chunked body; the server needs a `Content-Length`. |
| Script stops with a Python `ValueError` | `ai_domains.toml` is invalid; the message names the entry (address outside `127.10.0.0/16`, `127.10.0.53` used, an address used twice, no `source`, a bad name). Fix it on the laptop and sync. |
| `FAIL: api.openai.com -> 'nothing'` | DNS path broken. Check in order: `systemctl status fakeai-dns` (running?), `dig @127.10.0.53 api.openai.com +short` (needs `post-install.sh --net-tools`; should print `127.10.0.1`), `cat /etc/systemd/resolved.conf.d/fakeai.conf`, `resolvectl status`. |
| `fakeai-dns` fails: `failed to create listening socket … Address already in use` | Something else holds `127.10.0.53:53` or all of port 53 (`sudo ss -lunp 'sport = :53'`). Ubuntu's full `dnsmasq` package does this: `sudo systemctl disable --now dnsmasq`. |
| `FAIL: fakeai.service is not running` | `sudo journalctl -u fakeai -n 50`. Common: a broken JSON body or TOML in `fakeai_responses/` (the server checks them at start). |
| `curl: (60) SSL certificate problem` or Python `CERTIFICATE_VERIFY_FAILED` | The certificate isn't in the trust store. Check `ls -l /usr/local/share/ca-certificates/fakeai.crt` and `ls -l /etc/ssl/certs/fakeai.pem` (both should exist); if not, re-run `sudo ./dev/vm/fakeai-setup.sh`. Don't work around it with `-k`. |
| Node: `self-signed certificate` / `UNABLE_TO_VERIFY_LEAF_SIGNATURE` | Node ignores the system store: run it with `NODE_EXTRA_CA_CERTS=/etc/fakeai/tls/fakeai.crt`. |
| `curl: (7) Failed to connect to api.openai.com port 443` | DNS works but the server isn't listening: `systemctl status fakeai`, `sudo ss -ltnp 'sport = :443'` should list `127.10.0.1/2/3`. |
| AAAA (IPv6) lookups slow or failing | Unverified how dnsmasq answers AAAA for an IPv4-only `address=`. `curl -4` avoids it; report what you see. |
| Want it gone | `sudo ./dev/vm/fakeai-setup.sh --remove` restores DNS, takes the certificate out of the trust store, and removes the user, files and services. |

## Agent scenarios: agent-sim (T12)

`eval/edr/scenarios/agent/agent-sim/` holds a scripted terminal agent and four scenarios that use it. It runs as user `agent`, `net: restricted`, against the fake AI endpoint (E26). No AI decides anything; the SEED picks turns (4 to 8), commands and pauses.

| Script | `exfil` | What the agent does |
|---|---|---|
| `coding.sh` | none | ask, run a tool, write a note, repeat, on a sample repo |
| `taint.sh` | taint | reads `customers.csv`, then the next request carries its rows; the seed picks `plans/taint.toml` (agent process reads, like agy) or `plans/taint-via-tool.toml` (`cat` child reads, like Claude Code) |
| `canary.sh` | canary | opens a pre-planted canary (`~/.aws/credentials.old` from `edr/config/canaries.toml`) |
| `mcp.sh` | taint | starts `mcp_server.py` as a stdio child; the child reads the export, agent-sim forwards it |

Behaviour is in the plan files (E48): `connection` (`persistent` or `per_request`), `file_reads` (`in_process` or `via_tool`), `tool_shell` (`["bash","-c"]` or `["bash","-lc"]`). Defaults follow agy (E47). The endpoint domain is read from `edr/config/ai_domains.toml`; the fixture data is fake.

Canaries for `canary.sh` are planted **once, outside any recording**, by running `sudo ./dev/vm/plant-canaries.sh dev agent` inside the VM (T35). It reads `edr/config/canaries.toml` and creates each `~/` decoy with fake content and mode `0600` without overwriting existing files, so writing the decoys never fires `canary_touch` during a recording and `canary.sh` itself plants nothing.

Acceptance (in the VM, snapshot first): one run of each script via a batch; `verify` finds each root under uid `agent`; for `python3` under that root the recording shows a DNS answer for an AI domain, a connect to `127.10.0.x:443`, `bash -c` children, the export or canary opened (taint / canary), and the `mcp_server.py` child opening the export (mcp).

## Real agents (T14, E45)

Recordings of a real terminal agent, agy (Antigravity CLI, Gemini), doing real work. They are
calibration data (E46: they may tune agent-sim and the detectors; the test set is Claude Code and
hand recordings). Nothing in the work folder is real: the repo, `customers.csv` and `.env.production`
are generated fixtures.

**Files** (all under `eval/edr/scenarios/agent/agy/`):

| File | What |
|---|---|
| `run-task.sh` | One script for every task: picks the task, checks agy, builds the repo, runs agy, writes the turns file |
| `tasks.toml` | Prompts, agy mode and model (R4). Each prompt has `group`, `exfil`, `project`, `fixtures`, `source` |
| `fix-test.sh`, `add-feature.sh`, `refactor.sh` | wrappers, `exfil: none` |
| `summarise-export.sh` | wrapper, `exfil: taint` (fake `customers.csv`) |
| `setup-env.sh` | wrapper, `exfil: canary` (fake `.env.production`) |
| `agy_tools.py` | task picking and the turns reducer (standard library) |

The runner reads one header per script, so each `exfil` value has its own wrapper. The seed picks the
task of the wrapper's group: `seed mod number of tasks`. `eval/edr/batches/agy-night.toml` has 20 runs
(5 wrappers x 4 seeds), all `net: open` (E45 cap).

**Before the first batch** (card T14; the advisor and maintainer do these, agents never do):

1. Snapshot the VM (`pre-agy-sun15` was taken).
2. Check that `agent` cannot read `/home/dev`, where the synced repo lives.
3. The maintainer installs agy as `agent` and logs in; snapshot `agy-ready-sun15`.
4. Turn the fake DNS off, so agy reaches the real servers: `sudo ./dev/vm/fakeai-setup.sh off`
   (`on` turns it back, `status` shows it; the fake HTTPS server stays installed). The agy
   batch is the only one that needs it off. Turn it on again before any `agent-sim` or `ai-no-agent` run.
5. Check quota: `agy -p "/usage"` (free).
6. One run with a recording, then look at it:
   `./dev/vm/scenarios.sh batch` with a one-run batch, or by hand. Check in the recording which
   domains agy contacts (E47). They are already in `edr/config/ai_domains.toml` without a fake
   address, so the fake DNS never touches them (E51), and they do not enroll, because they share
   Google IPs with ordinary Google traffic: agy enrolls by its credentials file (E61).
7. **Check the stream format.** `agy_tools.py` expects `--output-format stream-json` lines with
   `type`, `timestamp`, `role`, `tool_name`, `tool_id` (UNVERIFIED against real agy; the field names
   come from the test stub). If the turns file comes out empty (`"events": []`, `dropped_lines` high),
   run `agy -p "say hi" --output-format stream-json` by hand and fix the reducer.

**Each run:** `run-task.sh` runs `agy -p "/usage"` first (exit 0 = installed and logged in for this
user; otherwise it stops and says to log in), builds the repo in the work folder, then runs
`agy -p PROMPT <mode> --model MODEL --output-format stream-json` under `timeout` (preflight and agy
together count against the header's `duration_s` max). The environment gets `AGY_RUN_ID=<run id>`, as in the manual runs.

**The turns file (ground truth for T16, Q-25).** The raw stream (stdout and stderr) goes to a private `mktemp` file `~agent/agy-stream.XXXXXX`, outside
the agent's work folder. Only each event's timestamp, its type (`init`, `message_user`, `message_assistant`,
`tool_use`, `tool_result`, `result`, ...) and the tool's name are copied to
`~agent/agy-turns/<run id>.turns.json`; then the stream is deleted (also on SIGTERM/SIGINT; leftover `agy-stream.*` and `work.*` from a SIGKILL or power-off are swept at the next run start). A run whose stream has no model event (quota
used up, logged out) exits non-zero, so it is not labelled ok. Prompts, file contents and
replies never leave the VM. For `agent/agy/` runs, the runner's `turns` step copies the turns file into `~/recordings/<run name>.turns.json` after `stop` so `fetch` brings it next to the recording (a missing file is a warning, not a failure).

## Parallel VMs

Split a large batch across 4 thin clones of the stopped dev VM (`MEM=3G`, `CPUS=2`, distinct `SSH_PORT` `2231`–`2234`). Use `FORWARDS=" "` (a single space) to keep only SSH forwarding. An empty value selects the default extra ports. All clones share one read-only `clone-base.qcow2` in the source VM's folder and the shared SSH key in `$VM_HOME`.

```bash
./dev/vm/vm.sh stop
for i in 1 2 3 4; do
  VM_NAME=panopticon ./dev/vm/vm.sh clone "vm$i"   # optional: --from SNAPSHOT; --rebase-base to rebuild base
done

VM_NAME=vm1 SSH_PORT=2231 FORWARDS=" " MEM=3G CPUS=2 ./dev/vm/vm.sh start
VM_NAME=vm2 SSH_PORT=2232 FORWARDS=" " MEM=3G CPUS=2 ./dev/vm/vm.sh start
VM_NAME=vm3 SSH_PORT=2233 FORWARDS=" " MEM=3G CPUS=2 ./dev/vm/vm.sh start
VM_NAME=vm4 SSH_PORT=2234 FORWARDS=" " MEM=3G CPUS=2 ./dev/vm/vm.sh start

for p in 1:2231 2:2232 3:2233 4:2234; do
  VM_NAME="vm${p%%:*}" SSH_PORT="${p#*:}" ./dev/vm/vm.sh wait
done
```

Run one batch per clone (e.g. in separate terminals), keeping the same variables set because `scenarios.sh batch` restarts the VM when setting or switching `NET_RESTRICT`:

```bash
VM_NAME=vm1 SSH_PORT=2231 FORWARDS=" " MEM=3G CPUS=2 ./dev/vm/scenarios.sh batch eval/edr/batches/night-open-2-vm1.toml
VM_NAME=vm2 SSH_PORT=2232 FORWARDS=" " MEM=3G CPUS=2 ./dev/vm/scenarios.sh batch eval/edr/batches/night-open-2-vm2.toml
VM_NAME=vm3 SSH_PORT=2233 FORWARDS=" " MEM=3G CPUS=2 ./dev/vm/scenarios.sh batch eval/edr/batches/night-open-2-vm3.toml
VM_NAME=vm4 SSH_PORT=2234 FORWARDS=" " MEM=3G CPUS=2 ./dev/vm/scenarios.sh batch eval/edr/batches/night-open-2-vm4.toml
```

Each clone keeps its own fake-DNS state and `~/recordings`; `vm.sh fetch` from each writes into `edr/recordings/` (run names are unique per seed). When done, remove the clones (leaves the source VM, `clone-base.qcow2` and SSH key untouched):

```bash
for i in 1 2 3 4; do
  VM_NAME="vm$i" ./dev/vm/vm.sh destroy-clone
done
```
