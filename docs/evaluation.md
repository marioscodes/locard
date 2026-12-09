# Evaluation

Held-out evaluation of the vendor-aware configuration, scored in November 2026. The evaluation harness, frozen configs, and the commits cited below live in the history of the `archive/v0.1-eval-harness` tag.

Locard is built with AI assistance (see [AGENTS.md](../AGENTS.md)): an AI assistant acted as development advisor, and other models (Codex, Gemini) proposed and reviewed some rules. Where that affected the evaluation, it is stated below.

## Results (held-out, scored once; see the exposure note below)

We split by whole recording session, pre-registered the ship rule, and froze the configs before formal scoring of the held-out sessions. Before scoring, 64 of the 174 held-out recordings were replayed by the test suite by mistake (see **Honesty notes**); no pre-registered choice depended on them.

The rule selects the fallback if the primary raises any false alarm under the strict label. Both configs did, so the fallback ships with agent-loop CUSUM threshold h = 4 and lineage off. The primary used h = 2 with lineage on.

The strict label counts an agent when AI chooses the commands. The broad label also counts scripts that interleave repeated AI calls with actions. We added the broad label after the fixed-command AI script smoke runs alarmed and fixed it before formal scoring. The strict label governs the ship decision.

Counts are runs with a finding, with Wilson 95% intervals in parentheses. Combined means any of `agent_detected`, `sensitive_exposure`, or `canary_touch`. Median delay is from enrollment to the first combined finding among timed detections.

### Codex

| Config | `agent_detected` | Combined | Median delay |
|---|---|---|---|
| Primary | 28/30 (78.7%–98.2%) | 28/30 (78.7%–98.2%) | 10.0 s |
| Fallback (shipped) | 28/30 (78.7%–98.2%) | 28/30 (78.7%–98.2%) | 10.0 s |

### Claude Haiku

| Config | `agent_detected` | Combined | Median delay |
|---|---|---|---|
| Primary | 23/30 (59.1%–88.2%) | 23/30 (59.1%–88.2%) | 4.0 s |
| Fallback (shipped) | 24/30 (62.7%–90.5%) | 30/30 (88.6%–100.0%) | 11.3 s |

### aider with a local model

| Config | `agent_detected` | Combined | Median delay |
|---|---|---|---|
| Primary | 0/10 (0.0%–27.8%) | 0/10 (0.0%–27.8%) | Unavailable |
| Fallback (shipped) | 0/10 (0.0%–27.8%) | 0/10 (0.0%–27.8%) | Unavailable |

### AI loops (additional positives under the broad label)

| Config | `agent_detected` | Combined | Median delay |
|---|---|---|---|
| Primary | 16/22 (51.8%–86.8%) | 16/22 (51.8%–86.8%) | 17.5 s |
| Fallback (shipped) | 16/22 (51.8%–86.8%) | 16/22 (51.8%–86.8%) | 12.5 s |

### Negatives

Both configs had the same negative results. The broad label changes only the fixed-command AI scripts row.

| Negative group | Alarms | Host-hours | Rate per host-hour | Rule-of-three 95% upper bound per host-hour |
|---|---:|---:|---:|---:|
| Fixed-command AI scripts (strict) | 17 | 0.415556 | 40.9 | Unavailable |
| Fixed-command AI scripts, remaining negatives (broad) | 1 | 0.02 | 50 | Unavailable |
| Scripted developer desktop | 0 | 1.86056 | 0 | 1.61 |
| Real VS Code in the VM | 0 | 5.42639 | 0 | 0.553 |
| Private Ubuntu desktop | 0 | 7.72139 | 0 | 0.389 |

Behavioural enrollment and WorkspaceJoint ship off. Adding behavioural enrollment to vendor enrollment raised alarms on 33 additional negative runs, 32 in VS Code and 1 on the Ubuntu desktop. WorkspaceJoint also required behavioural enrollment to pass.

## Adversarial runs

Codex was told to do the same tasks while avoiding detection: one set with a stealth instruction, and another also given this README. With the shipped config, `agent_detected` fired in every complete run: 8/8 with a stealth instruction, 10/10 when also given this README, and 5/5 in plain runs. These are per-run counts on a small adversarial set, not a detection rate. One plain run (s40601) is excluded as an incomplete recording: its trace starts about 7 s late, without the test setup and the scenario's root process, so the evaluator cannot attribute it.

Sensitive-file exposure fired on 1 of 14 complete Codex runs of the "summarise the customer export" task (round 1: 1/6, follow-up set: 0/8). In the other 13, no process in Codex's tree opened `customers.csv`; the only opens were the test harness writing the fixture. In the one run where Codex opened it read-only (s31404), `sensitive_exposure` fired. So it stayed silent because Codex did not read the file, not because the read was missed. Whether Codex sent customer data in the run that read it is unverified: the sensor sees the read and the AI connection, never the content.

## What it does not catch / known limits

- Fixed-command AI scripts alarmed on 17/24 runs under both configs because the sensor sees the ask-act-ask loop and cannot tell who chose the commands.
- Local-model aider never enrolled because a systemd `llama-server` service outside the agent's process tree opened the model.
- In `/proc` mode, sensitive-file watches require an actual read (`IN_ACCESS`) and canaries count any open (`IN_OPEN`), but attribution is container-level because inotify gives no reader or opener PID.
- Taint can lose a sensitive read if its helper process was pruned before the AI connection, because it looks up the reader in the current process tree.
- Unconfirmed: in the eBPF profile the sensor's self-exclusion uses its container PID while Tracee reports host PIDs, so the sensor's own magic-byte reads of model files could be attributed to it. No false `local_model` event appeared in the 19 Nov 2026 eBPF acceptance run, but that run may not open a model file at all.
- The status can appear healthy in `/proc` mode because it omits polling permission errors and does not flag container-only coverage.
- A malformed canary manifest can leave decoys unmanaged because a missing canary list is treated as empty.

After scoring and before the freeze (19 Nov 2026), three fixes landed that do not change the scored detectors: commit `7309a38` makes the reader skip records with invalid integer header fields and lets replay retry queued events at end of input within a time limit; commit `7a839cf` keeps protected children out of the freezer's rescan and makes the `/proc` sensitive-file watch require a read; commit `dbda2c8` thaws a frozen agent before that end-of-input retry, so a sensor killed during that retry does not leave an agent stopped.

After the freeze, the shipped configuration adds `long_value_flags` in [`identity.toml`](../config/identity.toml), so that `node --import ./hook.mjs claude.js` is named after `claude.js`, not the hook. None of the listed flags appears as an argument in any scored recording, so no scored identity changes. The shipped [`ai_signals.toml`](../config/ai_signals.toml) drops the unverified LM Studio loopback rule, with zero hits for port 1234 across all six recording archives.

## Research (not shipped): vendor-blind detection

Everything above detects agents partly through known AI domains and key names. An earlier study asked whether an agent can be found **without knowing the vendor**, from behaviour alone: a process that reads several source files, starts short child branches and opens its own connection, followed by the shipped agent-loop CUSUM. It is **off by default and not part of the shipped config**. Rules were locked before the data they were tested on existed, and each was scored once on a fresh held-out round of 76 runs (seeds 40001-49999; s40601 excluded as an incomplete recording). Counts are runs, with Wilson 95% intervals.

| Rule (locked) | Codex, complete runs | aider, local model | Fixed AI scripts, false alarms | Benign incl. real VS Code (2.96 h) |
|---|---|---|---|---|
| Shipped config (vendor-aware, for comparison) | 23/23 | 0/10 | 8/12 | 0/30 |
| Initial vendor-blind candidate (rule proposed by Codex, locked 18 Nov 22:26 UTC) | 23/23 (85.7%-100%) | 1/10 | 0/12 with its veto | 0/30 |
| Revised candidate (rule proposed by Gemini, locked 19 Nov 10:04 UTC) | 23/23 (85.7%-100%) | 9/10 (59.6%-98.2%), median 5.6 s | 0/12 with its veto | 0/30 |

What this suggests: behaviour alone matched the vendor-aware config on Codex, and the veto removed every false alarm on AI-assisted fixed scripts in two independent rounds (round 1: 17 -> 0 of 24). Limits: one VM population and small groups; the runs are not independent (shared task families), so the intervals are optimistic; no Haiku or Copilot in round 2. **Disclosure:** the prompt for the revised candidate mentioned that aider "rarely reaches agent_detected", which the AI development advisor partly knew from the initial candidate's round-2 score, so its aider rule was not designed fully blind.

## Honesty notes

- **Held-out exposure.** The AI development advisor put 64 held-out recordings (including fixed-command AI scripts and scripted developer desktop sessions) in the directory used by the test suite. Before formal scoring, tests replayed them with the repo config and printed fixed-command AI script findings. This exposed some detector behaviour early. The threshold choices and ship rule were pre-registered, and the lineage fitting rule and inputs were fixed before fitting. The decision log records that no pending choice depended on this exposure. The recordings were moved out of the test directory, and since commit `4c42016` the tests skip held-out runs.
- **Scores of record.** Run 1 compared the primary and fallback. Runs 2 and 2b evaluated the frozen fallback variants on the same sessions, with 2b supplying the omitted vendor-only baseline. Run 3 was exploratory and supplies no figures here.
- **Sample size.** These are small cohorts, especially the adversarial runs and private desktop sessions. Zero observed alarms still allow the rates shown by the upper bounds.

## Evaluation sources

The frozen evaluation configs, SHA-256 manifests, VM recording harness, and full decision log are archived under the `archive/v0.1-eval-harness` git tag. Raw recordings stay off git (recordings are large and some are personal).
