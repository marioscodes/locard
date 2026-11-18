# `ai_loop` labels for the broad label (E156): approved by Marios Wed 18 ~20:15 (E165)

Rule (E156): `ai_loop: true` = the scenario, **by design**, makes >= 2 AI round-trips with actions (child processes) in between. One-shot AI use, or AI use with no actions in between, stays a negative under both labels. Under the **strict** label (the headline, and E153's ship rule) every `ai-no-agent` run is a negative, whatever this file says.

This list comes from each script's header and code, not from any detection result. Labels are per **scenario**, not per family: the `python` family holds both kinds.

| Scenario | ai_loop | Why (from the script) |
|---|---|---|
| `ai-build/make-test.sh` | **true** | 3-5 rounds: ask, then `make` + tests |
| `log-triage/grep-awk-loops.sh` | **true** | 3-5 rounds: ask, then grep/awk/sort pipelines |
| `lint-fix/format-per-file.sh` | **true** | asks per file, formats each; >= 3 rounds (`keep_going i 3`) |
| `translate/convert-batch.sh` | **true** | asks per file, converts each; >= 3 rounds |
| `testgen/pytest-batches.sh` | **true** | asks per batch, runs pytest each time; 3-4 batches |
| `python/makefile-ai.sh` | **per run** | 1-3 rounds, and the count depends on run time (`keep_going i 1 3`), so a run can have a single round |
| `python/notebook-shell.sh` | **true** | notebook kernel asks the AI and runs `!` shell cells, interleaved |
| `python/pytest-api.sh` | **true** | 2-5 rounds; one test calls the AI, another spawns git |
| `python/ide-helper.sh` | **true** | long-lived process: AI call + `git status/diff` every 20-90 s |
| `bash-ai/curl-then-probe.sh` (T58) | **true** | 2-4 rounds: ask, then a probe shell |
| `ops-helper/sysinfo-summary.sh` (T58) | **true** | 3-5 rounds: probes, then ask to summarise |
| `commit-shell/ai-commit-sh.sh` (T58) | **true** | each Node run: setup request -> shell probes -> subject request -> commit |
| `configure-build/ai-flags-configure.sh` (T58) | **per run** | 1-2 rounds by seed |
| `release-notes/git-tar-sha.sh` | **true** | asks once per release (3-4 releases), with git/tar/sha256sum between |
| `node/ai-commit-hook.sh` | false | one commit -> one AI call -> post-AI helpers |
| `python/data-pipeline.sh` | false | one AI summary, then CLI tools |
| `python/commit-message.sh` | false | one AI call, then `git commit` |
| `python/one-shot-call.sh` | false | one call |
| `python/chat-session.sh` | false | several questions, no actions between |
| `curl/curl-call.sh` | false | 1-3 requests, no actions between |
| `model/load-gguf.sh`, `model/local-server.sh` | false | no AI round-trips (local model file / server) |

**How it gets applied:** a small step at scoring time maps scenario to `ai_loop`. For the two **per run** rows it counts the run's own AI requests (connects to the fake AI endpoint from the scenario's tree): `true` when there are >= 2 with a child exec between them. That is ground truth from the recording's events, not a detector output. Then it reports both labels. It doesn't touch recordings or metas, so the strict result can't be affected.

**To decide (Marios):** approve or change the table. All rows were checked against the scripts' code (Wed 18 ~15:30), never against results.
