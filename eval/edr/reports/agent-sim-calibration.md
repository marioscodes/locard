# agent-sim calibration from agy recordings (T37 Step 0)

**Calibration corpus (E46):** the 5 `agy` recordings in `edr/recordings/agy-manual-*-1.ndjson` (`add-feature`, `fix-test`, `refactor`, `setup-env`, `summarise-export`). Claude Code recordings were excluded (test set, E46). No detector was run to pick any number.

## Method

1. Replay each recording through `sentinel_edr.reader.replay` and `sentinel_edr.pipeline.Pipeline` to obtain the enrolled tree (`Enrollment.root_of` -> `ProcessTree.descendants(root)`). In all 5 runs, `agy` is the sole enrolled root.
2. Count non-thread process spawns (`Fork` with `is_thread=False`, excluding the `agy` root itself) inside the enrolled tree, timed relative to the root's `start_ns`.
3. Identify turns inside each run:
   - As documented in E47, `agy` opens persistent HTTP/2 connections during startup (`0.196–1.436 s`, plus one telemetry connect at `5.12–5.14 s`) and sends later model requests over them without new `Connect` events; no `.turns` files exist in `edr/recordings/` for these 5 manual runs.
   - Instead, `agy` logs every step to `.system_generated/logs/transcript.jsonl`: an initial `O_TRUNC` + `O_APPEND` write for `USER_INPUT` (`2.269–2.597 s`), then an `O_APPEND` write at the start of each `PLANNER_RESPONSE` turn, and an `O_APPEND` write after each tool step (`steps/<n>/output.txt` or workspace file open).
   - `Fork`s before `USER_INPUT` (`O_TRUNC`) are startup repo-probe processes (`agy` subshell + `git merge-base`, 3 per run, or 5 in `fix-test-1`).
   - Post-prompt turns are bounded by consecutive `PLANNER_RESPONSE` writes (`n = 20` non-final turns; each run also ends with a final response turn with 0 tools/forks).

## Per-recording summary

| Recording | Duration (s) | Total child `Fork`s | Startup `Fork`s | Non-final turns | `Fork`s per non-final turn |
|---|---:|---:|---:|---:|---|
| `agy-manual-add-feature-1` | 30.104 | 11 | 3 | 5 | `[2, 1, 0, 2, 3]` |
| `agy-manual-fix-test-1` | 25.976 | 13 | 5 | 5 | `[1, 1, 0, 3, 3]` |
| `agy-manual-refactor-1` | 39.768 | 13 | 3 | 5 | `[2, 2, 0, 2, 4]` |
| `agy-manual-setup-env-1` | 24.194 | 9 | 3 | 4 | `[3, 2, 0, 1]` |
| `agy-manual-summarise-export-1` | 8.323 | 3 | 3 | 1 | `[0]` |

## Step 0 measurements (min / median / max)

| Metric | Subset | n | Min | Median | Max | Unit |
|---|---|---:|---:|---:|---:|---|
| (a) Processes started per turn | All non-final turns (incl. 5 in-process edit/read turns) | 20 | 0 | 2 | 4 | processes |
| (a) Processes started per turn | Tool-spawning turns only (`>= 1` fork) | 15 | 1 | 2 | 4 | processes |
| (a) Startup processes (pre-prompt) | Startup bursts before `USER_INPUT` | 5 | 3 | 3 | 5 | processes |
| (b) Gap between process starts inside a turn | Within a tool burst (excludes 1 inter-call gap of 1.5885 s in `fix-test-1` turn 4) | 16 | 0.0015 | 0.0017 | 0.0061 | s |
| (b) Gap between process starts inside a turn | All consecutive fork pairs inside a turn | 17 | 0.0015 | 0.0017 | 1.5885 | s |
| (c) Pause between turns | Last tool `transcript.jsonl` write to next `PLANNER_RESPONSE` | 20 | 1.8905 | 2.5398 | 11.0114 | s |
| (c) Full turn-to-turn interval | `PLANNER_RESPONSE` to next `PLANNER_RESPONSE` | 20 | 2.1746 | 4.3808 | 12.5565 | s |

## Plan values chosen

- `cmds_per_turn_min = 1`, `cmds_per_turn_max = 4`: directly from the tool-spawning turns in (a) (`min = 1`, `median = 2`, `max = 4`). Each `agent-sim` command in `plans/*.toml` is a single command run via `bash -c`, which normally yields 1 `Fork` per command (unlike `agy`'s compound `&&` commands, which fork 1–4 processes inside one `bash -c` call).
- `cmd_gap_min_s = 0.0015`, `cmd_gap_max_s = 0.0061`: sleep between commands inside a turn, taken from the intra-burst gaps in (b) (`n = 16`, `min = 0.0015 s`, `median = 0.0017 s`, `max = 0.0061 s`). The single `1.5885 s` outlier in `fix-test-1` turn 4 was two separate `bash -c` calls (`pytest -v`, then `git status -s && git diff`) separated by model streaming rather than an intra-burst fork gap.
- `pause_min_s = 0.5`, `pause_max_s = 4.0` (unchanged): `agy`'s post-tool pause (`1.89–11.01 s`, median `2.54 s`) includes the model API round-trip latency; in `agent-sim`, `fakeai` already adds `latency.toml` (`median_s = 1.5`, `[0.3, 10.0]`), so `0.5–4.0 s` gives total turn-to-turn intervals around `2.0–8.0 s` (median ~`3.75 s`), matching `agy`'s `2.17–12.56 s` (median `4.38 s`).

## Limits

- **Transcript labels inferred from write patterns (unverified):** Tracee records file opens and flags (`O_TRUNC`, `O_APPEND`), not file contents. Distinguishing `USER_INPUT` and `PLANNER_RESPONSE` from tool-step `transcript.jsonl` appends is inferred from whether `steps/<n>/output.txt` or a workspace file open immediately preceded the append (unverified).
- **Small, single-model sample:** 5 runs (`20` non-final turns, `15` tool-spawning turns), all from one model (`gemini-4-hydrogen-medium`) on short repo tasks (`8–40 s`). Uniform `1–4` gives mean `2.5` commands per tool turn (vs `2.1` on `agy`'s tool turns) and does not model the `5/20` zero-fork in-process edit/read turns.
- **Segmentation depends on unbatched writes:** turn boundaries assume `agy` flushes `transcript.jsonl` separately on each `PLANNER_RESPONSE` and tool step; if `agy` batches writes, turns merge.
- **Sleep between commands vs measured fork-to-fork gaps:** `agy`'s `1.5–6.1 ms` gaps are `Fork`s inside one compound `bash -c "a && b"` command (`agy -> bash -> children`), whereas `agent-sim` runs separate sequential `bash -c <cmd>` calls (`agent -> bash` execs into `<cmd>`). `cmd_gap_min_s` / `cmd_gap_max_s` controls the **sleep between commands**, so recorded fork-to-fork gaps in `agent-sim` include each preceding command's runtime (e.g. hundreds of milliseconds for `python3 -m pytest -q`) in addition to the sleep, and its tree depth is one level shallower.
