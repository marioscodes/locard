# EDR design rationale

These notes explain selected decisions from [DECISIONS.md](DECISIONS.md). They record the observations and trade-offs behind the current design.

## E23 — What a process identity is for

`identity()` gives a program a short label for local baselines, lineage and the process tree. Naming a process and enrolling its tree for scoring are separate steps. When the parser cannot pick a safe target, it uses the bare interpreter. The interpreter rules live in [identity.toml](../config/identity.toml).

Parsing a command line can mistake inline commands for a script name. The identity parser accepts only a restricted name token. P5 adds a separate boundary for reporting. [wire_names.py](../sentinel_edr/wire_names.py) preserves explicitly listed public identities and uses keyed hashes for unlisted names, or a placeholder when there is no key. The full command line stays local.

## E24–E26 — Automated recordings

Hand recording takes time and hand-written labels can drift. A scenario puts its labels in its script header. The batch runner runs the scenario in the VM with the chosen user and seed, and records the labels with the session. The run ID helps evaluation find the scenario's own process tree.

The fake AI service returns canned replies with configured delays. The VM resolves the AI names through DNS so the sensor can observe answers and associate addresses with names. The setup is described in [dev/vm/SCENARIOS.md](../../dev/vm/SCENARIOS.md).

Scripted sessions can reward a detector for recognizing the scripts. E25 groups scripted development and AI-without-agent sessions by family when assigning splits. Real-agent and hand-recorded sessions have separate split rules in [evaluate.py](../tools/evaluate.py).

## E20 — Interpreter name from the executed path

The caller chooses `argv[0]`. The executed path anchors the interpreter identity. Python keeps its major version so Python 2 and Python 3 stay distinct. Other configured interpreters can drop trailing version digits and dots. The normalization is in [tree.py](../sentinel_edr/tree.py).

## E21 — Script names and suffixes

The identity groups runs for local baselines and the lineage model (E9). [tree.py](../sentinel_edr/tree.py) uses `Path.stem` for script paths. It removes the last suffix without maintaining an extension list. For example, `run.server.py` becomes `run.server`, and `.bashrc` stays `.bashrc`. This also turns `tool-1.2` into `tool-1`. Module names pass through their own validation, so a valid dotted module keeps its dots. Identity groups observations for scoring. Enrollment uses its own signals.

## E22 — Inline code and flag forms

Inline code has no stable script name to pool on (E17). It gets the bare interpreter. The parser recognizes attached flag values and treats the argument after `--` as a script where the interpreter rules allow it. Child processes still get their own identities. The flag rules are in [identity.toml](../config/identity.toml) and the parser is in [tree.py](../sentinel_edr/tree.py).

## E15 — Find a process through its PID

A worker thread can carry a different start time from its process. The tree maps the thread group ID in `Event.pid` to the process's current `ProcKey`. Tracee's `entity_id` is a consistency check. How Tracee computes it is unverified. A late event from the previous holder of a reused PID can still be attributed to the wrong node (B3). See [tree.py](../sentinel_edr/tree.py).

## E19 — Keep the part of the chain nearest the event

The sensor's [edr/schema/event.schema.json](../schema/event.schema.json) caps `process_chain` at 16 entries. A longer chain keeps the entries nearest the reported process, in ancestor-to-process order. This usually retains the agent and the command it ran. The schema has no truncation flag (B1).

## E35 — What real recordings showed about process exit

In the recordings cited in [tree.py](../sentinel_edr/tree.py), multithreaded programs reported whole-process exits on several threads. Removing the PID mapping at the first exit caused nine false orphans and four overwritten nodes across eight recordings. Keeping the mapping eliminated both in that replay.

The PID stays mapped until the tree prunes the node or observes a new holder. A main-thread event can start a new node when its start time is later than the mapped start time. Comparing the times in that direction matters when a worker thread supplied the start time of an orphan. The tree records entity mismatches, late events, midstream orphans and PID reuse to help diagnose the event stream.

## E33, E37 — Bounded DNS history

A connection event carries an IP. The sensor remembers names from DNS answers. [netmap.py](../sentinel_edr/netmap.py) holds learned answers for 15 minutes by default and caps the learned table at 4,096 IPs. These limits were chosen by judgement. The cap is on IPs, and each IP can have many names and asking processes.

When the table is full, an unprotected entry is evicted first. The oldest refresh normally goes first, with an approximation when protection expires and an entry rejoins the unprotected list. A recent AI-domain answer protects its IP. If every entry is protected, the oldest protected entry is evicted and the sensor logs a warning.

## E39, E61, E66 — Enrollment and shared IPs

Enrollment limits scoring to trees with an AI signal. [enroll.py](../sentinel_edr/enroll.py) matches configured AI domains, model files, tool config or credential file opens, names of AI-related environment keys, and loopback model services. A live source can check model file headers when readable. The `/proc` source emits only configured environment key names. Optional workspace-based enrollment is off in the shipped config, as shown in [behaviour.toml](../config/behaviour.toml).

A signalling process becomes the root of its enrolled tree. Its descendants belong to it. Trees merge when an ancestor signals later. Enrolling the parent of every signal would pull unrelated shell activity into a tree for a single API call.

Some Google domains share addresses with everyday services. The agy domains marked `enroll = false` in [ai_domains.toml](../config/ai_domains.toml) can count as taint destinations inside an enrolled tree. The tool's credentials file can supply the enrollment signal. Tracee DNS answers are now attributed per process (E89). The `/proc` source uses its own seeded addresses for configured AI domains.

## E40 — Canary opens

A decoy makes an unexpected open visible. The planting tool avoids overwriting existing files. The allowlist only applies outside enrolled trees. A matching open inside an enrolled tree can alert even if its process is allowlisted. Repeat hits can be deduplicated. See [canaries_admin.py](../sentinel_edr/canaries_admin.py) and [canary.py](../sentinel_edr/canary.py).

With Tracee, the tree can miss the full identity of processes started before recording (B4). Canary rules using `~/` match homes under `/home/<user>` and `/root` (B16).

## E46 — Calibration and held-out scoring

E46 used agy runs for calibration and assigned hand-recorded and real Claude sessions to a separate test set. Probe runs were for examining event and connection behaviour. E132 later split the scripted Claude Haiku sessions into tune and report sets and kept the scripted Sonnet sessions for reporting. See the split rules in [evaluate.py](../tools/evaluate.py).

For the ship decision, the configs were frozen by hash in [eval/edr/freeze-wed18/](../../eval/edr/freeze-wed18/). The ship rule was pre-registered in [DECISIONS.md](DECISIONS.md) (E153, E165, E166). Each frozen candidate was formally scored once on the held-out set. The fallback shipped after the primary raised strict false alarms. Some held-out recordings were replayed by the test suite before formal scoring. See the E159 exposure note in [edr/README.md](../README.md).

## E47, E49, E50, E67 — Taint and reused connections

The agy and Claude Code observations in E47 and E49 showed that a connection can already be in use when a sensitive file is opened. Claude Code also used child processes to open files. The detector therefore correlates file access and connections across the enrolled tree.

A read can match an earlier AI connection if the connecting process is still alive and the domain is still eligible. The available events do not show whether that socket is still open. In the other order, a connection can match a read from the previous 120 seconds, the default window in [detectors/taint.py](../sentinel_edr/detectors/taint.py).

The event contains the sensitive file's label. The detector uses access metadata and does not read the file contents. A taint finding shows activity consistent with a possible flow. It cannot confirm which data, if any, was sent.

## E52 — Claude Code's native binary

A version number in an executable path would create a new identity on every update. The versioned-install rule in [identity.toml](../config/identity.toml) uses the application directory name for Claude Code. The multi-call rule can append the basename from `argv[0]` for a configured binary, giving names such as `claude:rg`. The executed path still selects the rule.

## E53 — Queue retries and the cost of a flush

The sensor reads events, runs detectors and sends batches on the same thread. [client.py](../sentinel_edr/client.py) attempts each batch once per flush, with one re-registration and retry allowed after HTTP 401. The flush stops at the first failed batch and leaves it and later batches queued. The backoff starts at 1 second and doubles up to 60 seconds. The flush uses no sleeps and returns immediately during backoff. The queue retains up to 10,000 events by default and counts the oldest events it evicts on overflow.

A successful flush can send many batches before it returns. After a long outage, collection and policy checks can pause while the sensor sends queued events. This limit is tracked as B33 in [BACKLOG.md](BACKLOG.md) and described in [edr/README.md](../README.md).

## E54 — Finding the scenario's root process

Evaluation needs the scenario's own process tree. A substring match could pick the wrapper shell and include its setup and cleanup. `find_scenario_root()` looks for the first exec by the run's user with an argument equal to the run ID or a `NAME=<id>` argument. The implementation is in [scenarios.py](../tools/scenarios.py).

## E55, E64 — Statistics in the realism report

The realism report decisions treat each recording run as the unit of analysis because events from one run are related. E55 uses the robust scale for count features and flags small groups. E64 specifies using the training-fold median for missing timing features so a run without intervals does not look like a run with instant actions. A count of zero still represents no events.

## E56 — Device numbers for inode matching

Tracee's kernel device numbers have a different layout from the device numbers returned by `os.stat()`. Direct comparison could miss a canary on the same device and inode. `kernel_dev()` in [canary.py](../sentinel_edr/canary.py) decodes the userspace major and minor numbers and packs them into the kernel layout. The code records the kernel source of the bit width.

## E59 — Label and detail lengths

The sensor's [edr/schema/event.schema.json](../schema/event.schema.json) caps `evidence.detail` at 120 characters. [canary.py](../sentinel_edr/canary.py) caps configured canary labels at 40 characters. [pipeline.py](../sentinel_edr/pipeline.py) shortens the formatted detail to fit. For container-level details it tries to keep the attribution marker by shortening the process name first.

## E73, E75, E78, E91 — The agent-loop detector

A coding agent can reuse an HTTPS connection across model calls. The detector counts new processes inside an enrolled tree as a proxy for the work between calls. It puts the counts into event-time windows. Events and ticks close windows, including windows with no starts. The shipped window is 5 seconds in [agent_loop.toml](../config/agent_loop.toml).

**Robust score.** Subtract the median, divide by the larger of scaled MAD and the scale floor, then clip. Median and median absolute deviation reduce the influence of an unusually large burst. The floor keeps the denominator positive when all fitted counts are the same. In the shipped config, median and MAD are zero, the floor is one process and the clip is four. See [agent_loop.toml](../config/agent_loop.toml) and [stats.py](../sentinel_edr/stats.py).

**CUSUM.** Each closed window updates `S = max(0, S + z − δ/2)`. The shipped config uses `δ = 2` and the E153 fallback threshold `h = 4`, with lineage off (E165, E166). The detector fires when `S > h`. One process in a window adds nothing. A quiet window reduces the sum. See [agent_loop.toml](../config/agent_loop.toml) for the values and [edr/README.md](../README.md) for the shipped selection.

Starting from zero with the shipped values, two processes every window add one per window and trigger on the fifth window. Three add two per window and trigger on the third. Four or more add three per window and trigger on the second. These examples follow the clipping and update rules in [detectors/agent_loop.py](../sentinel_edr/detectors/agent_loop.py).

**Evidence bits.** On alarm the finding carries `δ × S / ln 2`. For a Gaussian with unit variance, the log-likelihood ratio for a shift of `δ` is `δ(z − δ/2)` per observation. Dividing by `ln 2` converts nats to bits. The counts are clipped, so this is an approximate evidence score. With the shipped settings, the first possible crossing is `S = 5`, about 14.4 bits, and a single window can add at most three to `S`. See [agent_loop.toml](../config/agent_loop.toml) and [detectors/agent_loop.py](../sentinel_edr/detectors/agent_loop.py).

**After an alarm.** The sum resets. The finding names the enrolled root and describes all the windows in the excursion that raised the alarm. This lets a slow sustained burst describe the activity that built the score. Fusion uses the finding as evidence for an `agent_detected` event. Taint and canary checks can still fire when process counts stay low.
