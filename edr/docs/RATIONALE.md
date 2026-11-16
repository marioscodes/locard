# EDR design rationale

The long version of the decisions in `DECISIONS.md`: what problem each one solves, the options we rejected, worked examples, and the questions a judge or investor is likely to ask. `DECISIONS.md` stays a one-line register; this file is for understanding and pitch prep.
Only decisions with a non-obvious trade-off get an entry. Code points here with a short comment (`# E21: see docs/RATIONALE.md`), so the reasoning lives in one place and the code stays readable.

---

## E23: what `identity()` is for (requirements R1–R4)

**Purpose.** A short, stable, low-cardinality label for "which program is this". Used by the lineage model (needs few distinct values), baselines (needs stability), `process_chain` (leaves the laptop; must be safe and readable). It does **not** decide whether a process is scored: enrollment does, from AI signals.
**What the T1 review showed.** The first version tried to find the script in every command line and got about 30 real ones wrong. The worst, `bash -lc "npm test"` → `bash:npm test`, is three bugs in one: command text leaves the laptop (privacy), every agent tool call becomes a never-seen label (lineage false alarms), and labels seen once have no baseline.
**Requirements, in priority order.** R1 safe; R2 when unsure, fall back to the bare interpreter (coarse is never wrong, wrong can be dangerous); R3 precise where it matters; R4 maintainable: rules in a data file, not in code.
**Judge question:** "How do you keep command lines private if you parse them?" Identity keeps only a file-name-like token that passes a strict character check, or nothing; the command line itself never leaves the laptop.

## E24–E26: automated recordings

**Problem.** Detectors are fitted and evaluated on recordings, and recording by hand takes Marios's time, which is the scarcest thing this week. Hand-typed labels are also the easiest place to get wrong.
**What priority the data has.** Only trees with an AI signal are scored (enrollment), so plain dev work cannot cause a false alarm. False alarms come from AI used *without* an agent (a script calling an API, `curl`, a local model). That class is recorded first, then agent sessions, then plain dev work (for baselines and to check enrollment).
**How it works.** Scenario = bash script + header (`class`, `family`, `user`, `net`, `ai_agent`, `exfil`). The laptop runner reads a batch file, records each run, runs the scenario in the VM as the right user, stops, and writes the labels from the header into the session file. A seed varies order, pauses and inputs, so a few scripts give many different sessions, and any session can be reproduced. A `run_id` in the scenario's command line lets evaluation find the scenario's exact process tree, so enrollment can be scored per process, not just per session.
**Fake AI endpoint.** Terminal agents call API domains over HTTPS. In the VM, `dnsmasq` answers those names with `127.10.0.x`, where a small stdlib server returns canned OpenAI-, Anthropic- and Gemini-shaped replies with realistic delays. Real DNS matters: enrollment learns IP → domain from DNS answers.
**Honest limit (judge question: "aren't you just detecting your own scripts?").** Partly, which is why E25 holds out whole scenario families, and reports hand-recorded and real Claude sessions as a separate test set. Both numbers go on the slide.

## E20: interpreter name from `pathname`, not `argv[0]`

**Problem.** `identity()` needs the interpreter's name. Two sources: `pathname` (the file the kernel actually executed) and `argv[0]` (the first argument, chosen by whoever started the process).
**Decision.** Use `pathname`. Normalize versions: Python keeps its major version (`python3.12`→`python3`, because Python 2 and 3 are different languages), other interpreters drop trailing digits and dots (`node20`→`node`).
**Why not `argv[0]`.** It can say anything: `exec -a sshd python3 x.py` runs Python with `argv[0] = "sshd"`. `pathname` comes from the kernel.
**Judge question:** "Can a process lie about what it is?" About its name in `argv[0]`, yes; about the executed file, no. We use the file.

## E21: script name without its last suffix

**Problem.** Identity (`python3:x`) is the key under which baselines and the lineage model are pooled (E9). If one tool gets two identities, each has less history and looks more unusual than it is; if two tools share one, their behaviour is averaged.

| Script | (a) strip last suffix (chosen) | (b) strip known extensions | (c) strip nothing |
|---|---|---|---|
| `x.py` | `x` | `x` | `x.py` |
| `run.server.py` | `run.server` | `run.server` | `run.server.py` |
| `.bashrc` | `.bashrc` | `.bashrc` | `.bashrc` |
| `x.pyw` | `x` | `x.pyw` unless listed | `x.pyw` |
| `tool-1.2` | `tool-1` (wrong cut) | `tool-1.2` | `tool-1.2` |

**Decision.** (a), Python's `Path.stem`: one line, no extension list to maintain. Its flaw (`tool-1.2`→`tool-1`) is rare for scripts and only slightly mis-pools versions of one tool.
**Limit.** Applies to script paths only. After `-m` the dots separate module names, so `python3 -m http.server` stays `python3:http.server`.
**Judge question:** "Can't an attacker just rename the script?" Yes, and it doesn't help them. Identity only chooses which history a process is compared against; it is not a trust signal. A process is scored because of AI signals (AI domain, model file, AI key name in the environment), not its name, and an unfamiliar identity looks *more* unusual to the lineage model, not less.

## E22: inline code and flag forms

**Decision.** Inline code (`-c`, `node -e`, `perl -e`, `ruby -e`) gives the bare interpreter; `--flag=value` and `-Wignore` are one argument; after `--` the next argument is the script.
**Why.** Inline code has no stable name to pool on (E17). The real work shows up as child processes with their own identities, which is where terminal agents' `bash -c "<cmd>"` calls become visible.

## E15: find a process by `pid → live ProcKey`, not `entity_id`

**Problem.** Events from non-main threads carry the thread's start time, not the process's, so `(pid, thread_start)` doesn't find the process.
**Decision.** Keep a map from PID to the one live process holding it. `Event.pid` is already the thread group id, and only one live process can hold a PID at a time.
**Rejected.** Tracee's `entity_id`: consistent in `smoke`, but how Tracee computes it is unverified, so we'd be building on an assumption.
**Known gap.** An event from a dead process arriving after its PID is reused, inside the ~4 ms reorder window. Very rare; BACKLOG B3.

## E19: chains longer than 16 keep the near end

**Problem.** The contract caps `process_chain` at 16 entries.
**Options.** Keep the near end (chosen), keep the root end (loses the process that acted), keep both ends with a `"…"` marker (puts a fake identity in a field of real ones).
**Why.** The evidence is at the near end: the agent and what it ran. The root (`systemd`, `sshd`) is rarely evidence.
**Known gap.** No "truncated" flag in the contract; BACKLOG B1.

## E35: the process tree on real data

**Problem.** The tree's first version followed the textbook: a process exits, so forget its PID. On 8 real recordings that produced 9 false orphans and overwrote 4 real processes.
**What real data showed.** Multi-threaded programs (docker, runc) report a whole-process exit once **per thread**, 2–5 times within ~1 ms. Removing the PID at the first exit made the later exits look like unknown processes.
**Decision.** A PID stays mapped until a new process takes it; a node is updated, never replaced; a main-thread event starts a new process only when its start time is **later** than the mapped one. Later, not "different": an orphan built from a worker thread's event carries that thread's start, and a process always starts before its threads.
**Health counters.** The tree counts every time an assumption looks broken (Tracee's entity id disagreeing with the node, events after exit, orphans for PIDs we saw forked, PID reuses). Replay of all 118 recordings: 0 on every counter.
**Judge question:** "How do you know the tree is right?" Every assumption has a counter, and the counters are 0 on ~1 million recorded events.

## E33, E37: netmap, which IP belongs to which domain

**Problem.** A `Connect` carries only an IP. The sensor learns IP → name from DNS answers, and must remember them long enough (agents reuse one connection for minutes) without unbounded memory.
**Decision.** Hold an entry 15 min after its last answer, at most 4096 entries (both unverified). When full, drop the unprotected entry refreshed longest ago; AI-domain entries are protected and only expire, unless *every* entry is a live AI one, then the oldest AI entry goes (E37).
**Rejected.** Plain oldest-first: an agent (or malware) doing 4096 junk lookups would push the AI entry out and hide its connection.
**Judge question:** "Can an attacker flood your DNS table?" Junk lookups can't evict AI entries; a rogue DNS server answering one AI name with 4096 fake IPs makes the sensor log a warning and drop only the oldest AI entry.

## E39, E61, E66: enrollment as a gate, and shared IPs

**Problem.** Scoring every process on a laptop means false alarms from ordinary dev work. Only process trees with an AI signal should be scored.
**Signals.** An AI domain (via netmap), a model file (suffix, plus magic bytes when the live sensor can read it), an AI tool's config or credentials file opened (reported by label). The environment is not used: Tracee doesn't record it, and recording it would put secret values into recordings.
**Root rule.** The signalling process becomes the root; its children belong to it; if an ancestor signals later, the trees merge. Rejected: enrolling the parent, which would enroll the user's shell for every `curl` to an API.
**Shared IPs (E61).** Google serves many services from the same anycast IPs: in every agy recording, 16 IPs carry both agy's AI domains and `www`/`play.googleapis.com`. As an enrollment signal, those domains would enroll any benign Google client near agy. So they don't enroll; agy enrolls by its credentials file instead.
**But they still count for taint (E66).** Taint only looks inside trees that are already enrolled, so the gate protects benign processes; inside an agy tree a Google connection is agy's.
**Honest limit.** Our benign recordings have no real network, so "0 false enrollments" doesn't yet cover real traffic. Per-process DNS attribution (BACKLOG B17) is the real fix.
**Judge question:** "What if an agent shows none of your signals?" Then it isn't scored. That is the gate's cost; tonight's design review asks which agents could slip through (DoH, corporate gateways, containers).

## E40: canaries

**Problem.** An agent hunting for secrets is a strong signal, but only if nothing legitimate opens the bait.
**Decision.** Realistic decoys next to real secrets, never named "canary" or "sentinel", never overwriting a real file. An allowlist (indexers, backup) may open them, but **only outside enrolled trees**; inside an agent's tree a touch always alarms.
**Why the allowlist rule.** An agent copying a binary to `/tmp/tracker-miner-fs-3` would otherwise inherit the indexer's pass.
**Known gaps.** Indexers started before the sensor have 15-character names until the tree is seeded from `/proc` (E57, B4); homes outside `/home/<user>` (E58, B16).
**Judge question:** "Won't your own backup tool trigger it?" Not outside an agent's tree; inside one, the touch is the point.

## E46: calibration and test data, split by agent

**Problem.** Tuning on the same agent we report on flatters the result.
**Decision.** agy runs tune agent-sim and the detectors (calibration); Claude Code runs and Marios's hand recordings are the test set, never used for tuning. The first Claude runs are probes, used only to learn the shape (domains, connections, how files are read), never for numbers.
**Why.** It tests generalisation to an agent we never tuned on, a stronger claim than holding out tasks.
**Judge question:** "Did you tune on your test set?" No: the test set is a different agent, and the report tool refuses to include it without `--final`.

## E47, E49, E50, E67: taint, from what real agents actually do

**Problem.** The textbook taint rule is "a process reads a sensitive file, then connects to an AI endpoint".
**What the real agents did.** Both agy and Claude Code open their HTTPS connections in the first seconds and **reuse them**; no new connection after reading. agy reads files in its own process (and once through a child, 16 s after its last new connection); Claude Code reads only through children (`wc`, `head`, `cat`, `python3`). "Read, then connect" catches neither.
**Decision.** Tree-wide and order-free (E50): an enrolled tree that reads a sensitive file while some process in it **still holds** an AI connection (connected and not exited; Tracee gives no socket-close) is a taint flow. The reverse order counts within 120 s (E67, unverified). An MCP server is a child in the same tree, so it is covered without pipe tracking.
**Privacy.** The flow names the file's label (`customer export`), never its path; file contents are never read.
**Judge question:** "How do you know data actually left?" We don't see content (by design). We see that a process tree which holds an open connection to an AI service read a sensitive file. That is the honest claim, and it is what an analyst needs to investigate.

## E52: Claude Code's native binary

**Problem.** Claude Code's native install runs as `~/.local/share/claude/versions/2.1.325`, so the plain-binary rule named it `2.1.325`, a new identity on every update; its built-in ripgrep runs as the same file with `argv[0] = rg`.
**Decision.** A file named like a version inside a `versions` folder is named by the folder (`claude`); a listed multi-call binary appends `argv[0]`'s name (`claude:rg`). Both are data in `identity.toml`; `pathname` still anchors the name, so E20 holds.

## E53: the server client never blocks

**Problem.** The sensor is one loop: read Tracee, update the tree, run detectors, send. The first client retried a failed batch forever, so a server outage would have frozen the whole sensor, including reading Tracee.
**Decision.** One attempt per flush; on failure the batch stays queued and the next try waits 1 s doubling to 60 s. Events leave the queue only when the server has decided. The 10 000-event queue limit is the only place events are lost, and it counts them.
**Rejected.** A sender thread: works, but adds locks to explain and test.
**Judge question:** "What happens if your server is down?" The sensor keeps detecting, queues up to 10 000 events, and sends them when the server is back; anything beyond that is counted, not silently lost.

## E54: finding a run's process tree

**Problem.** Evaluation must score the scenario's own process tree, not the scaffolding around it. Matching "any process whose command line contains the run id" rooted manual agy runs at the wrapper shell, which also ran `sudo` and the test check after the agent.
**Decision.** The first process, by the run's user, with an argument that **is** the run id or `NAME=<id>` (`env AGY_RUN_ID=<id> agy …`). One rule in one place (`tools/scenarios.find_scenario_root`).

## E55, E64: statistics in the realism report

**Unit.** A run, never an event: events inside a run are not independent, so every interval and test resamples whole runs.
**Scale.** `max(1.4826·MAD, σ_min)`, the same formula as the detectors' robust z. The floor matters: Claude's tool reaction latency is about 12 ms, so the floor for time features can't be 1 s (open question Q-40, for the design review).
**Missing values (E64).** A run with no turn intervals gets a neutral value (the median), not 0 s: an imputed 0 s gap is an extreme value that would create a difference that isn't there.
**Small samples.** Below 8 runs a row says "insufficient data" instead of printing a confident-looking interval.

## E56: device numbers

**Problem.** Canary inode matching compared the kernel's device number (what Tracee reports, `major << 20 | minor`) with glibc's (what `os.stat()` returns, `major << 8 | minor` for small numbers). 253:1 is 265289729 in one and 64769 in the other, so matching silently never worked on a real disk.
**Decision.** One tested helper, `kernel_dev()`, converts. Source: the kernel's `kdev_t.h` (`MINORBITS 20`), checked on a recording.

## E59: label and detail lengths

**Problem.** The contract caps `evidence.detail` at 120 characters; `"canary " + label + " opened by " + identity` can exceed it, and the event builder then refuses the event.
**Decision.** Labels at most 40 characters, and the detail builder shortens the identity: 7 + 40 + 11 + 64 = 122, so both guards are needed.

## E73, E75, E78, E91: the math of the agent-loop detector

How sure we are is in brackets: **[standard]** = textbook result, **[convention]** = the project's math conventions, **[judgement]** = our choice, to be tuned or defended as such.

**Signal (E75).** A coding agent works in a loop: ask the model, run commands, ask again. The model calls share one HTTPS connection, so the sensor can't count them; it counts what the loop leaves behind: **new processes (not threads) inside the enrolled tree, per 5 s window**. Measured: all 99 enrolled trees of AI-without-agent runs start 0 processes; the 7 real-agent trees start 3–68. Windows run on event time and close when an event or a `tick` passes their end, so a burst right before a pause is still counted, and an empty window counts as 0. 5 s is [judgement]: Fable's simulation alarms 4 of 5 agy runs and both Claude probes at 5 s and misses Claude at 10 s.

**Robust score.** `z = clip((x − median) / max(1.4826·MAD, σ_min), −c, c)` [convention].
- Median and MAD instead of mean and standard deviation: one huge benign burst (a `make -j`) moves the mean a lot and the median barely [standard].
- `1.4826·MAD` estimates σ for normal data, so z reads like an ordinary z-score [standard].
- `σ_min = 1` (E78): non-agent trees almost always start 0 processes, so MAD = 0 and the score would divide by zero. One process is the natural unit of a count [judgement].
- `c = 4`: one enormous window can't decide an alarm alone [convention].
- Median and MAD are **fitted on non-agent trees of the fit split** (E25, E42), never on the tree being scored, or an agent would become its own normal. Today both are 0, so in practice `z = min(x, 4)`.

**CUSUM.** `S = max(0, S + z − k)`, alarm when `S > h` [standard].
- `k = δ/2` with `δ = 2`: we want to detect a shift of 2 processes per window, and k is the halfway point between "no change" and "shift of δ" [standard choice of k; δ judgement]. Each window gives one process for free.
- What that means: `x = 1` per window adds `1 − 1 = 0`, so **an occasional `git` never builds up**. `x = 2` adds 1 per window and alarms after 5 windows (25 s); `x = 3` adds 2 and alarms in the 3rd (15 s); `x ≥ 4` adds 3 (z is capped at 4) and alarms in the 2nd (10 s). A quiet window lowers S by 1, and S never goes below 0, so old activity fades instead of waiting forever.
- `h = 4` for now [judgement]. T26 sets it by replaying the benign and hard-negative recordings to a target false-alarm rate [convention], not from textbook tables: our counts are not Gaussian. Why h is the knob: the mean time between false alarms grows **exponentially** in h, the detection delay only **linearly** [standard, Lorden/Siegmund asymptotics].

**Bits.** On alarm the finding carries `bits = δ·S / ln 2`. For a unit-variance Gaussian, the log-likelihood ratio of one sample for "shift δ" vs "no shift" is `δ(z − δ/2) = δ(z − k)`, exactly δ times the CUSUM step. So `δ·S` is the evidence accumulated since S last left 0, in nats, and dividing by ln 2 converts to bits [standard for Gaussian; **approximate** for clipped counts, said so on the slide]. Range: the smallest alarm has S just above 4 (**≈ 11.5 bits**), the largest S ≤ 4 + 3 = 7 (≈ 20 bits). Fusion (T24) sets its threshold knowing one agent-loop alarm brings that much.

**After an alarm (E91).** S resets to 0 (re-arm): a long agent session gives a finding every time the evidence builds up again, not one per window.
- The detail `"<n> commands in <t> s"` counts the **whole excursion**: the processes and seconds since S last left 0. That is the stretch that produced the bits. Counting only the last window would print "3 commands in 5 s" next to 17 bits for a slow, steady agent.
- The finding's subject is the **tree root**: the alarm is about the agent, not about whichever command came last, and the root outlives short-lived children (a pruned subject drops the payload, E84).

**What a judge may push on.** Counts are Poisson-like, not Gaussian, so the bits are an approximation and `h` comes from replays, not theory. An agent that runs one command per window is not detected by this detector alone (by design: that is also what a human with a shell looks like); taint and canaries still apply.
