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
