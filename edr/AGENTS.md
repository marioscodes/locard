# Working on the EDR sensor (`edr/`): rules for AI agents

Read this whole file before you change anything in `edr/`. It applies to every agent (Claude, Gemini or any other) and to every task.

## What this is

The Sentinel EDR sensor finds AI agents on Linux by what their processes do: which programs start, which files they open, where they connect. Pipeline:

```
Tracee (eBPF) → reader → process tree → enrollment → detectors → fusion → event builder/queue → server
```

The full design lives in `docs/Panopticon_Architecture.html`. What goes over the wire is defined in `contract/`.

## Who does what

| Role | Who | Does | Never does |
|---|---|---|---|
| **Owner** | Marios | Makes architecture decisions, approves test lists, reviews and merges | |
| **Advisor** | One Claude session working with Marios | Writes task cards, proposes decisions with trade-offs, reviews diffs; decides implementation details and approves glue/tooling test lists (E76) | Merges, decides `Q-n` questions (semantics, scope, privacy, contract, numbers on a slide) |
| **Test writer** | Any agent | Writes tests for one task from its card | Writes the implementation for that task |
| **Implementer** | Any agent, **not** that task's test writer | Makes that task's tests pass | Edits that task's tests, decides open questions |
| **Reviewer** | An agent from a **different model** than the implementer when possible | Checks the diff against the card and this file | Rewrites the code itself |

The test writer and the implementer must be different agents, so the tests check the card, not the code. When one model wrote the code, the other model reviews it.

## The loop for every task

1. **Card.** The advisor adds the task to `docs/TASKS.md`. A card states the goal, the files the task may touch, the interface, the decisions it relies on (from `docs/DECISIONS.md`), and a **test list**: one line per test, with the name and the expected behaviour.
2. **Approval.** The test list is approved before anything is written: by Marios for core modules (stats, detectors, fusion, taint, evaluation method), by the advisor for glue and tooling (E76). The card says which.
3. **Tests.** The test writer writes exactly the approved tests and runs them. They must **fail**, normally with `ModuleNotFoundError` or `AttributeError`. A test that passes before the code exists tests nothing.
4. **Code.** The implementer makes the tests pass. If a test looks wrong, **stop and report**; don't edit it.
5. **Review.** The reviewer reads the diff and writes the review (template below).
6. **Merge.** Marios reads the report and the review, then merges.

**Stop and ask whenever you would have to make a choice** that `docs/DECISIONS.md` doesn't cover, or one still open there (numbered `Q-n`). Write it as a question at the bottom of your report, with the options and your recommendation. Don't pick one quietly and build on it.

## Branches and files

- Planning files live in `edr/docs/`: `TASKS.md` (board and cards), `DECISIONS.md` (decided `E-n`, open `Q-n`), `HANDOFF.md` (advisor's state), `BACKLOG.md` (later improvements; not work to do now), `RATIONALE.md` (the reasoning behind decisions; link to it from code with `# E<n>: see docs/RATIONALE.md`).
- One task = one branch, named `edr/T<n>-<short-name>`, e.g. `edr/T2-tree-apply`. Agents running at the same time each use their own git worktree.
- You may commit to your task branch. **Never commit to `main`, never push, never merge.**
- Only edit the files your card lists. The test writer edits only the test files on the card.
- `events.py` is the boundary between the reader and everything after it. Changing it needs a decision from Marios.
- Outside `edr/` everything is read-only. That includes `contract/`, `server/`, `agent/` and `dashboard/`, which belong to other teammates.

## Hard rules

**Running things**
- Never run `sudo`, `docker`, `ssh` or `dev/vm/vm.sh`. Tracee runs only in the dev VM, and only Marios starts it.
- Never read SSH keys, `~/.local/share/panopticon-vms/`, `.env` files or tokens.

**Data and privacy**
- Raw recordings (`edr/recordings/*.ndjson`) never go in git.
- Small labelled samples for tests go in `eval/edr/`.
- No file contents, prompt text or environment variable values may leave the sensor. Sensitive files are reported by label, not by path.

**Code**
- Python 3.11. The package `sentinel_edr/` uses **only the standard library**: no numpy, no requests.
- Test and evaluation tools go in the `test` / `eval` extras in `pyproject.toml`. Adding any dependency needs Marios's approval.
- Events sent to the server must validate against `contract/schemas/agent-event.schema.json` (use `jsonschema` in tests).

**Accuracy**
- Every constant, formula and claim about kernel or Tracee behaviour gets a comment saying where it comes from and how sure you are. If you are guessing, write "unverified".
- Real Tracee output beats documentation. The facts already checked are in the docstring of `sentinel_edr/events.py` and in `dev/vm/TRACEE.md`.
- Don't use `jq` on nanosecond timestamps: it rounds them. Use Python.

## Code conventions

**Shape**
- Type hints everywhere.
- Dataclasses for records.
- Pure functions where possible: easier to test and easier to explain.
- `logging`, not `print`, inside `sentinel_edr/`.
- Small modules with one job each.

**Docstrings**
- Every module docstring says what the module does and **why it is built this way**.
- Marios must be able to explain every line to judges, so prefer the plain version over the clever one.

**Tests**
- Build events with `tests/factories.py` instead of writing Tracee JSON by hand.
- One behaviour per test, and a name that says it (`test_thread_exit_does_not_end_process`).
- Test only through public functions.
- A test that needs a real recording is skipped when the file is missing (see `test_smoke_recording_parses_completely` in `tests/test_reader.py`).

## Commands (from `edr/`)

```bash
uv venv --python 3.11 && uv pip install -e '.[test]'   # once
uv run --no-sync pytest                                  # all tests
uv run --no-sync pytest tests/test_tree.py -x            # one file, stop at first failure
```

## Report template (implementer and test writer)

```markdown
## T<n>: <name>
**Branch:** edr/T<n>-...
**Files changed:** ...
**Tests:** <passed>/<total>, run on Python 3.11 (paste the last line of pytest)

### What it does
3–5 sentences that Marios could say to a judge.

### Constants and claims
| What | Value | Source | Sure? |

### Choices I had to make
Anything not covered by docs/DECISIONS.md. Should be empty; if not, explain.

### Questions for Marios
Options and your recommendation.
```

## Review template (reviewer)

```markdown
## Review of T<n>
**Verdict:** approve / changes needed
1. Does the code match the card and docs/DECISIONS.md? Where not?
2. Bugs and edge cases the tests miss (each one: input → wrong result).
3. Rules from AGENTS.md that are broken.
4. Anything Marios would struggle to explain.
```
