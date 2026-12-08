# Working on Locard

Read this whole file before you change anything in this repository. It applies to every agent (Claude, Gemini or any other) and to every task.

## What this is

Locard detects AI agent activity on Linux using process starts, file access and connections.

```
Tracee, /proc with inotify, or a recording → process tree → enrollment and detectors → fusion → event builder
                                                                                                      → dry-run stdout or queue → compatible server
```

See [docs/usage.md](docs/usage.md) for how to run the sensor and [docs/](docs/) for the code map and design notes. The wire format lives in [schema/](schema/).

## Who does what

| Role | Who | Does | Never does |
|---|---|---|---|
| **Maintainer** | Project maintainer | Makes architecture decisions, approves test lists, reviews and merges | |
| **Advisor** | Advisor session working with the maintainer | Writes task cards, proposes decisions with trade-offs, reviews diffs. Decides implementation details and approves glue and tooling test lists (E76) | Merges or decides `Q-n` questions about semantics, scope, privacy, the wire format or reported results |
| **Test writer** | Any agent | Writes tests for one task from its card | Writes the implementation for that task |
| **Implementer** | Any agent, **not** that task's test writer | Makes that task's tests pass | Edits that task's tests, decides open questions |
| **Reviewer** | An agent from a **different model** than the implementer when possible | Checks the diff against the card and this file | Rewrites the code itself |

The test writer and implementer must be different agents, so the tests check the card, not the code. Use a reviewer from a different model when possible.

## The loop for every task

1. **Card.** The advisor writes a private task card. It states the goal, files, interface and relevant decisions. The **test list** gives each test a name and expected behaviour.
2. **List review.** For core modules, and for any task that brings a new kind of data into the sensor or the TUI, a reviewer from a **different model** checks the test list before approval. The reviewer looks for what is missing:
   - untrusted input and where it ends up (terminal, logs, the wire)
   - privacy (E34)
   - lifecycle: merges, pruning and memory bounds
   - format and version compatibility
   - cost under load
   - existing tests the change would break

   The advisor checks each finding against the code and revises the list.
3. **Approval.** Approve the test list before writing tests or implementation. The maintainer approves lists for core modules such as stats, detectors, fusion, sensitive files and evaluation. The advisor approves lists for glue and tooling (E76). The card names the approver.
4. **Tests.** The test writer writes exactly the approved tests and runs them. Tests for new or changed behaviour must **fail** first, for the expected reason (usually a missing function or a wrong result). A test that passes before the code exists tests nothing. For tasks that had a list review, a reviewer from a different model also checks the written tests before the code is written.
5. **Code.** The implementer makes the tests pass and never edits them. If a test looks wrong, **stop and report** it.
6. **Review.** The reviewer reads the diff and writes the review (template below).
7. **Merge.** The maintainer reads the report and the review, then merges.

**Stop and ask about open decisions** that the card or the decision log leaves unresolved. Put the question, options and your recommendation in the report. Don't pick one yourself.

## Branches and files

- Task cards and the advisor's notes are kept privately, outside the repo. Decisions land in [docs/DECISIONS.md](docs/DECISIONS.md). Limits, ideas and open questions go in [docs/BACKLOG.md](docs/BACKLOG.md). Use `# E<n>: see docs/RATIONALE.md` in code for decisions explained in [docs/RATIONALE.md](docs/RATIONALE.md).
- Use the task branch named on the card. Use separate worktrees for parallel tasks unless the card assigns a shared worktree.
- You may commit to your task branch. **Never commit to `main`, never push, never merge.**
- Only edit the files your card lists. The test writer edits only the test files on the card.
- [locard/events.py](locard/events.py) defines the internal records passed from event sources to the pipeline. Changing it needs a decision from the maintainer.

## Hard rules

**Running things**
- Never run `sudo`, `docker`, `ssh` or `dev/vm/vm.sh`. The maintainer runs the VM, containers and live Tracee recordings. The recording workflows are in [dev/vm/README.md](dev/vm/README.md) and [dev/record/README.md](dev/record/README.md).
- Never read SSH keys, `~/.local/share/panopticon-vms/`, `.env` files or tokens.

**Data and privacy**
- Keep raw recordings out of git. Small samples for tests go in `eval/samples/`.
- Keep file contents, prompt text and environment values from monitored processes off the wire. Report sensitive file hits by label. Use the reporting rules in `wire_names.py` for process names in outgoing events.

**Code**
- The sensor requires Python 3.11 or later and its core uses only the standard library. See [pyproject.toml](pyproject.toml) for the `test` extra and the optional `tui` extra that installs Textual. Adding a dependency needs the maintainer's approval.
- Events sent to a server must validate against [schema/event.schema.json](schema/event.schema.json). Use `jsonschema` in tests.

**Accuracy**
- Every constant, formula and claim about kernel or Tracee behaviour gets a comment saying where it comes from and how sure you are. If you are guessing, write "unverified".
- Prefer recorded Tracee output when checking behaviour. See the docstring in [locard/events.py](locard/events.py) and the recording notes in [dev/vm/TRACEE.md](dev/vm/TRACEE.md).
- Use Python when inspecting integer nanosecond timestamps to preserve their precision.

## Code conventions

**Shape**
- Type hints everywhere.
- Dataclasses for records.
- Prefer pure functions because they are easier to test and explain.
- Use `logging` for diagnostics. Keep command output on the streams defined by the CLI.
- Small modules with one job each.

**Docstrings**
- Every module docstring says what the module does and **why it is built this way**.
- Write clear, straightforward code that a reviewer can explain line by line.

**Tests**
- Build events with `tests/factories.py` instead of writing Tracee JSON by hand.
- One behaviour per test, and a name that says it (`test_thread_exit_does_not_end_process`).
- Test only through public functions.
- A test that needs a real recording is skipped when the file is missing (see `test_smoke_recording_parses_completely` in `tests/test_reader.py`).

## Commands (from the repo root)

```bash
uv venv --python 3.11 && uv pip install -e '.[test]'  # once
uv run --no-sync pytest                              # all tests
uv run --no-sync pytest tests/test_tree.py -x          # one file, stop at first failure
```

## Report template (implementer and test writer)

```markdown
## T<n>: <name>
**Branch:** <task branch>
**Files changed:** ...
**Tests:** <passed>/<total>, run on Python 3.11 (paste the last line of pytest)

### What it does
A short explanation in plain language.

### Constants and claims
| What | Value | Source | Sure? |

### Choices I had to make
Explain any implementation choices the card and decision log left to you.

### Open questions for the maintainer
Options and your recommendation.
```

## Review template (reviewer)

```markdown
## Review of T<n>
**Verdict:** approve / changes needed
1. Does the code match the card and docs/DECISIONS.md? Where not?
2. Bugs and edge cases the tests miss. Give the input and wrong result for each.
3. Rules from AGENTS.md that are broken.
4. Anything unclear or hard to explain line by line.
```
