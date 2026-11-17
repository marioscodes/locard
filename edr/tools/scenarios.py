"""Recording runner: turn a batch file into labelled Tracee recordings in the dev VM (T11a, E24).

What it does. A *scenario* is a bash script under `eval/edr/scenarios/` whose header comment
block says what it is (`# class: benign`, `# user: dev`, ...). A *batch* lists scenarios and
seeds. For every run the runner, on the laptop:

    record  start Tracee in the VM; the session file gets the labels (META_EXTRA)
    run     run the scenario in the VM through run-one.sh, as the header's user, time-limited
    stop    stop Tracee; the session file also gets the outcome (ok / failed / timeout)

then restarts the VM when the next runs need the other network mode, and fetches all
recordings at the end. `dev/vm/SCENARIOS.md` is the user guide.

Why it is built this way.
- Labels come from the script header, never typed by hand (E24): typed labels were the most
  common error. Allowed header values live in `eval/edr/scenarios/schema.toml` (R4, E23).
- `plan()` only decides (no VM, no subprocess, no network; ids are injected) and `execute()`
  only carries out, with the command runner injected. Both can be tested without a VM, and
  `--dry-run` prints exactly the commands a real run would execute.
- Every command is a plain laptop command line. Commands for the VM go through
  `dev/vm/scenarios.sh vm ARGV...`, which quotes them for ssh; this keeps the labels JSON intact
  (an unquoted `{"a","b"}` would be mangled by the remote shell's brace expansion).
- Each run gets a `run_id` that run-one.sh puts in the scenario's own command line, so
  `find_scenario_root` can pick the scenario's process tree out of a recording that also holds
  sshd, Docker and Tracee itself.
- Runs are grouped by effective network mode (`[[run]]` `net` override if set, else the `net:`
  header), because changing it means restarting the VM (`vm.sh` sets `NET_RESTRICT` at start).
  One restart per change, not per run.
- Run names are deterministic (`<family>-<script stem>-s<seed>`, repeats get `-2`, `-3`), so a
  batch that stopped halfway resumes by skipping names whose session file says `outcome: ok`.

Printing (not `logging`) is deliberate here: this is an interactive laptop tool, and the
AGENTS.md logging rule is for `sentinel_edr/` (T11a interface details).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tomllib
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from sentinel_edr.events import Exec, ProcKey

# Repository layout. This file is edr/tools/scenarios.py, so the repo root is two levels up.
REPO_ROOT = Path(__file__).resolve().parents[2]
SCENARIOS_ROOT = REPO_ROOT / "eval" / "edr" / "scenarios"
SCHEMA_PATH = SCENARIOS_ROOT / "schema.toml"
RECORDINGS_DIR = REPO_ROOT / "edr" / "recordings"  # where `vm.sh fetch` puts recordings
VM_SH = REPO_ROOT / "dev" / "vm" / "vm.sh"

# Commands as written in the plan: relative to the repo root (laptop) or to ~/panopticon (VM,
# where `vm.sh sync` puts the repo). Relative paths keep the dry-run output short and readable.
SCENARIOS_SH = "./dev/vm/scenarios.sh"
VM_SH_REL = "./dev/vm/vm.sh"
TRACEE_SH = "./dev/vm/tracee.sh"
RUN_ONE = "eval/edr/scenarios/run-one.sh"
VM_REPO = "~/panopticon"  # vm.sh sync's default destination (dev/vm/vm.sh, cmd_sync)

# tracee.sh accepts only these names (dev/vm/tracee.sh, cmd_record).
NAME_RE = re.compile(r"[a-zA-Z0-9_-]+")

# Exit status of GNU coreutils `timeout` when the time limit is hit (coreutils manual, "timeout
# invocation"); run-one.sh also maps the KILL case (137) to it. Sure: documented behaviour.
TIMEOUT_EXIT = 124

# Header keys in the order of ScenarioMeta; `class` is a Python keyword, hence the field `cls`.
HEADER_KEYS = ("class", "family", "user", "net", "ai_agent", "exfil", "duration_s", "description")
# Keys whose value must be one of a list in schema.toml's [allowed] table.
ENUM_KEYS = ("class", "user", "net", "ai_agent", "exfil")

_HEADER_LINE = re.compile(r"#\s*([A-Za-z_]+)\s*:\s*(.*?)\s*")
_RANGE = re.compile(r"(\d+)-(\d+)")


@dataclass(frozen=True)
class ScenarioMeta:
    """What a scenario's header says about it. Allowed values: schema.toml."""

    cls: str  # benign | ai-no-agent | agent
    family: str  # e.g. git, python, ci (E25 splits evaluation by family)
    user: str  # dev | agent: who runs it in the VM
    net: str  # restricted | open: the VM's network mode during the run
    ai_agent: str  # none | agent-sim | claude | ...
    exfil: str  # none | taint | canary
    duration_s: tuple[int, int]  # (min, max); the runner stops the scenario at max + margin
    description: str


@dataclass(frozen=True)
class RunSpec:
    """One run of a batch: a scenario path (relative to the scenarios root), one seed, and an optional net override."""

    scenario: str
    seed: int
    net: str | None = None


@dataclass(frozen=True)
class Step:
    """One command of a plan.

    kind: "net" (restart the VM in a network mode), "record", "run", "stop", "turns", "fetch".
    cmd: the laptop command line. run_name: the run it belongs to ("" for net and fetch).
    """

    kind: str
    cmd: tuple[str, ...]
    run_name: str


@dataclass
class Report:
    """What happened: outcome per run name, warnings, and why the batch stopped early (if it did)."""

    outcomes: dict[str, str]
    warnings: list[str] = field(default_factory=list)
    stopped_reason: str | None = None


# --------------------------------------------------------------------------- headers and batches


def load_schema(path: Path = SCHEMA_PATH) -> dict:
    """Read schema.toml: allowed header values, runner settings, scenario users' uids."""
    return tomllib.loads(path.read_text(encoding="utf-8"))


def parse_header(text: str, schema: dict) -> ScenarioMeta:
    """Parse the header comment block of a scenario script.

    The header is the run of `#` lines at the top (after the `#!` line); the first line that is
    not a comment ends it. Lines of the form `# key: value` with a known key are read; other
    comment lines are ignored (a misspelt key then shows up as a missing one).
    Raises ValueError naming the missing, repeated or invalid key.
    """
    lines = text.splitlines()
    if lines and lines[0].startswith("#!"):
        lines = lines[1:]
    found: dict[str, str] = {}
    for line in lines:
        if not line.startswith("#"):
            break
        m = _HEADER_LINE.fullmatch(line)
        if not m or m.group(1) not in HEADER_KEYS:
            continue
        key, value = m.group(1), m.group(2)
        if key in found:
            raise ValueError(f"header key '{key}' appears twice")
        found[key] = value

    for key in HEADER_KEYS:
        if not found.get(key):
            raise ValueError(f"header is missing key '{key}' (expected a line '# {key}: ...')")

    allowed = schema["allowed"]
    for key in ENUM_KEYS:
        if found[key] not in allowed[key]:
            raise ValueError(
                f"header key '{key}': '{found[key]}' is not one of {allowed[key]} (schema.toml)"
            )
    if not re.fullmatch(schema["pattern"]["family"], found["family"]):
        raise ValueError(
            f"header key 'family': '{found['family']}' must match {schema['pattern']['family']}"
        )
    m = _RANGE.fullmatch(found["duration_s"])
    if not m or int(m.group(1)) > int(m.group(2)) or int(m.group(2)) == 0:
        raise ValueError(
            f"header key 'duration_s': '{found['duration_s']}' must be MIN-MAX seconds, MIN <= MAX"
        )

    return ScenarioMeta(
        cls=found["class"],
        family=found["family"],
        user=found["user"],
        net=found["net"],
        ai_agent=found["ai_agent"],
        exfil=found["exfil"],
        duration_s=(int(m.group(1)), int(m.group(2))),
        description=found["description"],
    )


def load_batch(path: str | Path) -> list[RunSpec]:
    """Read a batch file: `[[run]]` tables with `scenario`, `seeds`, and optional `net`.

    Each seed becomes one run, in file order. Raises ValueError on a malformed entry.
    """
    schema = load_schema()
    allowed_net = schema["allowed"]["net"]
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    entries = data.get("run", [])
    if not isinstance(entries, list):
        raise ValueError(f"{path}: 'run' must be a list of [[run]] tables")
    runs: list[RunSpec] = []
    for i, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"run {i}: must be a [[run]] table with 'scenario' and 'seeds', got {entry!r}")
        scenario, seeds = entry.get("scenario"), entry.get("seeds")
        if not isinstance(scenario, str) or not scenario.endswith(".sh"):
            raise ValueError(f"run {i}: 'scenario' must be a path to a .sh file")
        # Same rule as run-one.sh: no absolute path, no '..' anywhere.
        if scenario.startswith("/") or ".." in scenario:
            raise ValueError(f"run {i}: 'scenario' must be relative to eval/edr/scenarios/, without '..'")
        if not isinstance(seeds, list) or not seeds or not all(
            isinstance(s, int) and not isinstance(s, bool) and s >= 0 for s in seeds
        ):
            raise ValueError(f"run {i}: 'seeds' must be a non-empty list of whole numbers >= 0")
        net = entry.get("net")
        if net is not None and (not isinstance(net, str) or net not in allowed_net):
            raise ValueError(
                f"run {i} ({scenario}): 'net' must be one of {allowed_net}, got {net!r}"
            )
        runs.extend(RunSpec(scenario, seed, net) for seed in seeds)
    if not runs:
        raise ValueError(f"{path}: no [[run]] entries")
    return runs


# --------------------------------------------------------------------------- planning


def run_name(meta: ScenarioMeta, run: RunSpec) -> str:
    """`<family>-<script stem>-s<seed>`, e.g. git-feature-branch-s1."""
    name = f"{meta.family}-{Path(run.scenario).stem}-s{run.seed}"
    if not NAME_RE.fullmatch(name):
        raise ValueError(f"{run.scenario}: run name '{name}' has characters tracee.sh refuses")
    return name


def _vm(*argv: str) -> tuple[str, ...]:
    """A command to run inside the VM, from ~/panopticon (see `vm` in main())."""
    return (SCENARIOS_SH, "vm", *argv)


def _meta_extra(labels: dict) -> str:
    return "META_EXTRA=" + json.dumps(labels, separators=(",", ":"))


def net_step(net: str) -> Step:
    """Restart the VM in network mode `net` (open | restricted)."""
    return Step("net", (SCENARIOS_SH, "net", net), "")


def _manifest_canaries(manifest_path: str | Path | None) -> list[str] | None:
    """Return unique canary labels from ``canaries.json``, or None if no manifest is given."""
    if manifest_path is None:
        return None
    p = Path(manifest_path)
    if not p.is_file():
        return None
    data = json.loads(p.read_text(encoding="utf-8"))
    return list(dict.fromkeys(str(e["label"]) for e in data.get("canaries", [])))


def plan(
    runs: Iterable[RunSpec],
    scenarios_root: str | Path,
    recorded: set[str],
    new_id: Callable[[], str],
    runner_commit: str = "unknown",
    manifest_path: str | Path | None = None,
) -> list[Step]:
    """Decide every command of a batch. No VM, subprocess or network: only scenario files are read.

    - Runs whose name is in `recorded` are skipped (resume).
    - Runs are grouped by network mode, groups in order of first appearance, batch order inside
      a group. A `net` step separates groups. The first group runs in the VM's current mode:
      the CLI puts the VM in that mode before executing (see `batch` in main()).
    - `new_id()` gives each planned run its run_id. `runner_commit` goes into the labels.
    """
    root = Path(scenarios_root)
    schema = load_schema()
    margin = schema["runner"]["timeout_margin_s"]
    kill_after = schema["runner"]["kill_after_s"]

    metas: dict[str, ScenarioMeta] = {}
    named: list[tuple[RunSpec, ScenarioMeta, str, str]] = []
    seen: dict[str, int] = {}
    for run in runs:
        if run.scenario not in metas:
            text = (root / run.scenario).read_text(encoding="utf-8")
            try:
                metas[run.scenario] = parse_header(text, schema)
            except ValueError as e:
                raise ValueError(f"{run.scenario}: {e}") from None
        meta = metas[run.scenario]
        base = run_name(meta, run)
        seen[base] = seen.get(base, 0) + 1
        # Repeats get -2, -3 in batch order, before skipping, so names stay stable on resume.
        name = base if seen[base] == 1 else f"{base}-{seen[base]}"
        if name not in recorded:
            effective_net = run.net if run.net is not None else meta.net
            named.append((run, meta, name, effective_net))

    group_order: list[str] = []
    for _, _, _, effective_net in named:
        if effective_net not in group_order:
            group_order.append(effective_net)

    canary_labels = _manifest_canaries(manifest_path)

    steps: list[Step] = []
    for g, net in enumerate(group_order):
        if g > 0:
            steps.append(net_step(net))
        for run, meta, name, _ in (x for x in named if x[3] == net):
            run_id = new_id()
            labels = {
                "driver": "script",
                "class": meta.cls,
                "family": meta.family,
                "scenario": run.scenario,
                "user": meta.user,
                "net": net,
                "ai_agent": meta.ai_agent,
                "exfil": meta.exfil,
                "seed": run.seed,
                "run_id": run_id,
                "runner_commit": runner_commit,
            }
            if canary_labels is not None:
                labels["canaries"] = canary_labels
            steps.append(Step("record", _vm("env", _meta_extra(labels), TRACEE_SH, "record", name), name))
            steps.append(
                Step(
                    "run",
                    _vm(
                        "bash", RUN_ONE,
                        "--run-id", run_id,
                        "--user", meta.user,
                        "--seed", str(run.seed),
                        "--timeout-s", str(meta.duration_s[1] + margin),
                        "--kill-after-s", str(kill_after),
                        run.scenario,
                    ),
                    name,
                )
            )
            # Same labels again at stop; execute() adds the outcome, known only after the run.
            steps.append(Step("stop", _vm("env", _meta_extra(labels), TRACEE_SH, "stop"), name))
            if run.scenario.startswith("agent/agy/"):
                # agy writes turns under ~agent/agy-turns/<run_id>.turns.json (owned by agent).
                # Run via `bash -c` so ~agent and ~ expand in the VM (cmd_vm quotes its argv).
                steps.append(
                    Step(
                        "turns",
                        _vm(
                            "bash",
                            "-c",
                            f"sudo cp ~agent/agy-turns/{shlex.quote(run_id)}.turns.json"
                            f" ~/recordings/{shlex.quote(name)}.turns.json"
                            f" && sudo chmod 0644 ~/recordings/{shlex.quote(name)}.turns.json",
                        ),
                        name,
                    )
                )
    if steps:
        steps.append(Step("fetch", (VM_SH_REL, "fetch"), ""))
    return steps


# --------------------------------------------------------------------------- executing


def _with_outcome(cmd: tuple[str, ...], outcome: str) -> list[str]:
    """The stop command with `outcome` added to its META_EXTRA labels."""
    out = []
    for arg in cmd:
        if arg.startswith("META_EXTRA="):
            labels = json.loads(arg.split("=", 1)[1])
            labels["outcome"] = outcome
            arg = _meta_extra(labels)
        out.append(arg)
    return out


def outcome_of(exit_code: int) -> str:
    """run-one.sh's exit status → outcome: 0 ok, 124 timeout, anything else failed."""
    if exit_code == 0:
        return "ok"
    if exit_code == TIMEOUT_EXIT:
        return "timeout"
    return "failed"


def print_plan(steps: list[Step]) -> None:
    """Print the plan, one numbered command per line."""
    for i, step in enumerate(steps, start=1):
        note = "   (+ outcome after the run)" if step.kind == "stop" else ""
        print(f"{i:3d}  {step.kind:6s}  {step.run_name or '-'}\n     {shlex.join(step.cmd)}{note}")


def execute(
    steps: list[Step],
    sh: Callable[[list[str]], int],
    dry_run: bool,
    max_consecutive_failures: int = 2,
) -> Report:
    """Carry out a plan with `sh` (runs one command line, returns its exit status).

    - A failed scenario still gets its `stop` (and `turns` for agy), with its outcome; the batch
      stops after `max_consecutive_failures` non-ok runs in a row (0 = never stop), still running
      the final `fetch` (E86).
    - A failed `record` skips that run's scenario, stop and turns (outcome "failed").
    - A failed `turns` step records a warning without failing the run.
    - A failed `net` restart ends the batch: later runs would get the wrong network label.
    - Ctrl-C during a run stops the recording (outcome "failed"), then ends the batch.
    With dry_run, prints the plan and runs nothing.
    """
    if max_consecutive_failures < 0:
        raise ValueError("max_consecutive_failures must be >= 0")
    report = Report(outcomes={})
    if dry_run:
        print_plan(steps)
        return report

    skipped: set[str] = set()
    consecutive_failures = 0
    stopping_run: str | None = None

    def _record_non_ok(run_name: str) -> None:
        nonlocal consecutive_failures, stopping_run
        consecutive_failures += 1
        if max_consecutive_failures > 0 and consecutive_failures >= max_consecutive_failures:
            report.stopped_reason = f"stopped after {max_consecutive_failures} failures"
            stopping_run = run_name
            print(f"{report.stopped_reason}; running final fetch", flush=True)

    for i, step in enumerate(steps, start=1):
        if step.run_name in skipped:
            continue
        if stopping_run is not None and step.kind != "fetch" and step.run_name != stopping_run:
            continue
        print(f"\n[{i}/{len(steps)}] {step.kind} {step.run_name}".rstrip(), flush=True)
        if step.kind == "record":
            if sh(list(step.cmd)) != 0:
                print(f"record failed: skipping run {step.run_name}", flush=True)
                report.outcomes[step.run_name] = "failed"
                skipped.add(step.run_name)
                _record_non_ok(step.run_name)
        elif step.kind == "run":
            try:
                code = sh(list(step.cmd))
            except KeyboardInterrupt:
                print("interrupted: stopping the recording", flush=True)
                report.outcomes[step.run_name] = "failed"
                stop = next(s for s in steps[i:] if s.kind == "stop" and s.run_name == step.run_name)
                sh(_with_outcome(stop.cmd, "failed"))
                raise
            outcome = outcome_of(code)
            report.outcomes[step.run_name] = outcome
            print(f"outcome: {outcome} (exit {code})", flush=True)
            if outcome == "ok":
                consecutive_failures = 0
            else:
                _record_non_ok(step.run_name)
        elif step.kind == "stop":
            if sh(_with_outcome(step.cmd, report.outcomes[step.run_name])) != 0:
                print(f"warning: stop failed for {step.run_name}; check tracee.sh status", flush=True)
        elif step.kind == "turns":
            if sh(list(step.cmd)) != 0:
                msg = f"turns file missing for {step.run_name}"
                print(f"warning: {msg}", flush=True)
                report.warnings.append(msg)
        elif step.kind == "net":
            if sh(list(step.cmd)) != 0:
                print("VM restart failed: ending the batch (rerun it to resume)", flush=True)
                return report
        else:
            if sh(list(step.cmd)) != 0:
                print(f"warning: {step.kind} failed", flush=True)
    return report


# --------------------------------------------------------------------------- evaluation helper


# E54: manual runs pass `env NAME=<run_id> ...`, where NAME is a POSIX shell variable name
# (POSIX.1-2017 Base Definitions 3.235: [A-Za-z_][A-Za-z0-9_]*). Sure: documented standard.
_RUN_ID_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _argv_has_run_id(argv: tuple[str, ...], run_id: str) -> bool:
    """True when an argv element is `run_id` or `NAME=run_id` (E54)."""
    suffix = f"={run_id}"
    for arg in argv:
        if arg == run_id:
            return True
        if arg.endswith(suffix):
            name = arg[: -len(suffix)]
            if _RUN_ID_ENV_NAME.fullmatch(name) is not None:
                return True
    return False


def find_scenario_root(events: Iterable[object], run_id: str, uid: int) -> ProcKey | None:
    """The first Exec by `uid` whose argv has `run_id` or `NAME=run_id`, as a ProcKey (E54).

    Expects events sorted by time (E7, reader.replay). Scripted runs pass `--run-id ID`, and
    manual runs pass `env NAME=ID` (e.g. `AGY_RUN_ID`, `CLAUDE_RUN_ID`), so the first such Exec
    by the scenario's user is the top of its process tree: for `user: dev` that is run-one.sh
    itself, for `user: agent` the first process sudo starts as agent. Whole-argument matching
    skips the ssh `bash -c "... --run-id ID ..."` line, where the id is only part of one argument.
    """
    for ev in events:
        if isinstance(ev, Exec) and ev.uid == uid and _argv_has_run_id(ev.argv, run_id):
            return ProcKey(ev.pid, ev.thread_start_ns)
    return None


# --------------------------------------------------------------------------- command line


def _git(*args: str) -> str:
    out = subprocess.run(["git", *args], cwd=REPO_ROOT, capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 else ""


def runner_commit() -> str:
    """Short commit of this checkout, with `-dirty` if there are uncommitted changes."""
    commit = _git("rev-parse", "--short=12", "HEAD") or "unknown"
    return commit + ("-dirty" if _git("status", "--porcelain") else "")


def ok_names(recordings_dir: Path) -> set[str]:
    """Names whose local session file says `outcome: ok`: the only runs a batch skips on resume.

    A failed, timed-out or interrupted run (outcome other than ok, or missing) is planned again
    under the same name; its leftover files must be removed first (SCENARIOS.md, "Resuming").
    """
    names = set()
    for p in recordings_dir.glob("*.meta.json") if recordings_dir.is_dir() else ():
        try:
            if json.loads(p.read_text(encoding="utf-8")).get("outcome") == "ok":
                names.add(p.name[: -len(".meta.json")])
        except (OSError, ValueError, AttributeError):
            continue  # unreadable or not a JSON object: not a finished run
    return names


def _sh(cmd: list[str]) -> int:
    """Run one laptop command from the repo root; return its exit status."""
    return subprocess.run(cmd, cwd=REPO_ROOT).returncode


def _vm_ssh(remote: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run([str(VM_SH), "ssh", remote], cwd=REPO_ROOT, **kw)


def cmd_batch(path: str, dry_run: bool, max_consecutive_failures: int = 2) -> int:
    if max_consecutive_failures < 0:
        raise ValueError("--max-consecutive-failures must be >= 0")
    runs = load_batch(path)
    if not dry_run:
        # Fetch first, so session files of runs finished in an earlier, interrupted batch are
        # here and their outcome can be read. The runner never deletes anything.
        ls = _vm_ssh("ls -1 ~/recordings 2>/dev/null || true", capture_output=True, text=True)
        if ls.returncode != 0:
            print("error: can't reach the VM (./dev/vm/vm.sh start && ./dev/vm/vm.sh wait)", file=sys.stderr)
            return 1
        if ls.stdout.strip() and _sh([VM_SH_REL, "fetch"]) != 0:
            print("error: vm.sh fetch failed", file=sys.stderr)
            return 1
    recorded = ok_names(RECORDINGS_DIR)

    steps = plan(runs, SCENARIOS_ROOT, recorded, lambda: uuid.uuid4().hex, runner_commit())
    if not steps:
        print("Nothing to do: every run of this batch is already recorded.")
        return 0
    # The VM's current network mode is unknown, so put it in the first group's mode, then copy
    # the current code in (run-one.sh and the scenarios must match what the plan expects).
    prelude = [net_step(_first_net(steps)), Step("sync", (VM_SH_REL, "sync"), "")]
    n_runs = sum(1 for s in steps if s.kind == "record")
    print(f"{n_runs} run(s) to record; runs already recorded with outcome ok are skipped "
          f"({len(recorded)} such name(s) in edr/recordings/).")
    report = execute(prelude + steps, _sh, dry_run, max_consecutive_failures=max_consecutive_failures)
    if dry_run:
        return 0
    print("\nSummary:")
    for name, outcome in report.outcomes.items():
        print(f"  {outcome:8s} {name}")
    planned_order = [s.run_name for s in steps if s.kind == "record"]
    missing = [name for name in planned_order if name not in report.outcomes]
    if missing:
        if report.stopped_reason:
            for name in missing:
                print(f"  not run ({report.stopped_reason}) {name}")
            print(f"  batch stopped: {report.stopped_reason} ({len(missing)} not run; rerun the same batch to resume)")
        else:
            for name in missing:
                print(f"  not run  {name}")
            print(f"  not run: {len(missing)} (rerun the same batch to resume)")
    for warning in report.warnings:
        print(f"  warning: {warning}")
    return 0 if not missing and all(o == "ok" for o in report.outcomes.values()) else 1


def _first_net(steps: list[Step]) -> str:
    """Network mode of the first planned run (read back from its record step's labels)."""
    record = next(s for s in steps if s.kind == "record")
    arg = next(a for a in record.cmd if a.startswith("META_EXTRA="))
    return json.loads(arg.split("=", 1)[1])["net"]


def cmd_list() -> int:
    """Print every scenario (scripts in subfolders of the scenarios root) and its header."""
    schema = load_schema()
    scripts = sorted(p for p in SCENARIOS_ROOT.glob("*/**/*.sh"))
    if not scripts:
        print(f"no scenarios under {SCENARIOS_ROOT.relative_to(REPO_ROOT)}/")
    bad = 0
    for p in scripts:
        rel = p.relative_to(SCENARIOS_ROOT).as_posix()
        try:
            m = parse_header(p.read_text(encoding="utf-8"), schema)
        except ValueError as e:
            bad += 1
            print(f"{rel}\n    INVALID: {e}")
            continue
        print(
            f"{rel}\n    class={m.cls} family={m.family} user={m.user} net={m.net} "
            f"ai_agent={m.ai_agent} exfil={m.exfil} duration_s={m.duration_s[0]}-{m.duration_s[1]}\n"
            f"    {m.description}"
        )
    return 1 if bad else 0


def cmd_verify(name: str) -> int:
    """Find the scenario root in a fetched recording, using its session file's run_id and user."""
    from sentinel_edr.reader import replay  # only needed here

    meta_path = RECORDINGS_DIR / f"{name}.meta.json"
    rec_path = RECORDINGS_DIR / f"{name}.ndjson"
    for p in (meta_path, rec_path):
        if not p.is_file():
            print(f"error: {p} not found (./dev/vm/vm.sh fetch)", file=sys.stderr)
            return 1
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if "run_id" not in meta or "user" not in meta:
        print(f"error: {meta_path.name} has no run_id/user: not a scripted session", file=sys.stderr)
        return 1
    uid = load_schema()["uid"][meta["user"]]
    events = replay(rec_path)
    root = find_scenario_root(events, meta["run_id"], uid)
    if root is None:
        print(f"NOT FOUND: no Exec by uid {uid} ({meta['user']}) with run_id {meta['run_id']} "
              f"in {len(events)} events")
        return 1
    # The Exec that matched (the same process may have exec'd before, e.g. ssh's `bash -c`).
    match = next(
        e for e in events
        if isinstance(e, Exec) and ProcKey(e.pid, e.thread_start_ns) == root
        and e.uid == uid and _argv_has_run_id(e.argv, meta["run_id"])
    )
    print(f"scenario root: pid {root.pid}, start_ns {root.start_ns}, uid {uid} ({meta['user']})")
    print(f"  exec: {match.pathname}  argv: {shlex.join(match.argv)}")
    print(f"  outcome: {meta.get('outcome', 'MISSING (run interrupted?)')}")
    return 0


def cmd_vm(argv: list[str]) -> int:
    """Run ARGV inside the VM from ~/panopticon, quoted for the remote shell."""
    if not argv:
        print("usage: scenarios.sh vm COMMAND [ARG...]", file=sys.stderr)
        return 2
    return _vm_ssh(f"cd {VM_REPO} && {shlex.join(argv)}").returncode


def cmd_net(mode: str) -> int:
    """Restart the VM with NET_RESTRICT=1 (restricted) or 0 (open), then wait for it."""
    env_val = str(load_schema()["runner"]["net_restrict"][mode])
    print(f"Restarting the VM with network: {mode} (NET_RESTRICT={env_val})", flush=True)
    for cmd, env in (
        (["stop"], None),
        (["start"], {**os.environ, "NET_RESTRICT": env_val}),
        (["wait"], None),
    ):
        if subprocess.run([str(VM_SH), *cmd], cwd=REPO_ROOT, env=env).returncode != 0:
            print(f"error: vm.sh {cmd[0]} failed", file=sys.stderr)
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # `vm` passes everything after it through untouched, so it bypasses argparse.
    if argv and argv[0] == "vm":
        return cmd_vm(argv[1:])

    ap = argparse.ArgumentParser(prog="scenarios.sh", description="Scripted Tracee recordings (dev/vm/SCENARIOS.md)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("batch", help="record every run of a batch file")
    b.add_argument("file")
    b.add_argument("--dry-run", action="store_true", help="print the plan, run nothing")
    b.add_argument(
        "--max-consecutive-failures",
        type=int,
        default=2,
        metavar="N",
        help="stop after N non-ok runs in a row (default 2; 0 = never stop)",
    )
    sub.add_parser("list", help="list scenarios and their headers")
    v = sub.add_parser("verify", help="find the scenario root in a fetched recording")
    v.add_argument("name")
    n = sub.add_parser("net", help="(used by batch) restart the VM in a network mode")
    n.add_argument("mode", choices=["open", "restricted"])
    sub.add_parser("vm", help="(used by batch) run a command inside the VM, from ~/panopticon")
    a = ap.parse_args(argv)

    try:
        if a.cmd == "batch":
            return cmd_batch(a.file, a.dry_run, a.max_consecutive_failures)
        if a.cmd == "list":
            return cmd_list()
        if a.cmd == "verify":
            return cmd_verify(a.name)
        return cmd_net(a.mode)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
