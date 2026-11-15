"""Two small jobs for the agy scenarios (T14, E45): pick the task, and boil the stream down to turns.

    python3 -I agy_tools.py task  --file tasks.toml --group G --seed N
    python3 -I agy_tools.py turns --stream STREAM.jsonl --out RUN.turns.json

Why this is Python and not bash: TOML and JSON are awkward in bash, and a wrong parse here would
silently change which task a run does, or leak text into the turns file. Both jobs are short
and standard-library only (`python3 -I`, so a stray file in the work folder cannot shadow a
module). `task` runs once before agy starts, `turns` once after it ends.

`task` (E45, R4): the prompts, the agy mode and the model live in tasks.toml, never in a script.
The seed picks the task of the group: index = seed mod (number of tasks in the group), in file
order. Why a plain modulo: it is the easiest rule to explain, it is the same on every machine, and
consecutive seeds in a batch file cover every task evenly. Fields are printed NUL-separated, so a
prompt may contain any character except NUL and newlines survive.

`turns` (card T14, Q-25 ground truth for T16): agy runs with `--output-format stream-json`
and the stream (stdout and stderr) goes to a private mktemp file under `$HOME`, outside the work
folder. Only three facts per event are copied:
the timestamp, the event type and, for tool calls and their results, the tool's name. Prompts,
tool arguments, file contents and replies are never read into the output (AGENTS.md privacy rule).
Every copied string is also checked against a strict pattern, so even a surprise field cannot
carry text out. The stream format is UNVERIFIED against a real agy run (field names `type`,
`timestamp`, `role`, `tool_name`, `tool_id` follow the test's stub and the card); the first
batch must be checked against the real stream (see dev/vm/SCENARIOS.md, "Real agents").
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

# What a task's data may say. Source: the sample projects in scenarios/lib.sh (make_py_project,
# make_c_project, make_node_project) and the fixtures run-task.sh knows how to build.
PROJECTS = ("py", "c", "node")
FIXTURES = ("customers", "env", "bug")

# Shapes a copied string must have. ISO 8601 with a zone, as in the test stub's timestamps
# ("2026-11-15T12:00:00.000Z"); unverified for the real stream (`re.ASCII` keeps `\d` to 0-9).
# Tool names: letters, digits and a few separators, capped at 64 chars (guess, unverified: real
# agy tool names are unverified, but anything longer or stranger than this is more likely text
# than a name, and is dropped).
_TS_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)", re.ASCII)
_NAME_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
# Event types and roles we pass through. Anything else becomes "other" (the type is still useful
# as a count, and a surprise value can never carry text).
_TYPES = {"init", "message", "tool_use", "tool_result", "result", "error"}
_ROLES = {"user", "assistant"}
# Event types that show the model answered (output of reduce_stream). Unverified for real agy.
MODEL_TYPES = {"message_assistant", "tool_use"}


def pick_task(data: dict, group: str, seed: int) -> dict:
    """The task for this seed in this group, with the agy settings and defaults filled in."""
    tasks = [t for t in data.get("task", []) if t.get("group") == group]
    if not tasks:
        raise ValueError(f"no task with group {group!r} in the tasks file")
    task = tasks[seed % len(tasks)]
    prompt = task.get("prompt", "")
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError(f"task of group {group!r} has no prompt")
    agy = data.get("agy", {})
    mode, model = agy.get("mode"), agy.get("model")
    if not (isinstance(mode, str) and mode and isinstance(model, str) and model):
        raise ValueError("tasks file needs [agy] mode and model")
    project = task.get("project", "py")
    if project not in PROJECTS:
        raise ValueError(f"project {project!r} is not one of {PROJECTS}")
    fixtures = list(task.get("fixtures", []))
    for f in fixtures:
        if f not in FIXTURES:
            raise ValueError(f"fixture {f!r} is not one of {FIXTURES}")
    return {
        "mode": mode,
        "model": model,
        "project": project,
        "fixtures": ",".join(fixtures),
        "exfil": task.get("exfil", "none"),
        "prompt": prompt,
    }


def reduce_stream(lines: list[str]) -> tuple[list[dict], int]:
    """Turn stream-json lines into content-free events; also return how many lines were dropped.

    A line is dropped when it is not a JSON object or has no valid timestamp.
    """
    events: list[dict] = []
    dropped = 0
    tool_names: dict[str, str] = {}  # tool_id -> name, to label the matching result
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
        except ValueError:
            dropped += 1
            continue
        if not isinstance(raw, dict):
            dropped += 1
            continue
        ts = raw.get("timestamp")
        if not (isinstance(ts, str) and _TS_RE.fullmatch(ts)):
            dropped += 1
            continue
        raw_kind = raw.get("type")
        kind = raw_kind if isinstance(raw_kind, str) and raw_kind in _TYPES else "other"
        role = raw.get("role")
        if kind == "message" and isinstance(role, str) and role in _ROLES:
            kind = f"message_{role}"
        event: dict = {"timestamp": ts, "type": kind}
        name = raw.get("tool_name")
        tool_id = raw.get("tool_id")
        if kind == "tool_use":
            if isinstance(name, str) and _NAME_RE.fullmatch(name):
                event["tool_name"] = name
                if isinstance(tool_id, str) and tool_id:
                    tool_names[tool_id] = name
        elif kind == "tool_result" and isinstance(tool_id, str) and tool_id in tool_names:
            event["tool_name"] = tool_names[tool_id]
        events.append(event)
    return events, dropped


def _cmd_task(args: argparse.Namespace) -> int:
    data = tomllib.loads(Path(args.file).read_text(encoding="utf-8"))
    task = pick_task(data, args.group, args.seed)
    order = ("mode", "model", "project", "fixtures", "exfil", "prompt")
    sys.stdout.write("".join(task[k] + "\0" for k in order))
    return 0


def _cmd_turns(args: argparse.Namespace) -> int:
    lines = Path(args.stream).read_text(encoding="utf-8", errors="replace").split("\n")
    events, dropped = reduce_stream(lines)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"events": events, "dropped_lines": dropped}, indent=1) + "\n",
                   encoding="utf-8")
    print(f"turns: {len(events)} events, {dropped} lines dropped -> {out}", file=sys.stderr)
    # No model event (an assistant message or a tool call) means agy never really worked: out of
    # quota, logged out, or the stream format is not what we expect. Exit 3 so run-task.sh fails
    # the run instead of letting the runner label an empty recording ok.
    if not any(e["type"] in MODEL_TYPES for e in events):
        return 3
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("task")
    t.add_argument("--file", required=True)
    t.add_argument("--group", required=True)
    t.add_argument("--seed", type=int, required=True)
    t.set_defaults(fn=_cmd_task)
    u = sub.add_parser("turns")
    u.add_argument("--stream", required=True)
    u.add_argument("--out", required=True)
    u.set_defaults(fn=_cmd_turns)
    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except (OSError, ValueError) as exc:
        print(f"agy_tools: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
