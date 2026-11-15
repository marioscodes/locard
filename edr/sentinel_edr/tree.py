"""The process tree, and the identity of each process in it.

This module will hold the sensor's process tree: one node per process, linked
to its parent, built from the reader's events (tasks T2-T4). For now (T1) it
holds only ``identity()``, the name a node gets when it execs.

The rule, in one paragraph (T1 v2 card; E9, E17, E18, E20, E22, E23, E27, E32).
The interpreter comes from ``pathname``, never ``argv[0]`` (E20); anything that
is not an interpreter (E18) is named by its file. For an interpreter, read the
arguments left to right: an inline-code flag, alone or inside a bundle (``-c``,
``-lc``, ``-pe``, ``--eval=...``), a lone ``-`` (stdin) or an inline
subcommand (``deno eval``) gives the bare interpreter (E17, E22, E36); a flag
that takes a value (``-W``, ``-I``) takes the rest of its bundle, or the next
argument, as that value (E36); ``-m`` (also ``-mX``, ``-um X``) gives the
module, if it is a valid module name; after ``--`` the next argument is the
script, if it clearly is one; otherwise the first argument that clearly is a
script wins: no whitespace, and either a known script suffix for that
interpreter or an explicit path (``/...``, ``./...``, ``../...``, ``~/...``)
(E27, E32). Nothing qualifies, or the name is empty, ``.`` or ``..`` -> bare
interpreter. The part after ``:`` must match ``[A-Za-z0-9._+-]+`` and the
whole result ``^[A-Za-z0-9._+:-]{1,64}$``, else the bare interpreter (E23 R1).
A plain binary whose file name fails that check, or is ``.``/``..``, is
``unknown`` (E36). Two plain-binary rules from identity.toml (E52): a file
named like a version inside a ``versions`` folder is named by the folder above
(``.../claude/versions/2.1.325`` -> ``claude``), and a multi-call binary gets
the basename of ``argv[0]`` appended, if safe (``claude:rg``).

Why it is built this way:

* Baselines and lineage are pooled per identity (E9), so the name must be
  stable across runs: ``node:claude``, ``python3:pytest``, plain ``git``.
* Identity leaves the laptop, so the last step is always the R1 check: only
  file-name characters, at most 64. Command text can never get through.
* When unsure we give the bare interpreter (E23 R2): a coarse name only loses
  detail, a wrong one leaks data or causes false alarms.
* There are no flag lists in the code (E23 R4). The per-interpreter facts
  (names, script suffixes, inline-code flags) live in
  ``edr/config/identity.toml``, each with its source. Because we look for
  what clearly IS a script instead of skipping flags that take values, we do
  not need a list of those flags. Known limitation: an explicit path given as
  a flag's value is taken as the script (``bash --rcfile /tmp/rc -c ls`` ->
  ``bash:rc``, BACKLOG B8).

``identity()`` is a pure function of its arguments and the rules. The default
rules are read from the TOML file once, on first use.
"""

from __future__ import annotations

import functools
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from sentinel_edr.config import config_path

# E23 R1: what an identity may look like. File-name characters only, 1-64 long.
_SAFE_IDENTITY = re.compile(r"[A-Za-z0-9._+:-]{1,64}")

# E23 R1 (review): what the part after "interpreter:" may look like. Same
# characters but no ":", so a target cannot fake a second "a:b" level.
_SAFE_TARGET = re.compile(r"[A-Za-z0-9._+-]+")

# E23 R1 (review): a Python module name, dotted (http.server). Python docs,
# "Command line and environment", -m: "a valid module name". Sure.
_MODULE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")

# E36 (1): returned for a plain binary whose own file name fails the R1 check.
_UNSAFE_BINARY_NAME = "unknown"

# E27, E32b: the prefixes that make an argument an explicit path.
_PATH_PREFIXES = ("/", "./", "../", "~/")


@dataclass(frozen=True)
class InterpreterRule:
    """One ``[interpreter.X]`` table from identity.toml."""

    names: frozenset[str]  # basenames after the E20 version strip
    keep_major: bool  # E20: python3.12 -> python3
    suffixes: frozenset[str]  # E32a: known script suffixes
    inline_flags: frozenset[str]  # E17, E22: flags whose value is code (or stdin)
    value_flags: frozenset[str]  # E36: short flags that take a value (-W, -I)
    inline_subcommands: frozenset[str]  # review: deno eval
    module_flag: str | None  # python's -m; None if the interpreter has none


@dataclass(frozen=True)
class IdentityRules:
    """All interpreter rules, in file order, plus the E52 plain-binary rules."""

    interpreters: tuple[InterpreterRule, ...]
    # E52 (a): ".../<name>/<versions_folder>/<version>" -> <name>. None: rule off.
    versions_folder: str | None = None
    version_pattern: re.Pattern[str] | None = None
    # E52 (b): binaries that pick their tool by argv[0] (claude -> claude:rg).
    multicall: frozenset[str] = frozenset()


def load_identity_rules(path: str | Path) -> IdentityRules:
    """Read interpreter rules from a TOML file in the identity.toml format (E23 R4)."""
    with open(path, "rb") as f:
        data = tomllib.load(f)
    interpreters = []
    for table in data.get("interpreter", {}).values():
        interpreters.append(
            InterpreterRule(
                names=frozenset(table["names"]),
                keep_major=bool(table.get("keep_major", False)),
                suffixes=frozenset(table.get("suffixes", [])),
                inline_flags=frozenset(table.get("inline_flags", [])),
                value_flags=frozenset(table.get("value_flags", [])),
                inline_subcommands=frozenset(table.get("inline_subcommands", [])),
                module_flag=table.get("module_flag"),
            )
        )
    versioned = data.get("versioned_install")
    return IdentityRules(
        interpreters=tuple(interpreters),
        versions_folder=versioned["folder"] if versioned else None,
        version_pattern=re.compile(versioned["version_pattern"]) if versioned else None,
        multicall=frozenset(data.get("multicall", {}).get("names", [])),
    )


@functools.cache
def _default_rules() -> IdentityRules:
    """Load identity.toml once, the first time it is needed (location: config.py)."""
    return load_identity_rules(config_path("identity.toml"))


def _find_interpreter(base: str, rules: IdentityRules) -> tuple[str, InterpreterRule] | None:
    """Return (identity name, rule) if ``base`` is an interpreter, else None (E18, E20)."""
    # E20: drop trailing digits and dots: node20 -> node, python3.12 -> python.
    stem = base.rstrip("0123456789.")
    version = base[len(stem):]
    for rule in rules.interpreters:
        if stem in rule.names:
            if rule.keep_major and version[:1].isdigit():
                return stem + version[0], rule  # E20: python3.12 -> python3
            return stem, rule
    return None


def _script_name(arg: str, rule: InterpreterRule) -> str | None:
    """The script's file name, minus its suffix if it is a known one (E32a).

    None when nothing usable is left ("./", "/", "..", ".py", "..py"): R2, bare
    interpreter.
    """
    name = PurePosixPath(arg).name  # "" for "./" and "/"; ".." for "../"
    # Only the last suffix: run.server.py -> .py. Not PurePosixPath.suffix,
    # which treats ".py" as a dotfile with no suffix (review: ".py" -> ":.py").
    suffix = "." + name.rsplit(".", 1)[1] if "." in name else ""
    if suffix in rule.suffixes:
        name = name[: -len(suffix)]  # tool-1.2 stays tool-1.2 (E32a)
    if name in ("", ".", ".."):
        return None
    return name


def _is_clearly_a_script(arg: str, rule: InterpreterRule) -> bool:
    """No whitespace, and a known suffix or an explicit path (E27, E32)."""
    if arg == "" or any(ch.isspace() for ch in arg):
        return False  # whitespace means command text, not a file name
    if arg.startswith(_PATH_PREFIXES):
        return True  # E27: shebang agents arrive as "node /path/to/claude"
    # E32b: a relative path like ts-node/esm without a known suffix is not a script.
    return PurePosixPath(arg).suffix in rule.suffixes


def _what_it_runs(args: tuple[str, ...], rule: InterpreterRule) -> str | None:
    """Scan the arguments left to right; return the script or module name, or None."""
    i = 0
    while i < len(args):
        arg = args[i]
        next_arg = args[i + 1] if i + 1 < len(args) else None

        if arg == "--":
            # E22, narrowed by the review: after "--" the next argument is the
            # script, but only if it clearly is one (R1: "-- sk-secret" is not).
            if next_arg is not None and _is_clearly_a_script(next_arg, rule):
                return _script_name(next_arg, rule)
            return None

        if arg == "-":
            return None  # E36 (3): program from stdin, for every interpreter (R2)

        if arg.startswith("--"):
            # A long flag. "--eval=CODE" counts as "--eval" (E22).
            if arg.split("=", 1)[0] in rule.inline_flags:
                return None  # E17, E22: inline code -> bare interpreter
            i += 1  # any other long flag; its value, if separate, is not a script
            continue

        if arg.startswith("-"):
            # A short flag, maybe a bundle (-lc, -um) or with an attached value
            # (-cCODE, -mMOD, -Wignore). Read its letters left to right.
            skip_next = False
            for pos, letter in enumerate(arg[1:], start=1):
                flag = "-" + letter
                attached = arg[pos + 1:]  # the rest of the bundle after this letter
                if flag in rule.inline_flags:
                    return None  # E17, E22: -c, -lc, -pe, -cprint(1), bash -s
                if flag == rule.module_flag:
                    # E21: the module name is kept whole (http.server).
                    module = attached if attached else next_arg  # -mX, or -m X / -um X
                    return _valid_module(module)
                if flag in rule.value_flags:
                    # E36 (2): like CPython's getopt, a value flag takes the rest
                    # of the bundle (-Wmodule), or the next argument if nothing is
                    # attached (-W ignore). Its value is never read as a flag.
                    skip_next = attached == ""
                    break
            i += 2 if skip_next else 1
            continue

        if arg in rule.inline_subcommands:
            return None  # review: "deno eval CODE" -> bare interpreter

        if _is_clearly_a_script(arg, rule):
            return _script_name(arg, rule)  # the first clear script wins

        i += 1  # not a flag, not clearly a script ("run", "tsx", "lib"): skip it
    return None  # E17: nothing qualifies, e.g. a REPL


def _valid_module(module: str | None) -> str | None:
    """Return ``module`` if it is a valid dotted module name, else None (R1, review)."""
    if module is not None and _MODULE_NAME.fullmatch(module):
        return module
    return None


def _file_name(pathname: str, rules: IdentityRules) -> str:
    """The executed file's name; for a versioned install, its folder's (E52 a).

    ``.../claude/versions/2.1.325`` -> ``claude``: the file name is a version
    number and its folder is the ``versions`` folder from identity.toml. Any
    other path gives its own file name (``/opt/tools/2.1.325`` -> ``2.1.325``).
    """
    path = PurePosixPath(pathname)
    if (
        rules.versions_folder is not None
        and rules.version_pattern is not None
        and path.parent.name == rules.versions_folder
        and rules.version_pattern.fullmatch(path.name)
        and path.parent.parent.name  # "" for "/versions/1.0": no name above
    ):
        return path.parent.parent.name
    return path.name


def _multicall_name(base: str, argv: tuple[str, ...]) -> str:
    """``base:tool`` for a multi-call binary run as ``tool`` (E52 b), else ``base``.

    argv[0] can be faked, so it only adds detail after the name from pathname
    (E20), and it must pass the same R1 checks as a script name.
    """
    if not argv:
        return base
    tool = PurePosixPath(argv[0]).name  # "/home/agent/.local/bin/claude" -> claude
    if tool in ("", ".", "..", base) or not _SAFE_TARGET.fullmatch(tool):
        return base  # run under its own name, or an unsafe argv[0] (R1, R2)
    candidate = f"{base}:{tool}"
    return candidate if _SAFE_IDENTITY.fullmatch(candidate) else base


def identity(pathname: str, argv: tuple[str, ...], rules: IdentityRules | None = None) -> str:
    """Name a process by what it runs: ``git``, ``node:claude``, ``python3:http.server``.

    ``pathname`` is the executed file as the kernel reports it; ``argv`` is
    the command line. ``argv[0]`` is ignored (E20). ``rules`` defaults to
    edr/config/identity.toml.
    """
    if rules is None:
        rules = _default_rules()

    # E20: the file the kernel executed, not argv[0] (which the caller can fake).
    base = _file_name(pathname, rules)
    found = _find_interpreter(base, rules)
    if found is None:
        # E18: a plain binary, named by its file. R1 still applies: E36 (1);
        # "." and ".." are not names (review), and ":" is refused via
        # _SAFE_TARGET so a binary cannot pose as "interpreter:target" (while
        # _SAFE_IDENTITY keeps the 64-character limit).
        if base in (".", "..") or not _SAFE_TARGET.fullmatch(base) or not _SAFE_IDENTITY.fullmatch(base):
            return _UNSAFE_BINARY_NAME
        if base in rules.multicall:
            return _multicall_name(base, argv)  # E52 (b)
        return base
    name, rule = found

    # Skip argv[0]: set by the caller, can be faked (E20).
    target = _what_it_runs(argv[1:], rule)
    if target is None:
        return name  # E17, E22, R2: bare interpreter

    # E23 R1, always the last step: the target alone must be safe (no ":"),
    # and the joined name must be safe and at most 64 long; else bare interpreter.
    candidate = f"{name}:{target}"
    if _SAFE_TARGET.fullmatch(target) and _SAFE_IDENTITY.fullmatch(candidate):
        return candidate
    return name
