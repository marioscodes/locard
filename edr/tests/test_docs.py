"""D1 docs pass: living Markdown docs must be true for the standalone repo."""

from __future__ import annotations

import re
import subprocess
from functools import lru_cache
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
EDR_ROOT = REPO_ROOT / "edr"
DECISIONS = EDR_ROOT / "docs" / "DECISIONS.md"
BACKLOG = EDR_ROOT / "docs" / "BACKLOG.md"
THIS_FILE = Path(__file__).resolve()

REPORTS_PREFIX = "eval/edr/reports/"
MAX_TEXT_BYTES = 2_000_000


# ---------------------------------------------------------------- helpers


@lru_cache(maxsize=1)
def _tracked_files() -> tuple[str, ...]:
    try:
        out = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "-z"],
            capture_output=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        pytest.skip(f"git is unavailable or this is not a git checkout: {exc}")
    return tuple(p for p in out.decode("utf-8").split("\0") if p)


def _living_docs() -> list[Path]:
    """Every git-tracked *.md except generated reports under eval/edr/reports/."""
    return [
        REPO_ROOT / rel
        for rel in _tracked_files()
        if rel.endswith(".md") and not rel.startswith(REPORTS_PREFIX) and (REPO_ROOT / rel).is_file()
    ]


def _rel(path: Path) -> str:
    return path.relative_to(REPO_ROOT).as_posix()


def _read_text(path: Path) -> str | None:
    """Text of a file, or None when it is binary, huge or unreadable."""
    try:
        if path.stat().st_size > MAX_TEXT_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _lines(path: Path) -> list[str]:
    text = _read_text(path)
    return text.splitlines() if text is not None else []


def _doc_lines() -> list[tuple[Path, int, str]]:
    return [(p, n, line) for p in _living_docs() for n, line in enumerate(_lines(p), 1)]


def _fail_list(title: str, offenders: list[str]) -> str:
    return f"{title}: {len(offenders)} offender(s)\n  " + "\n  ".join(offenders)


def _prose_lines(path: Path):
    """Yield (line number, text) for lines outside fenced code blocks."""
    fence: str | None = None
    for n, line in enumerate(_lines(path), 1):
        m = re.match(r"\s*(`{3,}|~{3,})", line)
        if m:
            marker = m.group(1)[0]
            if fence is None:
                fence = marker
            elif fence == marker:
                fence = None
            continue
        if fence is None:
            yield n, line


# ---------------------------------------------------------------- item 1

_MD_LINK = re.compile(r"!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_IMG_TAG = re.compile(r"<img\b[^>]*?\bsrc\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_INLINE_CODE = re.compile(r"`[^`]*`")


def test_relative_links_resolve() -> None:
    """D1 item 1: every relative Markdown link and image in a doc points to a file in the repo."""
    offenders = []
    for doc in _living_docs():
        rel_doc = _rel(doc)
        if not (rel_doc == "README.md" or rel_doc.startswith(("edr/", "dev/"))):
            continue
        for n, line in _prose_lines(doc):
            line = _INLINE_CODE.sub("", line)  # `[x](y)` inside inline code is an example
            for target in _MD_LINK.findall(line) + _IMG_TAG.findall(line):
                if re.match(r"(https?:|mailto:|#)", target, re.IGNORECASE):
                    continue
                target = target.split("#", 1)[0].split("?", 1)[0]
                if not target:
                    continue
                resolved = (doc.parent / target).resolve() if not target.startswith("/") else REPO_ROOT / target.lstrip("/")
                if not resolved.exists():
                    offenders.append(f"{rel_doc}:{n}: broken link -> {target}")
    assert not offenders, _fail_list("broken relative links", offenders)


# ---------------------------------------------------------------- item 2

_STALE_TERMS = [
    "contract/",
    "TASKS.md",
    "HANDOFF.md",
    "JUDGE-QA",
    "Panopticon_Architecture",
    "server:8080",
    ":3000",
]


def test_no_stale_references_in_docs() -> None:
    """D1 item 2: no living doc mentions contract/, TASKS.md, HANDOFF.md, JUDGE-QA, the architecture page, server:8080 or :3000."""
    offenders = [
        f"{_rel(p)}:{n}: {term!r} in: {line.strip()[:110]}"
        for p, n, line in _doc_lines()
        for term in _STALE_TERMS
        if term in line
    ]
    assert not offenders, _fail_list("stale references", offenders)


# ---------------------------------------------------------------- item 3

_COMPOSE_UP = re.compile(r"\bdocker[ -]compose\b(?P<rest>[^\n]*?)\bup\b")


def test_compose_up_names_the_edr_file() -> None:
    """D1 item 3: every `docker compose ... up` uses -f edr/compose.yaml (or -f compose.yaml after a cd edr)."""
    offenders = []
    for doc in _living_docs():
        lines = _lines(doc)
        in_fence = False
        seen_cd_edr = False  # a `cd edr` earlier in the same fenced block
        for i, line in enumerate(lines):
            if re.match(r"\s*(`{3,}|~{3,})", line):
                in_fence = not in_fence
                seen_cd_edr = False
                continue
            if re.search(r"\bcd\s+(\./)?edr/?(\s|$|;|&)", line):
                seen_cd_edr = True
            if not _COMPOSE_UP.search(line):
                continue
            # join shell continuation lines so `-f` on the next line counts
            command = line
            j = i
            while command.rstrip().endswith("\\") and j + 1 < len(lines):
                j += 1
                command += " " + lines[j]
            ok = bool(re.search(r"-f\s+(\./)?edr/compose\.ya?ml\b", command))
            if not ok and re.search(r"-f\s+(\./)?compose\.ya?ml\b", command):
                ok = seen_cd_edr or bool(re.search(r"\bcd\s+(\./)?edr/?\b", command))
            if not ok and re.search(r"\bcd\s+(\./)?edr/?\s*(&&|;)", command):
                ok = True  # cd edr on the same line, default compose file name
            if not ok:
                offenders.append(f"{_rel(doc)}:{i + 1}: {line.strip()[:110]}")
    assert not offenders, _fail_list("`docker compose up` without -f edr/compose.yaml", offenders)


# ---------------------------------------------------------------- item 4

_TEST_COUNT = re.compile(r"\b\d[\d,]*\s+tests\b", re.IGNORECASE)


def test_no_hardcoded_test_counts() -> None:
    """D1 item 4: no living doc contains a phrase like '874 tests'."""
    offenders = [
        f"{_rel(p)}:{n}: {m.group(0)!r} in: {line.strip()[:100]}"
        for p, n, line in _doc_lines()
        for m in _TEST_COUNT.finditer(line)
    ]
    assert not offenders, _fail_list("hard-coded test counts", offenders)


# ---------------------------------------------------------------- item 5


def _cli_subcommands() -> set[str]:
    # main() builds the parser inline (no builder function), so read the add_parser calls.
    src = (EDR_ROOT / "sentinel_edr" / "__main__.py").read_text(encoding="utf-8")
    names = set(re.findall(r"add_parser\(\s*[\"']([\w-]+)[\"']", src))
    assert names, "found no add_parser(...) calls in __main__.py; update this helper"
    return names


_CLI_CALL = re.compile(r"(?:\bpython3?\s+-m\s+sentinel_edr|(?<![\w/.-])sentinel-edr)\s+(?P<sub>[^\s`|;&)>]+)")


def test_cli_subcommands_exist() -> None:
    """D1 item 5: every `python -m sentinel_edr <sub>` or `sentinel-edr <sub>` names a real subcommand."""
    known = _cli_subcommands()
    offenders = []
    for p, n, line in _doc_lines():
        for m in _CLI_CALL.finditer(line):
            sub = m.group("sub")
            if sub.startswith(("-", "#")):
                continue  # a global flag such as --help, or a shell comment after the bare command
            if sub not in known:
                offenders.append(f"{_rel(p)}:{n}: unknown subcommand {sub!r} (have {sorted(known)})")
    assert not offenders, _fail_list("unknown CLI subcommands", offenders)


# ---------------------------------------------------------------- item 6

_ENV_NAME = re.compile(r"\bSENTINEL_[A-Z0-9_]+\b")


def _settings_env_names() -> set[str]:
    """SENTINEL_EDR_<FIELD> for every field of the Settings dataclass (derived in settings.py)."""
    src = (EDR_ROOT / "sentinel_edr" / "settings.py").read_text(encoding="utf-8")
    block = src.split("class Settings", 1)[1].split("\ndef ", 1)[0]
    fields = re.findall(r"^    ([a-z_][a-z0-9_]*)\s*:", block, re.MULTILINE)
    return {f"SENTINEL_EDR_{f.upper()}" for f in fields}


def test_env_vars_in_docs_are_read() -> None:
    """D1 item 6: every SENTINEL_* variable named in a living doc is read in sentinel_edr/ or compose.yaml."""
    corpus = ""
    for path in sorted((EDR_ROOT / "sentinel_edr").rglob("*")) + [EDR_ROOT / "compose.yaml"]:
        if path.is_file():
            text = _read_text(path)
            if text:
                corpus += text + "\n"
    read_literally = set(_ENV_NAME.findall(corpus))
    derived = _settings_env_names()
    offenders = []
    for p, n, line in _doc_lines():
        for name in _ENV_NAME.findall(line):
            if name in read_literally or name in derived:
                continue
            offenders.append(f"{_rel(p)}:{n}: {name} is not read anywhere")
    assert not offenders, _fail_list("env vars no code reads", offenders)


# ---------------------------------------------------------------- item 7


def test_root_readme_embeds_gif_and_clean_svg() -> None:
    """D1 item 7: README.md embeds the TUI GIF and the pipeline SVG, and the SVG has no Panopticon or :3000."""
    problems = []
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    gif = "edr/docs/tui-demo.gif"
    svg = "docs/assets/diagrams/edr-pipeline.svg"
    for asset in (gif, svg):
        # A Markdown image or an HTML <img> tag (used to centre an image) both count.
        markdown = r"!\[[^\]]*\]\(\s*(\./)?" + re.escape(asset)
        html = r"<img\b[^>]*\bsrc\s*=\s*[\"'](\./)?" + re.escape(asset)
        if not (re.search(markdown, readme) or re.search(html, readme, re.IGNORECASE)):
            problems.append(f"README.md does not embed {asset} as an image")
    svg_path = REPO_ROOT / svg
    if not svg_path.is_file():
        problems.append(f"{svg} does not exist")
    else:
        for n, line in enumerate(svg_path.read_text(encoding="utf-8").splitlines(), 1):
            for term in ("Panopticon", ":3000"):
                if term in line:
                    problems.append(f"{svg}:{n}: contains {term!r}: {line.strip()[:100]}")
    assert not problems, _fail_list("README embeds / SVG", problems)


# ---------------------------------------------------------------- item 8

# E-ids are looked for in code, config, tests, tools, compose and demo files under edr/,
# plus eval/, dev/ and the living docs.
_TEXT_SUFFIXES = {
    ".py", ".md", ".toml", ".yaml", ".yml", ".sh", ".txt", ".json", ".cfg", ".ini",
    ".tape", ".html", ".svg", ".rules", ".jsonl", "",
}
_E_ID = re.compile(r"(?<![\w-])E(\d{1,3})(?![\w-])")
# False-positive control: the lookarounds above reject E2E, A1E5, hex strings, model names like
# "E4B" and ids such as "E-2". "(?![\w-])" also rejects "E12x"; that form is not used for E-ids.
_B_ID = re.compile(r"(?<![\w-])B\d{1,2}[a-z]?(?![\w-])")
# Same idea: rejects sizes glued to words ("0B12"), "B25-x" and the like.


def _scan_files_for_ids() -> list[Path]:
    files = []
    for rel in _tracked_files():
        p = REPO_ROOT / rel
        if rel.startswith(REPORTS_PREFIX) or p.resolve() == THIS_FILE or p == DECISIONS:
            continue
        if not (rel.startswith(("edr/", "eval/", "dev/")) or rel.endswith(".md")):
            continue
        if p.suffix.lower() not in _TEXT_SUFFIXES or not p.is_file():
            continue
        files.append(p)
    return files


def _decision_ids() -> set[str]:
    ids = set()
    for line in _lines(DECISIONS):
        m = re.match(r"\|\s*(?:~~|\*\*)?(E\d+)(?:~~|\*\*)?\s*\|", line)
        if m:
            ids.add(m.group(1))
    return ids


def _backlog_ids() -> set[str]:
    ids = set()
    for line in _lines(BACKLOG):
        m = re.match(
            r"\s*(?:\|\s*|[-*+]\s+(?:\[[ xX]\]\s*)?)(?:~~|\*\*)*(B\d{1,2}[a-z]?)(?![\w-])",
            line,
        )
        if m:
            ids.add(m.group(1))
    return ids


def test_decision_ids_cited_have_a_row() -> None:
    """D1 item 8: every E<n> cited in edr/, eval/, dev/ or a doc has a row in DECISIONS.md."""
    have = _decision_ids()
    assert have, "no E-rows found in DECISIONS.md (expected '| E<n> |' table rows)"
    offenders = []
    for p in _scan_files_for_ids():
        for n, line in enumerate(_lines(p), 1):
            for m in _E_ID.finditer(line):
                eid = f"E{m.group(1)}"
                # flake8 codes such as "# noqa: E402" are not decision ids.
                if re.search(r"noqa[:\s].*\bE\d+", line) and "noqa" in line[: m.start()]:
                    continue
                if eid not in have:
                    offenders.append(f"{_rel(p)}:{n}: {eid} has no DECISIONS.md row: {line.strip()[:90]}")
    assert not offenders, _fail_list("E-ids without a DECISIONS.md row", offenders)


def test_backlog_ids_cited_have_an_entry() -> None:
    """D1 item 8: every B<n> (with suffix) cited outside BACKLOG.md has an entry in BACKLOG.md."""
    have = _backlog_ids()
    assert have, "no B-entries found in BACKLOG.md"
    offenders = []
    for p in _scan_files_for_ids():
        if p == BACKLOG:
            continue
        for n, line in enumerate(_lines(p), 1):
            for m in _B_ID.finditer(line):
                if m.group(0) not in have:
                    offenders.append(f"{_rel(p)}:{n}: {m.group(0)} has no BACKLOG.md entry: {line.strip()[:90]}")
    assert not offenders, _fail_list("B-ids without a BACKLOG.md entry", offenders)


# ---------------------------------------------------------------- item 9

_OLD_NAMES = ("S1-FINDINGS", "AI-LOOP-LABELS")
# The Wed 18 freeze is hashed (eval/edr/freeze-wed18/manifest-*.json); edr/config/ai_loop.toml is
# byte-identical to its frozen copies. Editing their comments would break that, so they are exempt.
FROZEN_PREFIX = "eval/edr/freeze-wed18/"
FROZEN_TWIN = "edr/config/ai_loop.toml"


def test_old_doc_names_are_gone() -> None:
    """D1 item 9: no tracked text file mentions S1-FINDINGS or AI-LOOP-LABELS (or is named after them)."""
    offenders = []
    for rel in _tracked_files():
        for name in _OLD_NAMES:
            if name in rel:
                offenders.append(f"{rel}: file name contains {name}")
        p = REPO_ROOT / rel
        if p.resolve() == THIS_FILE or not p.is_file():
            continue
        if rel.startswith(FROZEN_PREFIX) or rel == FROZEN_TWIN:
            continue  # frozen configs, and the shipped file kept byte-identical to them, keep the old name
        for n, line in enumerate(_lines(p), 1):
            for name in _OLD_NAMES:
                if name in line:
                    offenders.append(f"{rel}:{n}: {name} in: {line.strip()[:100]}")
    assert not offenders, _fail_list("old doc names still referenced", offenders)
