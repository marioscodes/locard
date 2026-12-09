"""D1 docs pass: living Markdown docs must be true for the standalone repo."""

from __future__ import annotations

import re
import subprocess
from functools import lru_cache
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
EDR_ROOT = REPO_ROOT
THIS_FILE = Path(__file__).resolve()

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
    """Every git-tracked *.md file in the repository."""
    return [
        REPO_ROOT / rel
        for rel in _tracked_files()
        if rel.endswith(".md") and (REPO_ROOT / rel).is_file()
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
    "sentinel_edr",
    "SENTINEL_",
]


def test_no_stale_references_in_docs() -> None:
    """D1 item 2: no living doc mentions contract/, TASKS.md, HANDOFF.md, JUDGE-QA, the architecture page, server:8080, :3000, sentinel_edr or SENTINEL_."""
    offenders = [
        f"{_rel(p)}:{n}: {term!r} in: {line.strip()[:110]}"
        for p, n, line in _doc_lines()
        for term in _STALE_TERMS
        if term in line
    ]
    assert not offenders, _fail_list("stale references", offenders)


# ---------------------------------------------------------------- item 3

_COMPOSE_UP = re.compile(r"\bdocker[ -]compose\b(?P<rest>[^\n]*?)\bup\b")


def test_compose_up_uses_root_compose_file() -> None:
    """D1 item 3: no `docker compose ... up` references the removed `edr/compose.yaml` path."""
    offenders = []
    for doc in _living_docs():
        lines = _lines(doc)
        for i, line in enumerate(lines):
            if not _COMPOSE_UP.search(line):
                continue
            command = line
            j = i
            while command.rstrip().endswith("\\") and j + 1 < len(lines):
                j += 1
                command += " " + lines[j]
            if re.search(r"-f\s+(\./)?edr/compose\.ya?ml\b", command) or re.search(
                r"\bcd\s+(\./)?edr/?\b", command
            ):
                offenders.append(f"{_rel(doc)}:{i + 1}: {line.strip()[:110]}")
    assert not offenders, _fail_list("`docker compose up` still references edr/", offenders)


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
    src = (EDR_ROOT / "locard" / "__main__.py").read_text(encoding="utf-8")
    names = set(re.findall(r"add_parser\(\s*[\"']([\w-]+)[\"']", src))
    assert names, "found no add_parser(...) calls in __main__.py; update this helper"
    return names


_CLI_CALL = re.compile(r"(?:\bpython3?\s+-m\s+locard|(?<![\w/.-])locard)\s+(?P<sub>[^\s`|;&)>]+)")


def test_cli_subcommands_exist() -> None:
    """D1 item 5: every `python -m locard <sub>` or `locard <sub>` names a real subcommand."""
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

_ENV_NAME = re.compile(r"\bLOCARD_[A-Z0-9_]+\b")


def _settings_env_names() -> set[str]:
    """LOCARD_<FIELD> for every field of the Settings dataclass (derived in settings.py)."""
    src = (EDR_ROOT / "locard" / "settings.py").read_text(encoding="utf-8")
    block = src.split("class Settings", 1)[1].split("\ndef ", 1)[0]
    fields = re.findall(r"^    ([a-z_][a-z0-9_]*)\s*:", block, re.MULTILINE)
    return {f"LOCARD_{f.upper()}" for f in fields}


def test_env_vars_in_docs_are_read() -> None:
    """D1 item 6: every LOCARD_* variable named in a living doc is read in locard/ or compose.yaml."""
    corpus = ""
    for path in sorted((EDR_ROOT / "locard").rglob("*")) + [EDR_ROOT / "compose.yaml"]:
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
    gif = "docs/assets/tui-demo.gif"
    svg = "docs/assets/pipeline.svg"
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
