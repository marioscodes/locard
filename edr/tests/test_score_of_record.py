"""T63 contract tests for tools.score_of_record, using synthetic Tracee recordings.

The public interface is load_frozen_hashes(path) -> dict[str, str] and
check_frozen(config_dir, hashes) -> None (SystemExit on a mismatch).
main(argv) -> int takes --recordings, --private, --primary, --fallback,
--frozen-hashes and optional --b25y-lock. A freeze mismatch exits nonzero
before replay. Strict and broad tables print to stdout, with private data
represented by aggregates only.

ship_verdict(primary_neg_alarms, fallback_neg_alarms) returns a config name
("primary" or "fallback") and a human-readable line. If both alarm, it
returns "fallback" and the line mentions both. rule_of_three(hours) is 3 / hours.
load_ai_loop(path) loads a TOML [scenarios] mapping keyed by full scenario path.
ai_loop_for(meta, events_or_counts) uses that mapping, with "per-run" requiring
two fake AI connects from the scenario tree with a child exec between them.

Fixture conventions for the CLI handoff: the freeze file is a flat JSON
filename-to-SHA256 map shared by the two identical fixture configs. The
ai_loop.toml copy lives in each config directory. Table checks assume
recognizable Strict and Broad headings, detection counts as detected/total,
and host-hours with units, so the assertions need no fixed column positions.
"""

from __future__ import annotations

import builtins
import hashlib
import io
import json
import re
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from sentinel_edr.events import AnyEvent
from tests.factories import connect, dns_answer, exec_, exit_, fork
from tests.test_lineage import BASE_TS, SEC, _to_tracee_line

OPS = "ai-no-agent/ops-helper/sysinfo-summary.sh"
ONE_SHOT = "ai-no-agent/python/one-shot-call.sh"
MAKEFILE = "ai-no-agent/python/makefile-ai.sh"
T60 = "benign/ide-git-poll/extension-host.sh"
LABELS = f'[scenarios]\n"{OPS}" = true\n"{ONE_SHOT}" = false\n"{MAKEFILE}" = "per-run"\n'
# E31 and ai_domains.toml identify the fake OpenAI endpoint.
FAKE_AI = "127.10.0.1"


@pytest.fixture
def score_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    recordings = tmp_path / "public"
    private = tmp_path / "private"
    primary = tmp_path / "primary"
    fallback = tmp_path / "fallback"
    for directory in (recordings, private, primary):
        directory.mkdir()
    for config in (Path(__file__).resolve().parents[1] / "config").glob("*.toml"):
        shutil.copy2(config, primary / config.name)
    (primary / "ai_loop.toml").write_text(LABELS, encoding="utf-8")
    shutil.copytree(primary, fallback)
    freeze = tmp_path / "frozen.json"
    freeze.write_text(json.dumps({
        config.name: hashlib.sha256(config.read_bytes()).hexdigest()
        for config in primary.iterdir()
    }), encoding="utf-8")
    monkeypatch.setenv("SENTINEL_EDR_CONFIG", str(primary))
    return [
        "--recordings", str(recordings), "--private", str(private),
        "--primary", str(primary), "--fallback", str(fallback),
        "--frozen-hashes", str(freeze),
    ]


def _write_run(
    directory: Path, name: str, *, split: str = "prospective", hours: int = 1,
    cls: str = "benign", family: str = "ide-git-poll", scenario: str = T60,
    events: list[AnyEvent] | None = None, **extra: object,
) -> Path:
    duration = timedelta(hours=hours)
    start = datetime.fromtimestamp(BASE_TS // SEC, tz=timezone.utc)
    root = (100, BASE_TS)
    if events is None:
        events = [exec_(BASE_TS, root, "/usr/bin/bash", ["bash", "--run-id", name])]
    end_ns = BASE_TS + int(duration.total_seconds()) * SEC
    path = directory / f"{name}.ndjson"
    path.write_text(
        "\n".join(_to_tracee_line(event) for event in [*events, exit_(end_ns, root)]) + "\n",
        encoding="utf-8",
    )
    meta = {
        "name": name, "run_id": name, "split": split, "class": cls, "family": family,
        "scenario": scenario, "driver": "script", "outcome": "ok", "ai_agent": "none",
        "seed": 33001, "user": "dev", "net": "restricted", "exfil": "none",
        "started_at": start.isoformat(), "ended_at": (start + duration).isoformat(),
        **extra,
    }
    path.with_suffix(".meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return path


def _tables(stdout: str) -> tuple[str, str]:
    sections = re.split(r"(?im)^.*\bbroad\b.*$", stdout, maxsplit=1)
    assert len(sections) == 2, stdout
    assert re.search(r"(?im)^.*\bstrict\b", sections[0]), stdout
    return sections[0], sections[1]


def _hours(value: int) -> str:
    return rf"(?<![\d.]){value}(?:\.0+)?\s*(?:host[- ]?)?h(?:ours?)?\b"


def test_refuses_changed_config(
    score_cli: list[str], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from tools.score_of_record import check_frozen, load_frozen_hashes, main

    recording = _write_run(Path(score_cli[1]), "freeze-check")
    primary = Path(score_cli[5])
    manifest = Path(score_cli[9])
    hashes = load_frozen_hashes(manifest)
    check_frozen(primary, hashes)
    assert main(score_cli) == 0
    capsys.readouterr()

    config = primary / "ai_loop.toml"
    config.write_bytes(config.read_bytes().replace(b" = true", b"\t= true", 1))
    # Guard the input boundary regardless of how the scorer calls the replay reader.
    for owner in (builtins, io):
        original_open = owner.open

        def guarded_open(
            file: str | Path | int, *args: Any, _open: Any = original_open, **kwargs: Any
        ) -> Any:
            if isinstance(file, (str, Path)) and Path(file) == recording:
                pytest.fail("recording opened after a frozen config changed")
            return _open(file, *args, **kwargs)

        monkeypatch.setattr(owner, "open", guarded_open)

    with pytest.raises(SystemExit):
        check_frozen(primary, hashes)
    try:
        status = main(score_cli)
    except SystemExit as exc:
        status = exc.code
    assert isinstance(status, int) and status != 0


def test_only_prospective_runs_scored(
    score_cli: list[str], capsys: pytest.CaptureFixture[str],
) -> None:
    from tools.score_of_record import main

    public = Path(score_cli[1])
    agent = dict(cls="agent", family="claude-haiku", ai_agent="claude",
                 model="haiku", runner="night-claude-v0")
    _write_run(public, "held-out-haiku", **agent)
    _write_run(public, "held-out-negative")
    assert main(score_cli) == 0
    baseline = _tables(capsys.readouterr().out)
    for table in baseline:
        assert re.search(r"(?im)^.*haiku.*\b0\s*/\s*1\b", table), table
        assert re.search(_hours(1), table), table

    for split in ("fit", "tune", "report", "probe"):
        _write_run(public, f"{split}-haiku", split=split, **agent)
        _write_run(public, f"{split}-negative", split=split, hours=2)
    assert main(score_cli) == 0
    assert _tables(capsys.readouterr().out) == baseline


def test_e153_primary_ships_without_false_alarm() -> None:
    from tools.score_of_record import ship_verdict

    verdict, _ = ship_verdict(0, 1)
    assert verdict == "primary"


def test_e153_fallback_on_any_primary_false_alarm() -> None:
    from tools.score_of_record import ship_verdict

    # The primary count includes the T60 taint_flow alarm.
    verdict, _ = ship_verdict(1, 0)
    assert verdict == "fallback"


def test_e153_both_have_false_alarms() -> None:
    from tools.score_of_record import ship_verdict

    verdict, line = ship_verdict(1, 2)
    assert verdict == "fallback"
    assert "both" in line.lower()


def test_ai_loop_scenario_mapping(
    score_cli: list[str], capsys: pytest.CaptureFixture[str],
) -> None:
    from tools.score_of_record import load_ai_loop, main

    labels = load_ai_loop(Path(score_cli[5]) / "ai_loop.toml")
    assert labels[OPS] is True and labels[ONE_SHOT] is False
    public = Path(score_cli[1])
    _write_run(public, "ops-helper", cls="ai-no-agent", family="ops-helper",
               scenario=OPS, seed=32001)
    _write_run(public, "one-shot", cls="ai-no-agent", family="python",
               scenario=ONE_SHOT, seed=32002, hours=2)

    assert main(score_cli) == 0
    strict, broad = _tables(capsys.readouterr().out)
    positive = r"\b0\s*/\s*1\b"
    assert re.search(_hours(3), strict), strict
    assert re.search(_hours(2), broad), broad
    assert not re.search(positive, strict), strict
    assert re.search(positive, broad), broad


def test_ai_loop_per_run_count(tmp_path: Path) -> None:
    from tools.score_of_record import ai_loop_for, load_ai_loop

    labels_path = tmp_path / "ai_loop.toml"
    labels_path.write_text(LABELS, encoding="utf-8")
    assert load_ai_loop(labels_path)[MAKEFILE] == "per-run"

    meta = {"scenario": MAKEFILE, "run_id": "makefile-run", "class": "ai-no-agent",
            "family": "python", "user": "dev", "uid": 1000}
    root = (100, BASE_TS)
    child = (200, BASE_TS + 3 * SEC)
    one_round: list[AnyEvent] = [
        exec_(BASE_TS, root, "/usr/bin/bash", ["bash", "--run-id", "makefile-run"]),
        dns_answer(BASE_TS + SEC, root, "api.openai.com", FAKE_AI),
        connect(BASE_TS + 2 * SEC, root, FAKE_AI),
        fork(BASE_TS + 3 * SEC, root, child),
        exec_(BASE_TS + 4 * SEC, child, "/usr/bin/make"),
    ]
    two_rounds = [*one_round, connect(BASE_TS + 5 * SEC, root, FAKE_AI)]
    assert ai_loop_for(meta, one_round) is False
    assert ai_loop_for(meta, two_rounds) is True


def test_private_output_has_no_identifiers(
    score_cli: list[str], capsys: pytest.CaptureFixture[str],
) -> None:
    from tools.score_of_record import main

    name = "private-t63-run-7619"
    hostname = "private-t63-host-7619"
    path = "/home/dev/private-t63-executable-7619"
    arg = "--private-t63-argv-7619"
    domain = "private-t63-dns-7619.example.invalid"
    root = (100, BASE_TS)
    recording = _write_run(
        Path(score_cli[3]), name, family="desktop", driver="human",
        scenario="hand/desktop", hostname=hostname,
        events=[
            exec_(BASE_TS, root, path, [path, arg]),
            dns_answer(BASE_TS + SEC, root, domain, "192.0.2.19"),
        ],
    )

    assert main(score_cli) == 0
    captured = capsys.readouterr()
    assert re.search(r"(?im)^.*(?:ubuntu|private).*" + _hours(1), captured.out)
    for identifier in (name, hostname, path, arg, domain, str(recording.parent)):
        assert identifier not in captured.out
        assert identifier not in captured.err


def test_rule_of_three_when_zero(
    score_cli: list[str], capsys: pytest.CaptureFixture[str],
) -> None:
    from tools.score_of_record import main, rule_of_three

    _write_run(Path(score_cli[1]), "four-quiet-hours", hours=4)
    assert rule_of_three(4) == pytest.approx(0.75)
    assert main(score_cli) == 0
    strict, _ = _tables(capsys.readouterr().out)
    assert re.search(r"(?im)^.*\b0\.750*\s*(?:/\s*|per\s+)(?:host[- ]?)?h(?:ours?)?\b", strict)
