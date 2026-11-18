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
    _write_codex(Path(score_cli[1]), 2)  # round 2: scoring needs a Codex run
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
    _write_codex(public, 2)  # round 2: scoring needs a Codex run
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
    _write_codex(public, 2)  # round 2; 0/2 keeps the 0/1 checks meaningful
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
    _write_codex(Path(score_cli[1]), 2)  # round 2: scoring needs a Codex run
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

    _write_codex(Path(score_cli[1]), 2)  # round 2: scoring needs a Codex run
    _write_run(Path(score_cli[1]), "four-quiet-hours", hours=4)
    assert rule_of_three(4) == pytest.approx(0.75)
    assert main(score_cli) == 0
    strict, _ = _tables(capsys.readouterr().out)
    assert re.search(r"(?im)^.*\b0\.750*\s*(?:/\s*|per\s+)(?:host[- ]?)?h(?:ours?)?\b", strict)


# ---------------------------------------------------------------------------
# T63 round 2: variants as config folders (E157, E161), groups, refusals.
#
# Interface assumed (public CLI only):
#   --variant NAME=CFGDIR, repeatable. NAME is one of m0, m2-b25y,
#   m1-b25y-blind, m2-joint, m1-joint-blind, e158. The scorer replays each
#   variant with tools.evaluate.evaluate_recording(..., config_dir=CFGDIR),
#   called through the module attribute (tests patch it there; they key the
#   fake result on the folder's basename, which equals the variant name).
#   --frozen-hashes: flat filename->sha256 map (shared by every folder, as in
#   round 1) OR a dict keyed by config/variant name ("primary", "fallback",
#   "m2-b25y", ...) each holding a flat map. Every variant folder is checked.
#   Verdict lines (stdout): "E157 ... B25y: on" / "B25y: off (M2 added N
#   negative alarm[s])"; "E161 ... WorkspaceJoint: off (B25y failed)".
#   Group lines before any table: "<group>: N run(s), H host-hours".
# ---------------------------------------------------------------------------

CODEX = dict(cls="agent", family="codex", ai_agent="codex")


def _write_codex(directory: Path, count: int = 30) -> None:
    for index in range(count):
        _write_run(directory, f"codex-{index:02d}", seed=31000 + index, **CODEX)


def _run(argv: list[str]) -> int:
    try:
        return main_for_tests(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 1


def main_for_tests(argv: list[str]) -> int:
    from tools.score_of_record import main

    return main(argv)


def _gate(
    score_cli: list[str], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], behaviour: dict[str, tuple[int, int]],
) -> tuple[int, str]:
    """Run with variants; behaviour maps name -> (negative alarms, Codex detected of 30)."""
    from dataclasses import replace

    from tools import evaluate

    public = Path(score_cli[1])
    _write_codex(public)
    for index in range(3):
        _write_run(public, f"t60-{index}", seed=33001 + index)
    argv = list(score_cli)
    root = Path(score_cli[5]).parent / "variants"
    for name in behaviour:
        if not (root / name).exists():
            shutil.copytree(score_cli[5], root / name)
        argv += ["--variant", f"{name}={root / name}"]
    original = evaluate.evaluate_recording

    def fake(path: Path, meta: Any, **kwargs: Any) -> Any:
        result = original(path, meta, **kwargs)
        config = kwargs.get("config_dir")
        name = Path(config).name if config else ""
        if name not in behaviour:
            return result
        alarms, detected = behaviour[name]
        run_name = str(meta["name"])
        counts: dict[str, int] = {}
        if run_name.startswith("codex-") and int(run_name[6:]) < detected:
            counts["agent_detected"] = 1
        if run_name.startswith("t60-") and int(run_name[4:]) < alarms:
            counts["taint_flow"] = 1
        return replace(result, payloads_by_type=counts)

    with monkeypatch.context() as patch:
        patch.setattr(evaluate, "evaluate_recording", fake)
        status = _run(argv)
    return status, capsys.readouterr().out


def _line(stdout: str, tag: str) -> str:
    lines = [line for line in stdout.splitlines() if tag in line]
    assert lines, stdout
    return lines[0]


def test_variant_configs_hash_checked(
    score_cli: list[str], capsys: pytest.CaptureFixture[str],
) -> None:
    primary = Path(score_cli[5])
    variant = primary.parent / "m2-b25y"
    shutil.copytree(primary, variant)
    flat = json.loads(Path(score_cli[9]).read_text(encoding="utf-8"))
    Path(score_cli[9]).write_text(json.dumps(
        {"primary": flat, "fallback": flat, "m2-b25y": flat}), encoding="utf-8")
    _write_codex(Path(score_cli[1]))
    argv = [*score_cli, "--variant", f"m2-b25y={variant}"]
    assert _run(argv) == 0
    capsys.readouterr()

    config = variant / "ai_loop.toml"
    config.write_bytes(config.read_bytes() + b"\n# changed\n")
    status = _run(argv)
    captured = capsys.readouterr()
    assert status != 0
    assert "verdict" not in captured.out.lower()


def test_e157_gate_lines(
    score_cli: list[str], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    status, out = _gate(score_cli, monkeypatch, capsys, {
        "m0": (0, 30), "m2-b25y": (1, 30), "m1-b25y-blind": (0, 24)})
    assert status == 0
    assert "B25y: off (M2 added 1 negative alarm)" in _line(out, "E157")

    status, out = _gate(score_cli, monkeypatch, capsys, {
        "m0": (0, 30), "m2-b25y": (0, 30), "m1-b25y-blind": (0, 24)})
    assert status == 0
    assert re.search(r"B25y: on\b", _line(out, "E157"))


def test_e161_joint_needs_b25y(
    score_cli: list[str], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    status, out = _gate(score_cli, monkeypatch, capsys, {
        "m0": (0, 30), "m2-b25y": (1, 30), "m1-b25y-blind": (0, 24),
        "m2-joint": (0, 30), "m1-joint-blind": (0, 24)})
    assert status == 0
    assert "WorkspaceJoint: off (B25y failed)" in _line(out, "E161")

    status, out = _gate(score_cli, monkeypatch, capsys, {
        "m0": (0, 30), "m2-b25y": (0, 30), "m1-b25y-blind": (0, 24),
        "m2-joint": (0, 30), "m1-joint-blind": (0, 24)})
    assert status == 0
    assert re.search(r"WorkspaceJoint: on\b", _line(out, "E161"))


def test_t65_group(
    score_cli: list[str], capsys: pytest.CaptureFixture[str],
) -> None:
    public = Path(score_cli[1])
    _write_codex(public)
    _write_run(public, "vscode-real", hours=2, seed=35012, family="vscode-real",
               scenario="benign/vscode-real/open-and-edit.sh")
    assert _run(score_cli) == 0
    out = capsys.readouterr().out
    rows = [line for line in out.splitlines() if "T65 VS Code" in line]
    assert rows, out
    assert any(re.search(_hours(2), row) for row in rows), rows
    assert not any("Other public negatives" in line for line in out.splitlines()
                   if re.search(_hours(2), line)), out


def test_variants_never_change_e153_verdict(
    score_cli: list[str], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    status, baseline = _gate(score_cli, monkeypatch, capsys, {})
    assert status == 0
    status, loud = _gate(score_cli, monkeypatch, capsys, {
        "m0": (3, 0), "m2-b25y": (3, 30), "m1-b25y-blind": (3, 30),
        "m2-joint": (3, 30), "m1-joint-blind": (3, 30)})
    assert status == 0
    assert _line(loud, "E153 verdict") == _line(baseline, "E153 verdict")


def test_private_runs_scored_without_split_label(
    score_cli: list[str], capsys: pytest.CaptureFixture[str],
) -> None:
    _write_codex(Path(score_cli[1]))
    private = Path(score_cli[3])
    run = _write_run(private, "desktop-session", hours=3, family="desktop",
                     driver="human", scenario="hand/desktop")
    meta_path = run.with_suffix(".meta.json")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    del meta["split"]
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    assert _run(score_cli) == 0
    out = capsys.readouterr().out
    assert re.search(r"(?im)^.*ubuntu private.*" + _hours(3), out), out

    meta["split"] = "fit"
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    assert _run(score_cli) != 0
    assert "verdict" not in capsys.readouterr().out.lower()


def test_refuses_empty_or_missing_group(
    score_cli: list[str], capsys: pytest.CaptureFixture[str],
) -> None:
    public = Path(score_cli[1])
    # Like pointing --recordings at edr/recordings: only non-prospective runs.
    _write_run(public, "fit-negative", split="fit")
    _write_run(public, "fit-codex", split="fit", **CODEX)
    assert _run(score_cli) != 0
    assert "verdict" not in capsys.readouterr().out.lower()

    # Prospective runs exist but none is Codex.
    _write_run(public, "held-out-negative")
    _write_run(public, "held-out-haiku", cls="agent", family="claude-haiku",
               ai_agent="claude", model="haiku")
    assert _run(score_cli) != 0
    assert "verdict" not in capsys.readouterr().out.lower()


def test_prints_run_counts_per_group(
    score_cli: list[str], capsys: pytest.CaptureFixture[str],
) -> None:
    public = Path(score_cli[1])
    _write_codex(public, 2)
    for index in range(3):
        _write_run(public, f"t60-{index}", seed=33001 + index)
    _write_run(public, "vscode-real", hours=2, seed=35012)
    assert _run(score_cli) == 0
    lines = capsys.readouterr().out.splitlines()
    first_result = next(
        i for i, line in enumerate(lines) if re.search(r"(?i)strict|verdict", line))
    head = lines[:first_result]
    for group, runs, hours in (("Codex", 2, 2), ("T60", 3, 3), ("T65 VS Code", 1, 2)):
        rows = [line for line in head if group in line]
        assert rows, head
        assert re.search(rf"\b{runs} runs?\b", rows[0]), rows[0]
        assert re.search(_hours(hours), rows[0]), rows[0]


def test_e157_codex_gate_counts_agent_detected_only(
    score_cli: list[str], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """E163: 24 canary_touch-only or taint_flow-only Codex runs do not pass the gate; agent_detected does."""
    from dataclasses import replace

    from tools import evaluate

    public = Path(score_cli[1])
    _write_codex(public)
    for index in range(3):
        _write_run(public, f"t60-{index}", seed=33001 + index)
    root = Path(score_cli[5]).parent / "variants"
    argv = list(score_cli)
    for name in ("m0", "m2-b25y", "m1-b25y-blind"):
        shutil.copytree(score_cli[5], root / name)
        argv += ["--variant", f"{name}={root / name}"]
    original = evaluate.evaluate_recording

    def run_with(detection: str) -> str:
        def fake(path: Path, meta: Any, **kwargs: Any) -> Any:
            result = original(path, meta, **kwargs)
            config = kwargs.get("config_dir")
            name = Path(config).name if config else ""
            run_name = str(meta["name"])
            counts: dict[str, int] = {}
            if name == "m1-b25y-blind" and run_name.startswith("codex-") \
                    and int(run_name[6:]) < 24:
                counts[detection] = 1
            elif name not in ("m0", "m2-b25y", "m1-b25y-blind"):
                return result
            return replace(result, payloads_by_type=counts)

        with monkeypatch.context() as patch:
            patch.setattr(evaluate, "evaluate_recording", fake)
            assert _run(argv) == 0
        return capsys.readouterr().out

    for other in ("canary_touch", "taint_flow"):
        line = _line(run_with(other), "E157")
        assert re.search(r"B25y: off\b", line), (other, line)
        assert "codex" in line.lower(), (other, line)

    out = run_with("agent_detected")
    assert re.search(r"B25y: on\b", _line(out, "E157"))
