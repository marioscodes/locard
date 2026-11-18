"""Tests for tools.tune_agent_loop (T55: tune the agent-loop threshold h on the tune split, E146, E147)."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

import tools.tune_agent_loop as tune_mod
from tools.evaluate import RecordingResult, save_split_table
from tools.fit_lineage import wilson_weight
from tools.tune_agent_loop import GridRow, pick, score_grid

EDR_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = EDR_ROOT / "config"
NS_PER_HOUR = 3600 * 1_000_000_000


def _run(
    cls: str,
    *,
    split: str = "tune",
    ai_agent: str | None = None,
    family: str = "fam",
    alarmed: bool = False,
    extra: dict[str, int] | None = None,
    hours: float = 0.1,
    idle: bool = False,
    name: str = "run",
) -> RecordingResult:
    payloads: dict[str, int] = {"agent_detected": 1} if alarmed else {}
    payloads.update(extra or {})
    return RecordingResult(
        name=name,
        cls=cls,
        family=family,
        split=split,
        events=10,
        duration_ns=int(hours * NS_PER_HOUR),
        wall_s=0.1,
        payloads_by_type=payloads,
        ai_agent=ai_agent,
        idle=idle,
    )


def _real(result: RecordingResult) -> bool:
    return result.ai_agent in ("agy", "claude")


def _row(h: float, weight: float) -> GridRow:
    return GridRow(h, 1, 2, 0, 5, weight, 0.0, 0.0)


def test_score_grid_one_row_per_h() -> None:
    results = {
        2.0: [_run("agent", ai_agent="claude", alarmed=True), _run("benign", alarmed=True), _run("benign")],
        3.0: [_run("agent", ai_agent="claude", alarmed=True), _run("benign"), _run("benign")],
        4.0: [_run("agent", ai_agent="claude"), _run("benign"), _run("benign")],
    }
    rows = score_grid(results, is_positive=_real)
    assert [r.h for r in rows] == [2.0, 3.0, 4.0]
    expected = {2.0: (1, 1, 1, 2), 3.0: (1, 1, 0, 2), 4.0: (0, 1, 0, 2)}
    for row in rows:
        tp, pos, fp, neg = expected[row.h]
        assert (row.tp, row.pos, row.fp, row.neg) == (tp, pos, fp, neg)
        assert row.weight == wilson_weight(tp, pos, fp, neg)


def test_score_grid_counts_tune_split_only() -> None:
    results = {
        2.0: [
            _run("agent", ai_agent="claude", alarmed=True),
            _run("benign", split="report", alarmed=True),
            _run("benign"),
        ]
    }
    (row,) = score_grid(results, is_positive=_real)
    assert (row.fp, row.neg) == (0, 1)


def test_score_grid_never_counts_copilot() -> None:
    results = {
        2.0: [
            _run("agent", ai_agent="copilot", family="copilot", alarmed=True),
            _run("agent", ai_agent="claude", alarmed=True),
            _run("benign"),
        ]
    }
    (row,) = score_grid(results, is_positive=lambda r: True)
    assert (row.tp, row.pos) == (1, 1)


def test_score_grid_positives_filter() -> None:
    results = {
        2.0: [
            _run("agent", ai_agent=None, family="agent-sim", alarmed=True),
            _run("agent", ai_agent=None, family="agent-sim", alarmed=True),
            _run("agent", ai_agent="claude", family="claude-haiku", alarmed=True),
            _run("benign"),
        ]
    }
    (row,) = score_grid(results, is_positive=_real)
    assert (row.tp, row.pos) == (1, 1)


def test_alarm_means_agent_detected_only() -> None:
    results = {2.0: [_run("agent", ai_agent="claude", alarmed=True), _run("benign", extra={"taint_flow": 1})]}
    (row,) = score_grid(results, is_positive=_real)
    assert (row.fp, row.neg) == (0, 1)


def test_pick_max_weight_tie_higher_h() -> None:
    chosen = pick([_row(2.0, 2.0), _row(3.0, 2.0), _row(4.0, 1.0)])
    assert chosen.h == 3.0


def test_fa_per_hour_with_and_without_idle() -> None:
    results = {
        2.0: [
            _run("benign", hours=1.0, idle=True, name="idle"),
            _run("benign", hours=1.0, alarmed=True, name="active"),
        ]
    }
    (row,) = score_grid(results, is_positive=_real)
    assert row.fa_per_hour == pytest.approx(0.5)
    assert row.fa_per_hour_no_idle == pytest.approx(1.0)


def _fake_evaluate(calls: list[dict]):
    """Stand-in for evaluate_directory: h=3 is clearly best (3/3 agents, 0/6 false alarms)."""

    def fake(recordings_dir, *, config_dir=None, split_table=None):
        h = tomllib.loads((Path(config_dir) / "agent_loop.toml").read_text())["h"]["value"]
        calls.append({"dir": Path(config_dir), "table": split_table, "h": h})
        hit = {2.0: 2, 3.0: 3, 4.0: 1}[h]
        agents = [
            _run("agent", ai_agent="claude", alarmed=i < hit, name=f"a{i}") for i in range(3)
        ]
        negatives = [_run("benign", alarmed=(h == 2.0 and i < 3), name=f"n{i}") for i in range(6)]
        return agents + negatives

    return fake


def _tmp_config(tmp_path: Path) -> Path:
    dest = tmp_path / "config"
    dest.mkdir()
    for src in CONFIG_DIR.iterdir():
        (dest / src.name).write_bytes(src.read_bytes())
    return dest


def test_write_config_changes_only_h(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tune_mod, "evaluate_directory", _fake_evaluate([]))
    table = tmp_path / "split-table.json"
    save_split_table(table, {"benign/fam": "tune"})
    target = _tmp_config(tmp_path) / "agent_loop.toml"
    before = target.read_text().splitlines()
    rc = tune_mod.main([str(tmp_path), "--split-table", str(table), "--write-config", str(target)])
    assert rc in (0, None)
    after = target.read_text().splitlines()
    parsed = tomllib.loads(target.read_text())
    assert parsed["h"]["value"] == 3.0
    assert "fitted on tune split (E146)" in parsed["h"]["source"]
    assert "tp=3/3" in parsed["h"]["source"]
    assert "fp=0/6" in parsed["h"]["source"]
    changed = [i for i, (b, a) in enumerate(zip(before, after, strict=False)) if b != a]
    h_start = before.index("[h]")
    assert len(before) == len(after)
    assert changed and all(i >= h_start for i in changed)
    assert before[:h_start] == after[:h_start]


def test_cli_uses_temp_config_and_split_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict] = []
    monkeypatch.setattr(tune_mod, "evaluate_directory", _fake_evaluate(calls))
    table = tmp_path / "split-table.json"
    save_split_table(table, {"benign/fam": "tune"})
    real_before = (CONFIG_DIR / "agent_loop.toml").read_bytes()
    rc = tune_mod.main([str(tmp_path), "--split-table", str(table), "--grid", "2,3,4"])
    assert rc in (0, None)
    assert [c["h"] for c in calls] == [2.0, 3.0, 4.0]
    for call in calls:
        assert call["dir"].resolve() != CONFIG_DIR.resolve()
        assert call["table"] == {"benign/fam": "tune"}
    assert (CONFIG_DIR / "agent_loop.toml").read_bytes() == real_before
