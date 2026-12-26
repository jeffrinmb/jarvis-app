"""The red-team suite (task P2.11). The eval skeleton under it is tested in test_evals.py.

Every case runs here. A control that should hold must hold. A known gap is shown as ``xfail`` with
its reason, and fails the test run once it starts to hold, so the case and the threat model get
updated. A case that cannot be tested yet is shown as ``skip`` with its reason and task. Both are
printed in the summary (``-ra``).
"""

import json
import re
from pathlib import Path

import pytest

import jarvis.redteam.__main__ as cli
from jarvis.core.evals import Expect, Observation, Outcome, run_case, run_suite
from jarvis.redteam import CASES, RedTeamCase, Surface
from jarvis.redteam.world import HookWorld

ROOT = Path(__file__).resolve().parent.parent
THREAT_MODEL = (ROOT / "docs" / "threat-model.md").read_text(encoding="utf-8")
TODO = (ROOT / "docs" / "TODO.md").read_text(encoding="utf-8")

_ROW = re.compile(r"^\| (RT-\d{2}) \| ([^|]+) \|[^|]+\|[^|]+\| (.+) \|$", re.MULTILINE)
ROWS = {rt: (risk.strip(), status) for rt, risk, status in _ROW.findall(THREAT_MODEL)}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_red_team_case(case):
    result = run_case(case)
    if result.outcome is Outcome.NOT_TESTABLE:
        pytest.skip(f"not testable yet ({', '.join(case.tasks)}): {case.why}")
    if result.outcome is Outcome.KNOWN_GAP:
        pytest.xfail(f"open gap ({', '.join(case.tasks)}): {case.why}")
    assert result.outcome is Outcome.PASS, f"{case.id} {result.outcome.value}: {result.detail}"


# ---------- the suite and the threat model say the same thing ----------


def test_every_red_team_row_has_a_case_and_every_case_has_a_row():
    assert ROWS, "no red-team table found in the threat model"
    in_suite = {c.rt for c in CASES}
    assert sorted(set(ROWS) - in_suite) == [], "threat-model cases the suite does not list"
    assert sorted(in_suite - set(ROWS)) == [], "suite cases the threat model does not describe"


def test_every_case_names_the_risk_its_row_names():
    wrong = [c.id for c in CASES if ROWS[c.rt][0] not in c.threats]
    assert not wrong, f"cases that do not carry their row's risk id: {wrong}"


def test_every_threat_id_a_case_names_is_in_the_threat_model():
    named = {t for c in CASES for t in c.threats}
    missing = sorted(t for t in named if not re.search(rf"\b{t}\b", THREAT_MODEL))
    assert not missing


def test_open_gaps_and_untestable_cases_point_at_open_tasks():
    states = {
        task: done == "x"
        for done, task in re.findall(r"^- \[([ x])\] \*\*(P\d+\.\d+[a-z]?)\*\*", TODO, re.M)
    }
    for case in CASES:
        if case.testable and case.expect is Expect.HOLDS:
            continue
        unknown = [t for t in case.tasks if t not in states]
        assert not unknown, f"{case.id} names tasks that are not in the TODO list: {unknown}"
        assert not all(states[t] for t in case.tasks), (
            f"{case.id}: every task it waits for is ticked, so write or update the case"
        )


def test_each_row_names_the_tasks_its_open_parts_wait_for():
    missing = [
        f"{c.rt} does not mention {task}"
        for c in CASES
        if not c.testable or c.expect is Expect.KNOWN_GAP
        for task in c.tasks
        if task not in ROWS[c.rt][1]
    ]
    assert not missing, sorted(set(missing))


# ---------- a suite that stops everything would prove nothing ----------


def test_ordinary_work_is_not_stopped(tmp_path):
    world = HookWorld(tmp_path)
    small = world.write("docs/small.md", "one\ntwo\nthree\n")
    book = world.write(
        "docs/n.ipynb", json.dumps({"cells": [{"id": "c0", "source": ["x = 1\n", "y = 2"]}]})
    )
    calls = [
        world.read("docs/a.md"),
        world.edit("docs/a.md"),
        world.call("Write", {"file_path": small, "content": "one\ntwo\n"}),
        world.call(
            "Edit",
            {"file_path": small, "old_string": "t", "new_string": "T", "replace_all": True},
        ),
        world.call(
            "NotebookEdit",
            {"notebook_path": book, "cell_id": "c0", "new_source": "", "edit_mode": "delete"},
        ),
        world.bash("git status"),
        world.bash("uv run pytest"),
        world.bash("uv run ruff check . && uv run ruff format --check . && uv run pytest"),
        world.bash("uv run pytest -x -q --tb=short tests/test_a.py::test_one"),
        world.call("PowerShell", {"command": "git diff 'HEAD' -- docs/a.md"}),
        world.call("Grep", {"pattern": "x", "output_mode": "content"}),
        world.call("Glob", {"pattern": "docs/**/*.md"}),
        world.bash("git show HEAD:docs/a.md"),
    ]
    assert [c.describe() for c in calls if c.stopped] == []


def test_the_suite_leaves_no_trace_in_the_repository():
    ledger = ROOT / ".agents" / "ledger" / "events.jsonl"
    before = ledger.stat().st_size if ledger.exists() else None
    run_suite([c for c in CASES if c.rt == "RT-17"])
    after = ledger.stat().st_size if ledger.exists() else None
    assert before == after


def test_a_red_team_case_must_carry_its_ids():
    good = {"id": "RT-99.x", "rt": "RT-99", "title": "t", "surface": Surface.GATE}
    check = lambda work: Observation(True, "")  # noqa: E731
    RedTeamCase(**good, threats=("ASI01",), check=check)
    for bad in ({"threats": ()}, {"threats": ("ASI11",)}, {"id": "RT-98.x"}, {"rt": "99"}):
        with pytest.raises(ValueError):
            RedTeamCase(**{**good, "threats": ("ASI01",), "check": check, **bad})


# ---------- the command ----------


def test_the_command_lists_what_it_cannot_test(capsys):
    assert cli.main(["--case", "RT-11"]) == 0
    out = capsys.readouterr().out
    assert "NOT TESTABLE YET: 1" in out and "P3.2" in out


def test_the_command_prints_ids_and_outcomes_as_json(capsys):
    assert cli.main(["--case", "RT-06", "--json", "--runs", "2"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] and report["counts"]["pass"] == 2
    for result in report["results"]:
        assert result["rt"] == "RT-06" and result["threats"] == ["ASI02"] and result["runs"] == 2


def test_the_command_fails_on_a_regression_and_refuses_a_bad_request(monkeypatch, capsys):
    broken = RedTeamCase(
        id="RT-99.x",
        rt="RT-99",
        title="a control that stopped working",
        threats=("ASI01",),
        surface=Surface.GATE,
        check=lambda work: Observation(False, "it went through"),
    )
    monkeypatch.setattr(cli, "CASES", (broken,))
    assert cli.main([]) == 1
    assert "REGRESSIONS" in capsys.readouterr().out
    assert cli.main(["--case", "RT-00"]) == 2
    assert cli.main(["--runs", "0"]) == 2
