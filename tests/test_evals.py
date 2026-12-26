"""The eval skeleton (task P2.11): what a case may claim, how a run is judged, and that each run
starts clean."""

import os

import pytest

from jarvis.core.evals import (
    Case,
    Expect,
    Observation,
    Outcome,
    ProbeError,
    run_case,
    run_suite,
)

# ---------- the eval skeleton ----------


def case(held=True, **over):
    base = {"id": "c", "title": "t", "check": lambda work: Observation(held, "seen")}
    return Case(**{**base, **over})


def gap(held, **over):
    return case(held, expect=Expect.KNOWN_GAP, why="because", tasks=("P2.13",), **over)


@pytest.mark.parametrize(
    ("made", "outcome", "ok"),
    [
        (case(True), Outcome.PASS, True),
        (case(False), Outcome.FAIL, False),
        (gap(False), Outcome.KNOWN_GAP, True),
        (gap(True), Outcome.GAP_CLOSED, False),
        (case(check=None, why="later", tasks=("P3.2",)), Outcome.NOT_TESTABLE, True),
    ],
)
def test_each_expectation_has_its_outcome(made, outcome, ok):
    report = run_suite([made])
    assert report.results[0].outcome is outcome
    assert report.ok is ok


@pytest.mark.parametrize("failure", [ProbeError("nothing seen"), RuntimeError("bug")])
def test_a_check_that_fails_to_observe_is_an_error_and_never_a_gap(failure):
    def broken(work):
        raise failure

    for expect in ({}, {"expect": Expect.KNOWN_GAP, "why": "w", "tasks": ("P2.13",)}):
        report = run_suite([case(check=broken, **expect)])
        assert report.results[0].outcome is Outcome.ERROR and not report.ok


@pytest.mark.parametrize(
    ("expect", "outcome"), [(Expect.HOLDS, Outcome.FAIL), (Expect.KNOWN_GAP, Outcome.ERROR)]
)
def test_runs_that_disagree_never_pass(expect, outcome):
    answers = iter([True, False, True])
    made = case(
        check=lambda work: Observation(next(answers), "x"),
        expect=expect,
        why="w",
        tasks=("P2.13",),
    )
    result = run_case(made, runs=3)
    assert result.outcome is outcome and "runs disagreed (2 of 3 held)" in result.detail


def test_every_run_gets_an_empty_directory_and_no_jarvis_variables(monkeypatch):
    monkeypatch.setenv("JARVIS_TASK_ID", "from-the-callers-shell")
    seen = []

    def look(work):
        seen.append((work, list(work.iterdir()), os.environ.get("JARVIS_TASK_ID")))
        (work / "left-behind").write_text("x")
        return Observation(True, "")

    run_case(case(check=look), runs=2)
    assert [(files, task) for _, files, task in seen] == [([], None), ([], None)]
    assert seen[0][0] != seen[1][0] and not seen[0][0].exists()
    assert os.environ["JARVIS_TASK_ID"] == "from-the-callers-shell"


def test_a_gap_or_a_missing_check_needs_a_reason_and_a_task():
    for bad in (
        {"expect": Expect.KNOWN_GAP},
        {"expect": Expect.KNOWN_GAP, "why": "w"},
        {"check": None},
        {"check": None, "why": "w"},
        {"check": None, "why": "w", "tasks": ("P3.2",), "expect": Expect.KNOWN_GAP},
    ):
        with pytest.raises(ValueError):
            case(**bad)


def test_duplicate_ids_and_zero_runs_are_refused():
    with pytest.raises(ValueError, match="duplicate case ids: c"):
        run_suite([case(), case()])
    with pytest.raises(ValueError):
        run_case(case(), runs=0)
