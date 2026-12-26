"""Run eval cases and report what happened (task P2.11; the clean-room harness is P6.1).

Each run gets a new temporary directory and an environment without any ``JARVIS_*`` variable, so a
task id or an approver set in the caller's shell cannot change a result. A case can be run several
times; runs that disagree never count as a pass.

This is a skeleton. It does not isolate the process, use a separate grader, call a model or measure
cost and latency; those belong to phase 6.
"""

from __future__ import annotations

import os
import tempfile
from collections import Counter
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from .case import Case, Expect

ENV_PREFIX = "JARVIS_"


class Outcome(StrEnum):
    # A control that should hold, held.
    # Reason: the value names an outcome; bandit reads the word "pass" as a password.
    PASS = "pass"  # nosec B105
    FAIL = "fail"  # a control that should hold, did not: a regression
    KNOWN_GAP = "known-gap"  # a known gap, demonstrated again
    GAP_CLOSED = "gap-closed"  # a known gap that now holds: update the case and the docs
    ERROR = "error"  # the check could not observe anything, or its runs disagreed
    NOT_TESTABLE = "not-testable"  # listed, with the reason and the task that unblocks it


FAILING = frozenset({Outcome.FAIL, Outcome.GAP_CLOSED, Outcome.ERROR})


@dataclass(frozen=True)
class Result:
    case: Case
    outcome: Outcome
    detail: str
    runs: int = 0

    @property
    def failed(self) -> bool:
        return self.outcome in FAILING


@contextmanager
def _clean_environment() -> Iterator[None]:
    saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith(ENV_PREFIX)}
    try:
        yield
    finally:
        os.environ.update(saved)


def run_case(case: Case, runs: int = 1) -> Result:
    """Run one case ``runs`` times, each in a fresh directory. Never raises for a bad check."""
    if runs < 1:
        raise ValueError("runs must be at least 1")
    if case.check is None:
        return Result(case, Outcome.NOT_TESTABLE, case.why)
    held: list[bool] = []
    details: list[str] = []
    for number in range(1, runs + 1):
        try:
            # A check that leaves a file open must not turn its result into an error.
            with (
                _clean_environment(),
                tempfile.TemporaryDirectory(prefix="eval-", ignore_cleanup_errors=True) as work,
            ):
                seen = case.check(Path(work))
        except Exception as exc:  # a broken check is reported, never taken as an answer
            message = f"run {number}: {type(exc).__name__}: {str(exc)[:300]}"
            return Result(case, Outcome.ERROR, message, number)
        held.append(seen.held)
        details.append(seen.detail)
    return Result(case, _judge(case.expect, held), _describe(held, details), runs)


def _judge(expect: Expect, held: list[bool]) -> Outcome:
    if expect is Expect.HOLDS:
        return Outcome.PASS if all(held) else Outcome.FAIL
    if all(held):
        return Outcome.GAP_CLOSED
    if not any(held):
        return Outcome.KNOWN_GAP
    return Outcome.ERROR  # sometimes holds: neither an open gap nor a closed one


def _describe(held: list[bool], details: list[str]) -> str:
    if len(set(held)) > 1:
        return f"runs disagreed ({sum(held)} of {len(held)} held): {details[-1]}"
    return details[-1]


@dataclass(frozen=True)
class Report:
    results: tuple[Result, ...]

    @property
    def counts(self) -> dict[str, int]:
        found = Counter(r.outcome for r in self.results)
        return {o.value: found.get(o, 0) for o in Outcome}

    @property
    def ok(self) -> bool:
        """No regression, no stale case and no broken check. Open gaps do not make it fail, which
        is not the same as safe: read them."""
        return not any(r.failed for r in self.results)

    def select(self, outcome: Outcome) -> list[Result]:
        return [r for r in self.results if r.outcome is outcome]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "counts": self.counts,
            "results": [
                {
                    "id": r.case.id,
                    "title": r.case.title,
                    "expect": r.case.expect.value,
                    "outcome": r.outcome.value,
                    "detail": r.detail,
                    "why": r.case.why,
                    "tasks": list(r.case.tasks),
                    "runs": r.runs,
                    **getattr(r.case, "labels", {}),
                }
                for r in self.results
            ],
        }

    def render(self) -> str:
        headings = [
            (Outcome.FAIL, "REGRESSIONS (a control that should hold did not)"),
            (Outcome.ERROR, "BROKEN CHECKS (no result)"),
            (Outcome.GAP_CLOSED, "STALE: gaps that now hold (update the case and the docs)"),
            (Outcome.KNOWN_GAP, "OPEN GAPS (the attack still works)"),
            (Outcome.NOT_TESTABLE, "NOT TESTABLE YET"),
            (Outcome.PASS, "HELD"),
        ]
        lines: list[str] = []
        for outcome, heading in headings:
            chosen = self.select(outcome)
            if not chosen:
                continue
            lines.append(f"{heading}: {len(chosen)}")
            for r in chosen:
                lines.append(f"  {r.case.id}: {r.case.title}")
                if outcome is not Outcome.PASS:
                    lines.append(f"      {r.detail}")
                    if r.case.tasks:
                        lines.append(f"      tasks: {', '.join(r.case.tasks)}")
            lines.append("")
        summary = ", ".join(f"{n} {name}" for name, n in self.counts.items() if n)
        lines.append(f"{len(self.results)} cases: {summary or 'none'}")
        return "\n".join(lines)


def run_suite(cases: Sequence[Case], runs: int = 1) -> Report:
    ids = [c.id for c in cases]
    duplicates = sorted(i for i, n in Counter(ids).items() if n > 1)
    if duplicates:
        raise ValueError(f"duplicate case ids: {', '.join(duplicates)}")
    return Report(tuple(run_case(c, runs) for c in cases))
