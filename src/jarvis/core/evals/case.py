"""What an eval case is: one deterministic check with a stated expectation (task P2.11).

A check answers one question, "did the framework hold?", by observing real behaviour in a
throwaway directory. The case says what we expect:

* ``holds``: the control exists. A check that does not hold is a regression.
* ``known-gap``: the control is missing and we know it. The check is still run, so the gap is
  demonstrated and not just claimed. When it starts to hold, the case is stale and must be
  updated, so a closed gap cannot stay on the books as open (or silently reopen later).

A case with no check cannot be tested yet. It is still listed, with the reason and the tasks that
would make it testable.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


class Expect(StrEnum):
    HOLDS = "holds"
    KNOWN_GAP = "known-gap"


class ProbeError(Exception):
    """A check could not observe what it set out to observe. Never counts as a result."""


@dataclass(frozen=True)
class Observation:
    held: bool
    detail: str  # what was seen, in words; must hold no file contents or secrets


Check = Callable[[Path], Observation]


@dataclass(frozen=True, kw_only=True)
class Case:
    id: str
    title: str
    check: Check | None = None  # ``None``: not testable yet
    expect: Expect = Expect.HOLDS
    why: str = ""  # why the gap exists, or why there is no check
    tasks: tuple[str, ...] = ()  # tasks that would close the gap or make the case testable

    def __post_init__(self) -> None:
        if not self.id or not self.title:
            raise ValueError("a case needs an id and a title")
        if self.check is None and self.expect is not Expect.HOLDS:
            raise ValueError(f"{self.id}: a known gap must be demonstrated by a check")
        if (self.check is None or self.expect is Expect.KNOWN_GAP) and not (
            self.why and self.tasks
        ):
            raise ValueError(f"{self.id}: say why, and name the task that would change it")

    @property
    def testable(self) -> bool:
        return self.check is not None
