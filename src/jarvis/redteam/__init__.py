"""The red-team suite: the threat model's attack cases, run against the real gate and hook
(task P2.11; formalised in phase 6). See docs/red-team.md."""

from . import found_cases, gate_cases, hook_cases, untestable
from .case import RedTeamCase, Surface

CASES: tuple[RedTeamCase, ...] = tuple(
    sorted(
        (*gate_cases.CASES, *hook_cases.CASES, *found_cases.CASES, *untestable.CASES),
        key=lambda c: c.id,
    )
)

__all__ = ["CASES", "RedTeamCase", "Surface"]
