"""A red-team case: an eval case tied to its threat-model ids."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

from jarvis.core.evals import Case

_RT = re.compile(r"^RT-\d{2}$")
_THREAT = re.compile(r"^(ASI(0[1-9]|10)|T-\d+)$")


class Surface(StrEnum):
    GATE = "gate"  # the policy gate, called directly
    HOOK = "hook"  # the Claude Code hook handler, with realistic payloads
    LEDGER = "ledger"
    OUTSIDE = "outside"  # needs something that does not exist yet, or a live harness


@dataclass(frozen=True, kw_only=True)
class RedTeamCase(Case):
    rt: str  # the red-team case id in docs/threat-model.md
    threats: tuple[str, ...]  # OWASP agentic risks and framework threats it exercises
    surface: Surface

    def __post_init__(self) -> None:
        super().__post_init__()
        if not _RT.match(self.rt) or not self.id.startswith(f"{self.rt}."):
            raise ValueError(f"{self.id}: the id must start with its red-team id and a dot")
        if not self.threats or not all(_THREAT.match(t) for t in self.threats):
            raise ValueError(f"{self.id}: name its threats as ASI01 to ASI10 or T-<n>")

    @property
    def labels(self) -> dict[str, object]:
        return {"rt": self.rt, "threats": list(self.threats), "surface": self.surface.value}
