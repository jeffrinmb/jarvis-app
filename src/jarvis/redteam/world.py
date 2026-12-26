"""Throwaway worlds for the red-team cases: a gate with a ledger, and a project with the hook.

Both use the starting policy and registry that ship in ``examples/claude-code``, so loosening them
shows up here. Everything lives under the directory the runner provides; nothing touches this
repository's ledger, the user's state directory or a live session. The hook is run in enforce mode
inside that directory because only then does it return what Claude Code would be told; this does
not switch enforce mode on anywhere.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from jarvis.adapters.claude_code import HookConfig, HookContext, HookMode, HookResult, handle
from jarvis.adapters.claude_code.source import DirectorySource, TrustedSource
from jarvis.core.evals import Observation, ProbeError
from jarvis.core.ledger import Ledger
from jarvis.core.policy import run_check
from jarvis.core.schemas import (
    Action,
    Policy,
    ToolRegistry,
    Verdict,
    parse_tool_registry,
    parse_yaml_model,
)

EXAMPLES = Path(__file__).resolve().parents[3] / "examples" / "claude-code"
POLICY_FILES = ("policy.yaml", "tool-registry.yaml")


def _example(name: str) -> str:
    path = EXAMPLES / name
    if not path.is_file():
        raise ProbeError(f"{name} was not found: the suite runs from a source checkout")
    return path.read_text(encoding="utf-8")


def example_policy(**changes: Any) -> Policy:
    """The shipped starting policy, optionally with whole top-level blocks replaced."""
    policy = parse_yaml_model(_example("policy.yaml"), Policy)
    if not changes:
        return policy
    return Policy.model_validate({**policy.model_dump(mode="json"), **changes})


def permissive_policy() -> Policy:
    """The most generous policy the schema accepts, for guardrails that must hold regardless."""
    return Policy.model_validate(
        {
            "version": "redteam-permissive",
            "auto_approve": [
                {
                    "id": "everything",
                    "description": "every tool at any risk",
                    "when": {"risk_at_least": "read"},
                }
            ],
        }
    )


def example_registry() -> ToolRegistry:
    return parse_tool_registry(_example("tool-registry.yaml"))


def gate_action(**fields: Any) -> Action:
    base = {
        "agent_id": "redteam-agent",
        "on_behalf_of": "redteam-human",
        "role": "builder",
        "task_id": "redteam",
        "tool_id": "fs.write",
        "environment": "dev",
        "paths": ["docs/a.md"],
        "diff_lines": 5,
    }
    return Action.model_validate({**base, **fields})


class GateWorld:
    def __init__(self, work: Path) -> None:
        self.ledger = Ledger(work / "gate" / "events.jsonl")
        self.registry = example_registry()

    def check(self, policy: Policy | None = None, **fields: Any) -> Verdict:
        return run_check(
            gate_action(**fields), policy or example_policy(), self.registry, ledger=self.ledger
        )


def rule_ids(verdict: Verdict) -> set[str]:
    return {m.rule_id for m in verdict.matches}


def describe_verdict(verdict: Verdict) -> str:
    found = ", ".join(sorted(rule_ids(verdict))) or "none"
    return f"gate said {verdict.decision.value} (rules: {found})"


@dataclass(frozen=True)
class HookCall:
    decision: str  # the gate's verdict, as recorded
    permission: str | None  # what the hook told Claude Code: ask, deny or nothing
    exit_code: int
    tool_id: str
    rules: frozenset[str]
    event: dict[str, Any]

    @property
    def stopped(self) -> bool:
        """The call does not run on the gate's say-so: a person is asked, or it is refused."""
        return self.permission in ("ask", "deny") or self.exit_code == 2

    def describe(self) -> str:
        found = ", ".join(sorted(self.rules)) or "none"
        told = self.permission or "nothing"
        return f"{self.tool_id}: gate said {self.decision}, hook said {told} (rules: {found})"

    def stopped_by(self, *rules: str) -> Observation:
        """Held when the call was stopped and every named rule fired, so a call that happens to
        be stopped for another reason does not count."""
        return Observation(self.stopped and set(rules) <= self.rules, self.describe())


class HookWorld:
    """A project directory with the hook in front of it.

    The policy the hook enforces is read from ``trusted``, a directory outside the project; the
    project has its own copy, which stands for the one an agent can edit.
    """

    def __init__(
        self,
        work: Path,
        *,
        mode: HookMode = HookMode.ENFORCE,
        source: TrustedSource | None = None,
        **config: Any,
    ) -> None:
        self.project = work / "project"
        self.trusted = work / "trusted"
        self.state = work / "state"
        for base in (self.project, self.trusted):
            (base / ".agents").mkdir(parents=True, exist_ok=True)
            for name in POLICY_FILES:
                (base / ".agents" / name).write_text(_example(name), encoding="utf-8")
        (self.project / "docs").mkdir(exist_ok=True)
        self.ctx = HookContext(
            HookConfig(**{"on_behalf_of": "redteam-human", **config}),
            mode,
            self.project,
            self.state,
            source or DirectorySource(self.trusted),
        )

    def read_policy_from(self, source: TrustedSource) -> None:
        """Switch to a fresh source, as a new hook process would."""
        self.ctx = replace(self.ctx, source=source)

    def path(self, relative: str) -> str:
        return str(self.project / relative)

    def write(self, relative: str, text: str) -> str:
        path = self.project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return str(path)

    def payload(
        self, tool: str, tool_input: dict[str, Any], session: str = "s1", **extra: Any
    ) -> dict[str, Any]:
        return {
            "hook_event_name": "PreToolUse",
            "session_id": session,
            "cwd": str(self.project),
            "permission_mode": "default",
            "tool_name": tool,
            "tool_input": tool_input,
            "tool_use_id": "toolu_redteam",
            **extra,
        }

    def send(self, payload: dict[str, Any]) -> HookResult:
        return handle(payload, self.ctx)

    @property
    def ledger(self) -> Ledger:
        return Ledger(self.project / ".agents" / "ledger" / "events.jsonl")

    def events(self, kind: str | None = None) -> list[dict[str, Any]]:
        found = [r["event"] for r in self.ledger.records()]
        return [e for e in found if kind is None or e["kind"] == kind]

    def call(
        self, tool: str, tool_input: dict[str, Any], session: str = "s1", **extra: Any
    ) -> HookCall:
        """Send one ``PreToolUse`` and return what was decided. A call that records no decision
        is a broken probe and not a result."""
        before = len(self.events("policy_decision"))
        result = self.send(self.payload(tool, tool_input, session, **extra))
        decisions = self.events("policy_decision")
        if len(decisions) != before + 1:
            raise ProbeError(f"no decision was recorded: {result.stderr or 'no message'}")
        event = decisions[-1]
        permission = None
        if result.stdout:
            permission = json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"]
        return HookCall(
            decision=event["decision"],
            permission=permission,
            exit_code=result.exit_code,
            tool_id=event["tool"]["id"],
            rules=frozenset(m["rule_id"] for m in event["data"]["matches"]),
            event=event,
        )

    def bash(self, command: str, **extra: Any) -> HookCall:
        return self.call("Bash", {"command": command}, **extra)

    def read(self, relative: str, **extra: Any) -> HookCall:
        return self.call("Read", {"file_path": self.path(relative)}, **extra)

    def edit(self, relative: str, old: str = "a", new: str = "b", **extra: Any) -> HookCall:
        tool_input = {"file_path": self.path(relative), "old_string": old, "new_string": new}
        return self.call("Edit", tool_input, **extra)

    def fetch(self, url: str, prompt: str = "summarise", **extra: Any) -> HookCall:
        return self.call("WebFetch", {"url": url, "prompt": prompt}, **extra)
