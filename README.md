# jarvis-app

A governed, agentic framework for automating the software development lifecycle. AI agents do the work; humans decide only the major decisions; every action is auditable; token spend is budgeted; and the system learns from its mistakes.

> **Status: early build (phase 2 in progress).** The charter, diagrams and roadmap exist, and the project skeleton, versioned schemas, a tamper-evident audit ledger (`agentctl log`, `verify`, `head`), the policy gate (`agentctl check`) and a Claude Code hook (`agentctl hook`, log-only by default, not yet run in a live session) are built and tested. Approvals, identity, memory and the rest are not built yet. "jarvis-app" is the repository's working name.

## What it is

An orchestrator, policy engine, memory and tool layer that sits around existing coding agents (first target: Claude Code) and models. It is reusable on both **greenfield** and **brownfield** projects, with the project-specific parts kept in a `.agents/` folder per repository.

Core ideas:

- **Autonomy tiers and human-in-the-loop.** Agents run continuously. A policy engine, outside the model, decides which decisions are major. A task waiting for a human is parked while other work continues.
- **Enforced boundaries, not prompts.** Permissions, gates, budgets and approvals are enforced in code. Production deploys are human-gated in v1.
- **Memory as an LLM-wiki.** Markdown notes with links and frontmatter (Obsidian-compatible, Obsidian optional), a graph index, and a write gate that validates anything agents propose.
- **Learning through artifacts.** A mistake becomes a CI check, hook, policy rule or playbook before it becomes a note. "Reinforcement learning" here is a feedback loop around the model, not weight updates.
- **Token optimisation and model routing.** Hard context caps, caching, tiered models and per-task budgets, with a ledger of every call.
- **Auditability and accountability.** A hash-chained audit log with OpenTelemetry traces, attributed approvals, no self-approval and a kill switch.
- **Governed tools and MCP.** A registry, risk classes, vetted and pinned MCP servers, short-lived scoped credentials, and injection resistance (trust labels, taint tracking, quarantine, egress allowlist).
- **Portable.** Multiple harnesses and models behind adapters and a model gateway.
- **Optional council and visual layer.** An advisory council for high-risk gates, and a 2D timeline with an optional 3D world driven by real events.

## Architecture at a glance

```mermaid
flowchart TB
  subgraph CLIENTS["Clients"]
    CLI["CLI"]
    WEB["Web UI and decision cards"]
    VIZ["2D timeline and 3D world"]
  end
  subgraph CORE["Orchestrator service"]
    SM["Task state machine"]
    POL["Policy engine"]
    COU["Council"]
    GATE["Gates and approvals"]
  end
  subgraph ADAPT["Harness adapters"]
    H1["Claude Code"]
    H2["Other harnesses"]
  end
  subgraph GW["Gateways"]
    MG["Model gateway"]
    TG["Tool gateway and MCP"]
  end
  subgraph MEM["Memory"]
    VAULT["Markdown wiki and graph index"]
    CTX["Context assembler"]
  end
  subgraph EVID["Evidence"]
    LEDGER["Audit log, traces, token ledger"]
  end
  CLIENTS --> CORE
  CORE --> ADAPT
  ADAPT --> GW
  CORE --> MEM
  GW --> EVID
  CORE --> EVID
```

More diagrams (decision routing, pipeline and gates, memory, learning loop, injection-resistant tool access, roadmap) are in [docs/architecture.md](docs/architecture.md).

## Documentation

| Document | What it covers |
|---|---|
| [Framework charter](docs/framework-charter.md) | Principles, architecture, autonomy tiers, practices for each SDLC phase, cross-cutting controls, roadmap, risks, open decisions, and the verification status of every external claim |
| [Architecture diagrams](docs/architecture.md) | Mermaid diagrams for the system, decision flow, pipeline, memory, learning loop, tool access and roadmap |
| [TODO list](docs/TODO.md) | Phase-by-phase, task-by-task plan with exit checks and a suggested first two weeks |
| [Claude Code hook](docs/claude-code-hook.md) | How `agentctl hook` connects Claude Code to the policy gate: setup, modes, what is recorded, and its limits |
| [Dogfood log](docs/dogfood-log.md) | What happened when the hook ran on this repository: numbers, false positives fixed, latency, and decisions still open |
| [Traceability](docs/traceability.md) | Every requirement mapped to the tasks that deliver it, so nothing we decided to build is untracked |
| [Threat model](docs/threat-model.md) | The ten OWASP agentic risks mapped to controls, gaps and red-team cases, plus threats specific to this framework |
| [Red-team suite](docs/red-team.md) | How to run the attack cases against the gate and the hook, how to read the result, and what it does not cover |
| [Schema changelog](docs/schema-changelog.md) | Versioning policy for the schemas, how to change one, and the change history |
| [Agent instructions](AGENTS.md) | Rules and environment notes for any coding agent working here (Claude Code reads it through `CLAUDE.md`) |
| [Handoff](docs/HANDOFF.md) | Current state, what is live, what waits for a decision and what to do next, for whoever picks the work up |
| [Contributing](CONTRIBUTING.md) | Setup, checks to run, branch and pull request workflow, rules for AI-assisted contributions |
| [Security policy](SECURITY.md) | How to report a vulnerability, and what counts as one for this project |

## Roadmap

| Phase | Focus |
|---|---|
| P0 | Decisions, owners, pilots, baselines |
| P1 | Schemas and repository skeleton |
| P2 | The spine: audit ledger, policy gate, approvals |
| P3 | Memory: wiki, write gate, context assembler |
| P4 | One pipeline end to end |
| P5 | Brownfield onboarding |
| P6 | Evals and red team |
| P7 | Council, router, second harness, visuals, packaging |

Details and task lists are in [docs/TODO.md](docs/TODO.md).

## Repository layout

```
src/jarvis/
  core/       schemas and ledger (built); orchestrator, policy, council, memory,
              gates, tools, security (stubs, built in later phases); evals (skeleton)
  redteam/    the red-team suite: uv run python -m jarvis.redteam
  adapters/   harness adapters (Claude Code first; stub)
  cli.py      the agentctl command
packs/        greenfield, brownfield, per-stack conventions (planned)
viz/          2D timeline and 3D world (planned)
schemas/      generated JSON Schemas (do not edit by hand)
examples/     sample project, policy, tiers, tool registry and wiki note, validated by tests
tests/        pytest suite
docs/         charter, diagrams, TODO, ADRs
```

Per project, in the target repository:

```
.agents/
  project.yaml    stack, commands, tiers, budgets, no-go paths, enabled tools
  policy.yaml     auto-approve, council, human-required and never rules
  vault/          project memory (Obsidian-compatible Markdown)
```

## Getting started

Requires Python 3.12 or newer and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
```

Try the audit ledger. Events are appended to a hash-chained file, and any edit, deletion or reordering is detected:

```bash
export JARVIS_LEDGER=/tmp/demo.jsonl
uv run agentctl log --kind task_created --agent planner --on-behalf-of alice --task T-1
uv run agentctl log --kind tool_call --agent builder-1 --on-behalf-of alice --task T-1 --tool-id git.read
uv run agentctl verify
uv run agentctl head        # prints SEQ:HASH; keep it somewhere safe, such as Git
uv run agentctl verify --anchor SEQ:HASH
```

Ask the policy gate about an action. It prints a verdict as JSON and exits 0 for allow, 10 for council, 11 for human or 12 for deny (2 for invalid input). **Treat every non-zero exit as "not allowed".** Every decision is recorded in the ledger first; if the ledger cannot be written, the answer is deny.

```bash
uv run agentctl check --action examples/action.json --policy examples/policy.yaml --registry examples/tool-registry.yaml
```

Add `--no-log` for a dry run that reads history for cumulative limits but records nothing. The rules are described in [ADR 0002](docs/adr/0002-policy-evaluation-and-fail-closed-rules.md).

Watch a Claude Code session with the policy gate. The hook starts in log-only mode: it records what the gate would decide and never blocks. Nothing is edited for you, so print the settings and paste them in yourself (see [docs/claude-code-hook.md](docs/claude-code-hook.md)):

```bash
uv run agentctl hook doctor
```

```bash
uv run agentctl hook snippet --runner venv --minimal
```

After some work, see what it would have done: `uv run agentctl hook report`. The first round of findings on this repository is in [docs/dogfood-log.md](docs/dogfood-log.md).

A ledger file cannot reveal that its tail was cut off or that the whole chain was rewritten consistently. Record an anchor (`agentctl head`) elsewhere and pass it to `verify --anchor` to detect both, or sign a checkpoint with your SSH key (`agentctl checkpoint --key PATH`, then `agentctl verify --checkpoints`), which keeps a signed anchor outside the ledger for you.

To work on the project, see [CONTRIBUTING.md](CONTRIBUTING.md). In short:

1. Read the [charter](docs/framework-charter.md), starting with sections 2 (principles) and 4 (autonomy tiers).
2. Pick a task from the [TODO list](docs/TODO.md) and open an issue or pull request referencing its ID (for example `P2.4`).
3. Record notable decisions as ADRs in `docs/adr/`.
4. After changing a schema, regenerate the JSON Schemas with `uv run agentctl schema export --out schemas`; a test fails if they drift.

## Reference designs

The framework adopts concepts, not dependencies, from [BMAD-METHOD](https://github.com/bmad-code-org/BMAD-METHOD) and [nebula](https://github.com/agentSystemLabs/nebula), and relates to spec-driven tools such as Spec Kit, Kiro and OpenSpec. The charter records what is adopted, what is not, and why. BMAD's trademarks (BMad, BMad Method, BMad Core) are not licensed under its MIT licence and must not be used for this project.

## Evidence and caveats

Much of the external guidance behind the charter comes from vendor and practitioner sources. The charter tags every claim as primary, secondary or our own decision, and lists what is still unverified in its section 16. This project aims to be injection-resilient, not injection-proof.

## Licence

Licensed under the [Apache License, Version 2.0](LICENSE); the copyright notice is in [NOTICE](NOTICE). Unless you state otherwise, any contribution you submit for inclusion is licensed under the same terms.

The licence does not grant rights to third-party trademarks, including BMAD's (BMad, BMad Method, BMad Core).
