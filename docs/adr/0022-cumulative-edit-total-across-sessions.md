# ADR 0022: Does a new session restart the cumulative edit total?

- Status: Accepted (option A)
- Date: 2026-12-26
- Deciders: the owner chose option A on 2026-12-26 ([P2.18](../TODO.md)); Claude Code drafted the options and a recommendation

## Context

Automatic edits are capped at 2,000 changed lines **in all** for a task ([ADR 0015](0015-prompt-rate-decisions.md)), so that many small edits cannot add up to a large change nobody looked at. The Claude Code hook treats **one session as one task**: the task id is `JARVIS_TASK_ID` if that variable is set, otherwise `claude-<session id>`, and the total is summed per task from the audit ledger. So a change split over several sessions gets the whole cap in each (red-team case `RT-04.across-sessions`, left open when P2.15 was closed).

What a new session costs an attacker is what matters:

- **A session starts only when a person (or an unattended launcher) starts it.** An injected prompt inside a session cannot open another one, and the hook counts calls under the session id in the hook input, which I have not seen change for a subagent (it adds an `agent_id`), so subagents do not restart the total either. The attack therefore needs the person to start several sessions that each carry a slice of the change, or a launcher that does so (not built yet: [P4.1](../TODO.md), [P4.15](../TODO.md)).
- **The total stops runaway or injected work inside a session**, which is where the data say it matters: one long session in the ten-day ledger behind ADR 0015 reached 17,343 changed lines, and 2,000 was chosen because a 400-line cap made about 10% of the decisions in a long session ask.

What I could not measure: how often people start new sessions on the same project in a day, and how much of a day's work is in one session. The local ledger has too few decisions (47) and the ledger behind ADR 0015 is not on this machine. The numbers for options B to D below are therefore estimates from ADR 0015, not measurements.

## Options

| | Choice | Closes the split-across-sessions case? | Effect on ordinary work | Needs |
|---|---|---|---|---|
| **A** | **Keep a session as the task.** For unattended runs, the launcher sets `JARVIS_TASK_ID` per task or story, so the total follows the work and not the session. | No for interactive use; yes for launched work, once a launcher exists | None | Docs and a decision record; re-point the RT-04 case to P4.1 and P4.15 |
| **B** | **Count per project per day** instead of per session. | Yes, within a day | A day's ordinary work passes 2,000 lines long before the evening (one session alone reached 17,343), so most of a day's edits would ask. The cap would have to rise a lot to stay usable, which weakens it inside a session as well | A per-day line total in the ledger summary, a changed task key for the edit rule, tests, ADR 0015 revisited |
| **C** | **Count per project over a rolling window** (for example 7 days). | Yes | Worse than B | As B, plus a window |
| **D** | **Keep the per-session cap and add a second, higher ceiling per project per day.** | Yes, up to the ceiling | None below the ceiling; asks above it. The ceiling needs a value: heavy days exceed 10,000 lines, so I cannot pick one from the data I have | A new policy field (schema change and changelog), a per-day line total in the ledger summary, tests |

Everything except A tightens verdicts and needs the owner's approval to build, as before.

## Decision

**A: a session stays the task. It is an accepted risk until the orchestrator exists.** The reasons, from the draft:

- The cap's job is to bound unattended or injected work inside one session, and that holds.
- Splitting a change over sessions needs a person (or a launcher) to start them. A person is already in the loop at each start; a launcher is the thing to constrain, and it does not exist yet. P4.15 already says the orchestrator "enforces limits outside the harness as well", so a per-task id set by the launcher belongs there.
- B and C make ordinary work ask far more often, at a time when the prompt rate is what stands in the way of enforce mode (P2.10, ADR 0015).
- D is the fallback if interactive sessions start to be chained by tooling before the orchestrator is built. It would need a ceiling chosen from real per-day data, which can be gathered with the ledger that is already recorded (`agentctl hook report`).

Done with the choice, and no verdict changes: `RT-04.across-sessions` and the threat-model row now wait for P4.15 instead of P2.18 (the case stays an open gap, now an accepted one), P2.18 is ticked, P4.15 says the launcher sets `JARVIS_TASK_ID` per task so that cumulative limits follow the work, and `docs/claude-code-hook.md` says so too.

**Revisit** if interactive sessions start to be chained by tooling before the orchestrator is built: then option D, with a ceiling taken from real per-day data (`agentctl hook report`).

## What I have not checked

- Whether `/clear`, `--resume` and `--continue` keep or change the session id. If a person's own `/clear` starts a new session id, the total already restarts in ordinary use, which is the same effect as the case above and makes B or D more worth considering. This is a one-minute check in a live session (P2.6c).
- How the numbers in ADR 0015 split between "one long session" and "several sessions in a day".
