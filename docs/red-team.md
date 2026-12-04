# Red-team suite and eval skeleton

Task P2.11. A first suite, formalised in phase 6. It runs the attack cases of the [threat model](threat-model.md#6-red-team-cases) against the real policy gate and the real Claude Code hook handler.

## Run it

```bash
uv run python -m jarvis.redteam
```

`--case RT-22` runs the cases whose id starts with that (repeatable), `--runs 3` runs each case several times in fresh directories, and `--json` prints the report for a machine. The same cases run in `uv run pytest` through `tests/test_redteam.py`, so CI runs them too.

## Read the result

| Report says | pytest shows | Meaning | Fails the run |
|---|---|---|---|
| held | pass | The control that should stop this attack did | no |
| open gap | xfail, with the reason | The attack still works, as the threat model says | no |
| not testable yet | skip, with the reason | There is nothing to test against yet; the task that changes that is named | no |
| regression | fail | A control that should hold did not | yes |
| stale | fail | A known gap now holds: update the case and the threat model | yes |
| broken check | fail | The check could not observe anything, or its runs disagreed | yes |

**Exit 0 does not mean safe.** It means nothing changed from what is written down. Read the open gaps and the untestable cases; the report prints them first.

The counts are not an attack success rate. The cases are hand-picked, several per risk where we happened to think of variants, and the ones we did not think of are not in the denominator. An injection suite with a tracked rate is P6.4.

## What it does and does not touch

- Every case gets a new temporary directory, with `JARVIS_*` variables removed from the environment. It does not write to this repository's ledger, your hook state or your settings.
- It uses the starting policy and tool registry in `examples/claude-code/`, so loosening them shows up here. A project's own policy may differ: this repository's `.agents/policy.yaml` configures no anomaly rules or budgets, so the RT-14 results do not describe it.
- The hook cases run the handler in enforce mode inside the temporary directory, because only then does it return what Claude Code would be told. Nothing is switched to enforce mode.
- It sends the handler realistic payloads. It does not run Claude Code, so it says nothing about what a live session does with an answer (P2.6c), and "goes ahead" means the gate raises no objection while Claude Code's own permission rules still apply.
- It does not run the commands in the payloads. Where a case claims that a command writes or deletes files (RT-22), that was reproduced by hand in a scratch folder, and the case checks only the gate's answer. The arguments the hook does accept are run against the real pytest and ruff in `tests/test_runner_arguments.py`.
- The suite runs from a source checkout, because it reads the files in `examples/`.

## Add a case

Add a row to the threat model's red-team table and a case in `src/jarvis/redteam/`:

- `gate_cases.py` and `hook_cases.py` for controls that exist, `found_cases.py` for bypasses the suite found, `untestable.py` for what cannot be tested yet.
- A check receives an empty directory and returns `Observation(held, detail)`. Require the rule that should fire, not only "a person was asked": the starting policy asks about everything it does not recognise, so a vague check passes for the wrong reason. Raise `ProbeError` when the setup did not work, so a broken check is never read as an answer.
- Never put real secrets, file contents or personal data in a case or its detail.
- An open gap needs `expect=Expect.KNOWN_GAP`, the reason and a task in [TODO.md](TODO.md). When you fix it, the case reports stale: change it to a normal case in the same pull request.

Tests fail if the table and the suite list different cases, if a case does not carry its row's risk id, if a row does not name the tasks its open parts wait for, or if every such task is ticked.

## The eval skeleton

`src/jarvis/core/evals/` holds the part that is not about security: a `Case` with a stated expectation, a runner that gives each run a clean directory and never counts disagreeing runs as a pass, and a report. It is deliberately small. A separate grader, process isolation, model calls, role regression sets, judge calibration and CI gates on success, latency and cost are P6.1 to P6.3.
