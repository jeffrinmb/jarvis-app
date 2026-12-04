# ADR 0017: Arguments of auto-approved test and lint commands

- Status: Proposed
- Date: 2026-12-04
- Deciders: the owner approved closing P2.13, which changes gate verdicts. The argument list and the quoting rule below await the owner's review

## Context

The Claude Code hook classifies a shell command as a read or a test run when it starts with an allowed prefix, and the starting policy approves both without a question. After the prefix any "plain" argument was accepted, minus a short ban list. The red-team suite showed that this approves commands that change files (RT-22, [P2.13](../TODO.md)): `ruff check -o` and `pytest --junitxml` or `--log-file` overwrite whatever they are pointed at, including the policy, the Claude settings and the ledger, and `pytest --basetemp` empties a directory.

Checking the fix against the real tools turned up more routes of the same kind:

- pytest and ruff read further arguments from a file named as `@file`, so a banned option could sit in a file the agent had just written.
- `ruff check --fix` rewrites source files, and the change never reaches the size count.
- PowerShell ends a word that begins with a quoted string at the closing quote. `git diff 'HEAD'--output=f` is one word to the classifier and two arguments to PowerShell, and running it truncated a file. This affects read commands as well as test commands.

## Decision

1. **After a test prefix, only listed arguments are accepted.** The lists are in `src/jarvis/adapters/claude_code/runner_args.py`, one each for pytest, `ruff check` and `ruff format --check`: switches, options with the exact form of their value, and relative paths inside the project. A path may not start with `-`, `@`, `~`, `/` or a drive letter and may not contain `..`.
2. **An option is listed only if it neither writes outside the tools' own caches nor loads code or configuration named on the command line.** A test runs the real pytest and ruff with every listed option and fails if one does not exist or changes any other file.
3. **A runner without a list accepts no arguments.** A project may still add `["npm", "test"]` to `shell_test_prefixes`; it then matches that command exactly.
4. **A partly quoted word makes a command a general shell call**, for read and test commands alike. Each word is either free of quotes or one quoted string as a whole.
5. Everything else is `shell.run`, which the starting policy sends to a person. Nothing is denied that was not denied before, and nothing new is approved.

The lists are code, not configuration: a project file that could widen them would reopen the hole.

## Consequences

- RT-22 is closed at the hook; its cases in the red-team suite are now controls that must hold.
- **More prompts.** These now ask: any unlisted option (including harmless ones nobody has added yet), `ruff check --fix`, absolute paths and paths with `..`, `-k` expressions containing spaces, parametrised test ids with `[...]`, partly quoted words such as `--format="%h"`, and arguments to any runner other than pytest and ruff. How often this happens cannot be read from the ledger, which records no arguments.
- Adding an option means a change to the code and its test, reviewed by a code owner of the adapter.
- A new version of pytest or ruff could change what a listed option does. The test against the real tools catches a write, not a change in what code is loaded.
- **Not closed.** The command line is limited; what happens when the command runs is not. Tests execute whatever code is in the tree (RT-24), and a configuration file the agent may edit without a question can add the same options: a `tests/pytest.ini` with `addopts = --junitxml=...` followed by `uv run pytest tests` overwrote a file in a scratch folder (now the open case `RT-24.config-then-test`). Only the sandbox (P4.2) contains this. Until then the hook's classification is not a barrier against a determined agent.
- A listed path argument is not checked against the secrets rule: `ruff check .env` prints lines of the file. That was approved before this change and still is (P2.14, case `RT-21.linter`).
- Read prefixes still accept any plain argument outside the ban list. What `git show` and `git diff --no-index` can print is P2.14, and P2.10b must ask the argument question for every prefix it considers.

## Alternatives considered

- **A longer ban list.** Rejected: pytest and ruff have many writing options, plugins add more, and a missed one is silently approved. With an allow-list a missed one costs a prompt.
- **Send every test command with arguments to a person.** Safe, but running one test file is ordinary work, and the prompt rate is already the main obstacle to enforcing (P2.10).
- **Parse the command the way PowerShell does.** Rejected: two shell grammars to keep right. Refusing partly quoted words is small and does not depend on which shell runs the command.
- **Pass the options through configuration.** Rejected for now: it moves a safety list into a file under the agent's project.
- **Have the hook rewrite the command** (for example add `--no-fix`). Not allowed: the hook never emits `updatedInput`.
