# ADR 0020: More sources of untrusted content

- Status: Proposed
- Date: 2026-12-26
- Deciders: the owner approved closing P2.16, which changes gate verdicts. Which programs and directories count, and how much the extra prompts cost, await the owner's review

## Context

A session is *tainted* once a call has brought in content that someone else wrote. After that, edits, shell commands and outbound calls go to a person ([ADR 0015](0015-prompt-rate-decisions.md) kept the rule as it is). The red-team suite showed two ways to bring such content in without the session being tainted (RT-25, [P2.16](../TODO.md)):

- `gh issue view 42` printed a ticket, which anyone can write. The hook only called a shell command untrusted if it held a network marker such as `curl` or `https://`, and this one holds none;
- `Grep` with `path: node_modules` searched a third-party directory. The untrusted path patterns (`**/node_modules/**`) match the files under a directory, not the directory that is named, so the call looked like a read of the project's own code.

## Decision

1. **A shell command that runs a ticket or pull request client is untrusted.** The program is read from each command in the line (after `;`, `&&`, `||`, `|`, `&` and newlines), looking through `env`, `sudo`, `uv run` and variable assignments, ignoring its directory and `.exe`, and into the text of a `bash -c` or `powershell -Command`. The default list is `gh`, `glab`, `hub`, `tea`, `jira` and `acli` (`untrusted_commands` in the adapter configuration). Every subcommand counts, including `gh pr create`: what the tool prints cannot be told from the command, and a session that has just read a ticket should not carry on editing unasked.
2. **A directory stands for what is under it.** A read, search or file listing is untrusted if the directory it names or runs in, or the pattern that picks its files (`Glob` pattern, `Grep` `glob`), falls under an untrusted path pattern. The same goes for a read-only shell command that names such a path or runs from inside one (`cat vendor/x`, `git show HEAD:vendor/x`, `ls third_party`).
3. **Nothing about what the gate allows changes.** The call itself is decided as before; what changes is that the session is tainted afterwards, so the existing rule applies to what follows.

## Consequences

- RT-25 now holds, and its two cases are controls. New controls cover a wrapped `gh`, a `Glob` pattern aimed at a third-party directory, a read command naming one, and a check that searching the project's own code does not taint.
- **More prompts after a ticket or pull request is read or a PR is created.** Edits that were automatic now ask for the rest of the session. This was not measured: the earlier measurement for ADR 0015 (1,020 decisions over ten days) is not available on this machine, and the current local ledger has 47 decisions, all in sessions that were already tainted, 6 of them from `gh`. **The prompt rate (P2.10a) should be measured again** after a few days of use, and the list narrowed (for example to `gh issue`, `gh pr view` and `gh api`) if `gh pr create` and `gh pr checks` cost too much.
- The match is by program name, so a command that merely mentions `gh` in an argument (`git commit -m "fix gh issue view"`) is not affected. A separator inside a quoted message can add a name that is not a command, which can only taint.
- **Not closed:**
  - A program not on the list that fetches content (a script, `python -c`, a package manager not in the network markers). A person approves those as general shell commands, but their output is not recognised as untrusted afterwards.
  - A project-wide search (no path, run from the project root) that reads tracked third-party files, such as a committed `vendor/`, mixes both; it is not tainted, because that would taint every search in a project with a committed `vendor/`. Files git ignores are skipped by the search tool.
  - Content that reaches the agent without a tool call, such as review comments relayed by the app or text a person pastes.
  - Tool output the hook cannot see: only the request is checked.

## Alternatives considered

- **Add `gh ` as a network marker.** Markers are substrings, so `gh ` would also match `high ` and `through `. Reading the program name is exact.
- **Only some `gh` subcommands** (`issue`, `pr view`, `api`). Fewer prompts, but a list of safe subcommands is the kind of list that goes wrong quietly (`gh pr checks` prints CI logs, which any pull request can fill). The list is configurable if the cost is too high.
- **Taint every project-wide search where a third-party directory exists.** Safest, but it taints most sessions in repositories with a committed `vendor/` or `node_modules`, and ADR 0015 found the prompt rate is what stands in the way of enforcing (P2.10).
- **Taint on any shell command's output, whatever the program.** Not knowable from the request; it would be the same as removing the distinction between ordinary and untrusted content.
