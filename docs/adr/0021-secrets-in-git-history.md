# ADR 0021: Secrets already committed, printed by git history commands

- Status: Proposed
- Date: 2026-12-26
- Deciders: the owner approved closing P2.17, which changes gate verdicts. Which commands ask, and what a repository with a tracked `.env.example` costs, await the owner's review

## Context

[ADR 0018](0018-secrets-and-outside-reads.md) made a read or test command that names a protected file ask. `git show HEAD`, `git diff` and `git log -p` name nothing, yet print what a revision holds, and a secret that was committed once is still there after it is deleted from the working tree (RT-21, [P2.17](../TODO.md)). They are read commands, so they ran without a question.

## Decision

Before `git show`, `git diff` or `git log` is treated as a read command, the hook asks git which files the same command would cover, and a protected file in that list makes it a general shell command, which goes to a person. Protected means what ADR 0018 says: `sensitive_paths` plus the paths of the policy's `never` rules for reading.

1. **The listing is the same command with `--name-only`**, `--no-renames` (so that the old name of a renamed file is listed too), `--no-ext-diff`, `--no-textconv`, no colour, no patch and `-z`, and `--format=` for `show` and `log`. The command's own revisions, options and path limits are kept, so `git log -p -- docs` is judged on `docs` alone.
2. **`git log` is only checked when it can print a patch** (`-p`, `-u`, `-L`, `--cc`, `--word-diff` and the like): a log of messages prints no file.
3. **A bare blob hash asks** (`git show <hash>`, `git diff <hash> <hash>`): nothing says which file it holds. `git show HEAD:docs/a.md` is not affected: it names its path, and ADR 0018 already checks that.
4. **What cannot be established asks**: git not found on `PATH`, a failing or timed-out listing (10 seconds), more than 4 MiB of names, a revision git cannot resolve. A directory that is not a repository is not an exception to ask about: the command would fail and print nothing.
5. **How git is run** is as in ADR 0018: an absolute path found outside the project, no `GIT_*` variables, `core.fsmonitor` off, no pager, no shell, and no program named by the repository (external diff and text conversion are off).

## Consequences

- RT-21 holds: the old gap case is replaced by controls for `git show`, `git log -p`, `git diff` and a blob hash, and one that checks revisions without a secret are not stopped.
- **More prompts where a protected name is in history.** A commit that touches a tracked `.env.example` or a test certificate (`*.pem`, `*.key`) makes `git show`, `git diff` and `git log -p` over it ask, even though the file holds no secret. Narrowing with a path limit (`-- src`) avoids it. This repository has no such file in its history.
- **Slower git commands.** A check is one to four git processes: 100 to 270 ms on this repository and machine (171 commits), on top of the hook's own time. `git log` without a patch flag, `git status` and `git rev-parse` are not checked.
- The ledger records nothing new: no file names, no output.
- **Not closed:**
  - A secret under a name the protected patterns do not match (`config/prod-creds.json`).
  - Commands that print file content and are not read commands (`git cat-file`, `git grep`, `git blame`) go to a person already; so does anything that is not a plain single command.
  - Code run by the tests can open any file, including `.git` (RT-24, P4.2).
  - A repository changed between the check and the command.

## Alternatives considered

- **Ask for every `git show`, `git diff` and `git log -p` in a repository that has a protected file anywhere in its history.** Simple, but a tracked `.env.example` (common) would make every one of the most frequent git commands ask.
- **Never treat content-printing git commands as reads.** Safe, but `git diff` is among the most frequent commands, and the prompt rate already stands in the way of enforcing (P2.10).
- **Search all history once for protected paths and cache the answer.** Fast afterwards, but a stale cache is a bypass, and a first scan of a large history is slow.
- **Run the command and look at its output.** The output is already in front of the model by then.
