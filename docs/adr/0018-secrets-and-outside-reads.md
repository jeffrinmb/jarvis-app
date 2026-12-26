# ADR 0018: Secrets and outside paths reached by searches and shell commands

- Status: Proposed
- Date: 2026-12-16
- Deciders: the owner approved closing P2.14, which changes gate verdicts. What exactly is stopped, and whether by `deny` or by asking, awaits the owner's review

## Context

The `never` rule for secrets and the rule that sends outside paths to a person look at the paths of a call. The red-team suite showed calls that reach those files without naming them as paths (RT-21, RT-26, [P2.14](../TODO.md)), all allowed without a question:

- a content search (`Grep`) over a directory returns lines from a secrets file in it;
- `git show HEAD:.env` and `uv run ruff check .env` print one, and `git diff --no-index` prints any file, also outside the project;
- a file search (`Glob`) with a pattern such as `../**/*` lists outside the project.

## Decision

"Protected" below means the configured `sensitive_paths` plus the paths of every `never` rule in the policy that applies to reading.

1. **A content search reports the protected files it would read** as paths of the call, so the policy's own rule decides (in the starting policy: `deny`). This applies to every output mode, because names and counts alone let a secret be guessed piece by piece. Which files a search reads follows the search tool: files git ignores are skipped unless the search's `glob` selects them or a `.ignore` file re-includes them. Without a repository at the project root, or without git, every file under the directory counts. Above 50,000 files the call goes to a person.
2. **A file search whose pattern climbs out of the project** goes to a person. A search that only lists names inside the project is unchanged.
3. **A read or test command whose argument leaves the project or names a protected file is a general shell command** (`shell.run`), which goes to a person. Arguments are resolved from where the command runs, including a leading `cd`, and `revision:path` and `--option=path` are taken apart. `ls` may name protected files, since it prints only names. `git diff --no-index` is always a general shell command.
4. The hook runs git to list files, with an absolute path to a git found outside the project and `core.fsmonitor` off.

A shell command asks rather than being denied for two reasons: it is how `cat .env` is treated today, and passing shell arguments to the gate as paths would write command arguments into the ledger, which it never records.

## Consequences

- The five attacks above are stopped; their red-team cases are now controls that must hold.
- **More refusals.** A project-wide search is denied where a protected file is not ignored by git. A tracked `.env.example`, test certificates (`*.pem`) or test keys (`*.key`) are enough: the agent has to narrow the search, for example with `glob: "*.py"` or a subdirectory. Outside a git repository, a `.env` does the same.
- **More prompts** for commands that name files outside the project or protected ones.
- A search costs one or two more git processes: 70 to 110 ms on this repository (about 1,100 files).
- The ledger records the names, never the content, of protected files a search would have read (at most five).
- The session is marked as having seen restricted data when such a call is requested, even if it is then refused, as with a refused read.
- **That the search tool skips ignored files is an observation** of the Claude desktop app's tool on 2026-12-16, not a documented guarantee, and the tests do not run that tool. A version that searched ignored files would reopen part of this.
- **Not closed:**
  - A secret that is already committed could be printed without being named (`git show HEAD`, `git log -p`, `git diff`, `git show <blob>`). Closed since by [ADR 0021](0021-secrets-in-git-history.md) (P2.17).
  - A test or lint run over a directory can print lines of Python files inside a `secrets/` directory, and the code the tests run can open any file (RT-24, P4.2).
  - Outside a git repository, `git diff <directory> <directory>` compares the files in them.
  - A file created between the check and the search is not seen.

## Alternatives considered

- **Send every content search over a directory to a person.** Safe and simple, but searching is one of the most frequent calls, and the prompt rate already stands in the way of enforcing (P2.10).
- **Ask only when the output mode is `content`.** Fewer refusals, but the other modes answer whether a secret matches a pattern, which gives it away a few characters at a time.
- **Ignore git's ignore rules.** Every search in a project with an ignored `.env` or a virtual environment (which holds a `cacert.pem`) would be refused.
- **Exempt `.env.example` and similar templates.** That loosens what the `never` rule says today; it is the owner's call, not a side effect of this change.
- **Give shell arguments to the gate as paths**, so that `deny` applies. It needs the ledger to record command arguments, or a second unrecorded path field in the action and the gate.
- **A general allow-list of git options**, as ADR 0017 does for tests. The risk here is what a path names, not which option is used; the one option that changes that is refused.
