# ADR 0019: Count what a change destroys

- Status: Proposed
- Date: 2026-12-18
- Deciders: the owner approved closing P2.15, which changes gate verdicts. Whether a new session restarts the cumulative total (RT-04) is not decided here: it is [P2.18](../TODO.md) and waits for the owner

## Context

Edits to source, tests and documentation are approved automatically up to 2,000 changed lines in all for a session ([ADR 0015](0015-prompt-rate-decisions.md)). The hook counted a call's lines from the text the call carries. The red-team suite showed three ways to destroy a lot while carrying almost none (RT-23, [P2.15](../TODO.md)):

- `Write` with empty content over a 5,000-line file counted as 0 lines;
- `Edit` with `replace_all` counted one match, however many the file held;
- `NotebookEdit` with `edit_mode: delete` counted the new source, which is empty.

## Decision

With the project directory known, the hook reads the file the call is about to change, for counting only, and counts what goes:

1. **`Write` to an existing file counts the larger of the old and the new content.** Not the sum: a whole-file rewrite that changes three lines would use up the cap on its own.
2. **`replace_all` counts every match** in the file, each match at the size of the text it takes out and puts in (as a single `Edit` already did). `MultiEdit` is counted edit by edit on the text as the earlier edits leave it. A file is read only when some edit replaces every occurrence.
3. **A deleted or replaced notebook cell counts its own lines, at least one.** A cell is found by its `id` or as `cell-N` by position.
4. **A size that cannot be established is unknown, and an unknown size is never automatic.** That covers: a file outside the project, one that is not a regular file, one over 4 MiB, one that cannot be read; `replace_all` that matches nothing (Claude Code may still match after normalising quotes) or has an empty search text; a notebook, cell or edit mode that cannot be found or understood.

The count is made before the call. After it has run (`PostToolUse`) the file has changed, so nothing is read again and the number is not used.

## Consequences

- The three attacks are stopped and their red-team cases are now controls that must hold. Ordinary small overwrites, `replace_all` in a small file and deleting one cell are still automatic (the ordinary-work test covers them).
- **More prompts for rewrites of long files.** A `Write` over a 1,000-line file now counts 1,000 lines instead of however many lines the new text carries, so two such rewrites in one session reach the cap. Before, a long file rewritten with little text cost little.
- A rewrite is counted as the larger side, so one that replaces every line of a long file counts half of what `git diff --stat` would. The cap is a limit on order of magnitude.
- The ledger records the number only. The file's content is read into memory and dropped.
- The hook reads one file per edit that can destroy something: at most 4 MiB, usually a few kilobytes.
- **Not closed:**
  - The cumulative total still restarts with a new session, because the hook treats a session as a task (RT-04, [P2.18](../TODO.md)).
  - A file changed between the check and the edit, or by a shell command, is not seen. Shell writes (`rm`, `>`, `sed -i`) are `shell.run` and always go to a person.

## Alternatives considered

- **Count the sum of old and new for `Write`.** Consistent with `Edit`, but a normal rewrite of a long document would use the whole cap.
- **Send every overwrite of an existing file to a person.** Safe and simple, but rewriting a file is routine, and the prompt rate already stands in the way of enforcing (P2.10).
- **A real line diff** (`difflib`). Accurate for a rewrite, but it costs time on every large file in the hook's path, for a limit that is about orders of magnitude.
- **Keep the cap as it is and rely on version control.** Uncommitted work is lost, and the cap exists to stop a session changing a lot before anyone looks.
