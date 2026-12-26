"""Files a git command would print that its arguments do not name (ADR 0021, task P2.17).

``git show HEAD``, ``git diff`` and ``git log -p`` print what a revision holds. A secret that was
committed once is still in there, however long ago and whatever the working tree says now, and
none of those commands names it. So before such a command is treated as a read, the hook asks git
which files the same command would cover (``--name-only``, with renames and copies turned off so
that the old name of a renamed file is listed as well), and a protected file in that list makes
the command a general shell call.

Nothing here runs a program the repository names: the listing turns external diff drivers and text
conversion off, ``core.fsmonitor`` is off, git comes from ``PATH`` and never from the project, and
the environment has no ``GIT_*`` variables. Anything that cannot be told is treated as reaching a
protected file: git missing or failing, too much output, a timeout, a bare blob hash.

It does not cover what a command could print other than a diff (``git cat-file``, ``git grep`` and
``git blame`` are not read commands), nor what a revision named by a ``rev:path`` argument holds,
which the path check of ``reach`` already looks at.
"""

from __future__ import annotations

import os
import re
import threading
from collections.abc import Sequence

from jarvis.core.policy import matches_any, normalize_path

from .reach import _git, _git_executable

SUBCOMMANDS = frozenset({"show", "diff", "log"})
MAX_LISTING_BYTES = 4 * 1024 * 1024
LISTING_TIMEOUT_SECONDS = 10

_REV_PATH = re.compile(r"^[^:\s-][^:]*:[^:].*$")  # HEAD:docs/a.md: a path the path check sees
# A short option that may carry a patch (-p, -u, -L, and the others when bundled), and the long
# ones. Detection errs towards running the check: a false match only costs a listing.
_PATCH_SHORT = re.compile(r"^-[^-].*[puLc]|^-[puLc]")
_PATCH_LONG = (
    "--patch",
    "--unified",
    "--cc",
    "--dd",
    "--word-diff",
    "--color-words",
    "--diff-merges",
    "--full-diff",
    "--remerge-diff",
)


def prints_patches(arguments: Sequence[str]) -> bool:
    for word in arguments:
        if word == "--":
            break
        if word.startswith(_PATCH_LONG) or _PATCH_SHORT.match(word):
            return True
    return False


def _listing(git: str, directory: str, args: list[str]) -> tuple[int, bytes, bool] | None:
    """Run git and keep at most ``MAX_LISTING_BYTES`` of what it prints. The third item says the
    output was cut off, and ``None`` that git could not be run or took too long."""
    import subprocess  # slow to import, and only a history command needs it

    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        # Reason: an absolute path to git, found outside the project, and no shell.
        process = subprocess.Popen(  # nosec B603
            [git, "--no-pager", "-c", "core.fsmonitor=false", "-C", directory, *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            env=env,
        )
    except OSError:
        return None
    stream = process.stdout
    if stream is None:
        process.kill()
        return None
    kept: list[bytes] = []
    cut = [False]

    def read() -> None:
        size = 0
        while chunk := stream.read(65536):
            size += len(chunk)
            if size > MAX_LISTING_BYTES:
                cut[0] = True
                process.kill()
                return
            kept.append(chunk)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    reader.join(LISTING_TIMEOUT_SECONDS)
    if reader.is_alive():
        process.kill()
        process.wait()
        return None
    process.wait()
    return process.returncode, b"".join(kept), cut[0]


def history_reaches(
    subcommand: str,
    arguments: Sequence[str],
    project_dir: str,
    directory: str,
    protected: Sequence[str],
) -> bool:
    """True when ``git <subcommand> <arguments>``, run in ``directory``, could print a protected
    file, or when that cannot be established."""
    if subcommand not in SUBCOMMANDS or not protected:
        return False
    if subcommand == "log" and not prints_patches(arguments):
        return False  # a log of messages prints no file content
    git = _git_executable(project_dir)
    if git is None:
        return True
    inside = _git(git, directory, "rev-parse", "--git-dir")
    if inside is None:
        return True
    if inside[0] != 0:
        return False  # not a repository: the command fails and prints nothing

    separator = list(arguments).index("--") if "--" in arguments else len(arguments)
    head, tail = list(arguments[:separator]), list(arguments[separator:])
    named = [t for t in head if _REV_PATH.match(t)]
    head = [t for t in head if t not in named]
    if named and not any(not t.startswith("-") for t in head) and subcommand != "log":
        return False  # only blobs named with their path, which the path check has looked at
    if subcommand != "log":
        for revision in head:
            if revision.startswith("-"):
                continue
            kind = _git(git, directory, "cat-file", "-t", revision)
            if kind is None:
                return True
            if kind[0] == 0 and kind[1].strip() == b"blob":
                return True  # a bare blob hash: nothing says which file it holds

    listing = ["--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "--name-only", "-z"]
    if subcommand != "diff":
        listing.append("--format=")
    answer = _listing(git, directory, [subcommand, *head, *listing, *tail])
    if answer is None or answer[0] != 0 or answer[2]:
        return True
    names = (n.decode("utf-8", "replace") for n in re.split(rb"[\0\n]", answer[1]) if n)
    return any(matches_any(list(protected), normalize_path(name)[0]) for name in names)
