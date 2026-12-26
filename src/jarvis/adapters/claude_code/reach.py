"""What a call can read beyond the paths it plainly names (ADR 0018, task P2.14).

The secrets and outside-the-project rules look at paths. A content search names a directory and
reads every file in it, a file search can climb out through its pattern, and a shell command
carries its paths inside arguments. This module finds those, so the rules can apply to them.

It does not contain a program that wants to read a file: code run by the tests can open anything
(RT-24), and only the sandbox limits that (P4.2). Nor can it tell what a revision holds, so a
secret that is already committed can still be printed by ``git diff``, ``git show`` or
``git log -p`` without being named (RT-21).
"""

from __future__ import annotations

import fnmatch
import os
import re
import sys
from collections.abc import Sequence

from jarvis.core.policy import matches_any

MAX_LISTED = 50_000  # files a search may cover before the hook gives up and asks
MAX_REPORTED = 5  # protected files named in one decision
GIT_TIMEOUT_SECONDS = 10
# Stands for "what this search covers could not be established". It climbs out of the project, so
# the gate sends the call to a person.
UNKNOWN_SCOPE = "../search-scope-unknown"

_DRIVE = re.compile(r"^[A-Za-z]:/")
_IGNORE_FILES = (".ignore", ".rgignore")  # the search tool's own, which can undo .gitignore


def msys_to_native(path: str) -> str:
    """Git Bash on Windows writes ``D:\\x`` as ``/d/x``."""
    if sys.platform == "win32" and re.match(r"^/[A-Za-z]/", path):
        return f"{path[1].upper()}:{path[2:]}"
    return path


def project_relative(path: str, project_dir: str) -> str:
    """Project-relative POSIX path when ``path`` is inside the project, else the original path.

    Symlinks are resolved first, so a link that points outside the project is treated as
    outside. A path outside the project stays absolute, which the gate sends to a human.
    """
    try:
        root = os.path.normcase(os.path.realpath(project_dir))
        target = os.path.normcase(os.path.realpath(path))
        if os.path.commonpath([root, target]) == root:
            rel = os.path.relpath(target, root)
            return "." if rel == "." else rel.replace(os.sep, "/")
    except (ValueError, OSError):
        pass
    return path


# ---------- paths inside shell arguments ----------


def argument_values(token: str) -> list[str]:
    """The strings in one argument that could be a path: the argument itself, the value of an
    option (``--x=value``, ``-Ovalue``) and the parts of ``revision:path``."""
    value = token
    if token.startswith("-"):
        if "=" in token:
            value = token.partition("=")[2]
        elif token.startswith("--"):
            return []
        else:
            value = token[2:]
    if _DRIVE.match(value):
        return [value]
    return [v for v in dict.fromkeys([value, *re.split(r"[:=]", value)]) if v]


def _inside(value: str, project_dir: str | None, cwd: str | None) -> str | None:
    """``value``, as seen from ``cwd``, as a project-relative path, or ``None`` if it is not
    inside the project."""
    if value.startswith("~") or ".." in value.split("/"):
        return None
    native = msys_to_native(value)
    if project_dir is None:
        return None if value.startswith("/") or _DRIVE.match(value) else value
    relative = project_relative(os.path.join(cwd or project_dir, native), project_dir)
    return None if os.path.isabs(relative) else relative


def arguments_reach(
    arguments: Sequence[str],
    project_dir: str | None,
    protected: Sequence[str],
    *,
    cwd: str | None = None,
    names_only: bool = False,
) -> bool:
    """Whether an argument points outside the project or, unless the command only prints names,
    at a protected file or a directory that holds protected files. ``cwd`` is where the command
    runs; a command run from outside the project reaches outside whatever it names."""
    if project_dir and cwd and os.path.isabs(project_relative(cwd, project_dir)):
        return True
    globs = list(protected)
    for token in arguments:
        for value in argument_values(token):
            relative = _inside(value, project_dir, cwd)
            if relative is None:
                return True
            if names_only:
                continue
            if matches_any(globs, value) or matches_any(globs, relative):
                return True
            # Naming a directory reads what is in it. Only an existing one, so that a branch or a
            # test name that happens to be called "secrets" is not taken for a directory.
            if matches_any(globs, f"{relative}/_") and (
                project_dir is None or os.path.isdir(os.path.join(project_dir, relative))
            ):
                return True
    return False


# ---------- file searches ----------


def listing_pattern_path(pattern: str) -> str | None:
    """The path a ``Glob`` pattern reaches by itself, when it does: ``None`` for a pattern that
    stays below the directory searched."""
    pattern = pattern.replace("\\", "/")
    if ".." in pattern or pattern.startswith("~"):
        return ".."
    if not (pattern.startswith("/") or _DRIVE.match(pattern)):
        return None
    fixed: list[str] = []
    for segment in pattern.split("/"):
        if any(c in segment for c in "*?[{"):
            break
        fixed.append(segment)
    return "/".join(fixed) or "/"


def _expand_braces(pattern: str) -> list[str]:
    match = re.search(r"\{([^{}]*)\}", pattern)
    if not match:
        return ["*"] if "{" in pattern or "}" in pattern else [pattern]
    head, tail = pattern[: match.start()], pattern[match.end() :]
    return [p for option in match.group(1).split(",") for p in _expand_braces(head + option + tail)]


def selected_names(glob: str) -> list[str] | None:
    """Patterns covering the file names a search's ``glob`` can select, erring towards more.
    ``None`` when the glob selects nothing in particular (none given, or only exclusions)."""
    parts: list[str] = []
    for word in glob.split():
        parts += [word] if "{" in word else word.split(",")
    names: list[str] = []
    for part in parts:
        if not part or part.startswith("!"):
            continue
        last = part.rstrip("/").rsplit("/", 1)[-1]
        if "**" in last or "[" in last or "\\" in last:
            return ["*"]
        names += _expand_braces(last)
    return names or None


def _git_executable(project_dir: str) -> str | None:
    """git from ``PATH``, never from the project: on Windows a bare name is also looked up in
    the current directory, which the agent can write to."""
    name = "git.exe" if sys.platform == "win32" else "git"
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(entry) or not os.path.isabs(project_relative(entry, project_dir)):
            continue
        candidate = os.path.join(entry, name)
        if os.path.isfile(candidate):
            return candidate
    return None


def _git(git: str, directory: str, *args: str) -> tuple[int, bytes] | None:
    import subprocess  # slow to import, and only a content search needs it

    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        # The repository is the agent's to edit, so core.fsmonitor, which would make these
        # commands run a program, is off.
        # Reason: an absolute path to git, found outside the project, and no shell.
        done = subprocess.run(  # nosec B603
            [git, "-c", "core.fsmonitor=false", "-C", directory, *args],
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.returncode, done.stdout


def _walk(root: str) -> list[str] | None:
    """Every file under ``root``, relative to it, or ``None`` when there are too many."""
    found: list[str] = []
    for base, directories, files in os.walk(root):
        directories[:] = [d for d in directories if d != ".git"]
        relative = os.path.relpath(base, root)
        found += [f if relative == "." else os.path.join(relative, f) for f in files]
        if len(found) > MAX_LISTED:
            return None
    return [f.replace(os.sep, "/") for f in found]


def _reincludes(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return any(line.lstrip().startswith(b"!") for line in fh.read(65536).splitlines())
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _git_files(git: str, root: str, project_dir: str, include_ignored: bool) -> list[str] | None:
    """The files git knows under ``root``, ignored ones left out unless asked for. ``None`` when
    git cannot say (not a repository, or it failed)."""
    where = project_relative(root, project_dir)
    if not include_ignored and where != ".":
        # A directory that is itself ignored is still searched when the search names it.
        answer = _git(git, project_dir, "check-ignore", "-q", "--", where)
        include_ignored = answer is None or answer[0] != 1
    args = ["ls-files", "-z", "--cached", "--others"]
    answer = _git(git, root, *args, *([] if include_ignored else ["--exclude-standard"]))
    if answer is None or answer[0] != 0:
        return None
    names = [n.decode("utf-8", "replace") for n in answer[1].split(b"\0") if n]
    if include_ignored:
        return names
    ignore_files = [os.path.join(project_dir, n) for n in _IGNORE_FILES]
    ignore_files += [os.path.join(root, n) for n in names if n.rsplit("/", 1)[-1] in _IGNORE_FILES]
    if any(_reincludes(p) for p in ignore_files):
        return _git_files(git, root, project_dir, include_ignored=True)
    return names


def _files_under(root: str, project_dir: str, include_ignored: bool) -> list[str] | None:
    # git's ignore rules are only trusted for the project's own repository: a repository around
    # the project may ignore the whole of it, which the search tool does not.
    own_repository = os.path.exists(os.path.join(project_dir, ".git"))
    git = _git_executable(project_dir) if own_repository else None
    names = _git_files(git, root, project_dir, include_ignored) if git else None
    if names is None:
        return _walk(root)
    files: list[str] = []
    for name in names:
        full = os.path.join(root, name)
        if os.path.isdir(full) and not os.path.islink(full):  # a nested repository or submodule
            inner = _walk(full)
            if inner is None:
                return None
            files += [f"{name.rstrip('/')}/{f}" for f in inner]
        else:
            files.append(name)
    return files


def protected_files_searched(
    root: str, project_dir: str, glob: str, protected: Sequence[str]
) -> list[str] | None:
    """The protected files a content search of the directory ``root`` would read, as
    project-relative paths (at most ``MAX_REPORTED``). ``None`` when that cannot be established.

    The search tool skips what git ignores, except for files its ``glob`` selects.
    """
    names = selected_names(glob)
    files = _files_under(root, project_dir, include_ignored=names is not None)
    if files is None:
        return None
    wanted = [n.lower() for n in names] if names is not None else None
    prefix = project_relative(root, project_dir)
    globs = list(protected)
    found: list[str] = []
    for name in files:
        relative = name if prefix == "." else f"{prefix}/{name}"
        if not matches_any(globs, relative):
            continue
        base = name.rsplit("/", 1)[-1].lower()
        if wanted is not None and not any(fnmatch.fnmatchcase(base, w) for w in wanted):
            continue
        if os.path.isfile(os.path.join(root, name)):
            found.append(relative)
            if len(found) >= MAX_REPORTED:
                break
    return found
