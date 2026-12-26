"""Where untrusted content comes from that the tool name alone does not show (ADR 0020, P2.16).

A fetch tool brings untrusted content in by being a fetch tool. Two other routes did not count:

* a **command-line client** run from a shell (``gh issue view``, ``glab mr view``): the output is
  a ticket or a pull request written by someone else, and the command has no URL in it;
* a **search or read of a third-party directory**: ``Grep`` with ``path: node_modules`` named the
  directory, but the untrusted path patterns (``**/node_modules/**``) match the files under it,
  not the directory itself.

This module finds both. It decides nothing about what is allowed: it says what a call brings in,
and the gate's taint rule does the rest.
"""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Sequence
from typing import Any

MAX_PARTS = 40
_SEPARATORS = re.compile(r"&&|\|\||[;|&\n\r]")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_WRAPPERS = {"env", "command", "time", "nohup", "sudo", "exec", "call", "start"}
_SHELLS = {"bash", "sh", "zsh", "dash", "pwsh", "powershell", "cmd"}
_EXTENSIONS = (".exe", ".cmd", ".bat", ".com")


def _program(token: str) -> str:
    name = re.split(r"[\\/]", token.strip("$(`{\"'"))[-1].lower()
    for extension in _EXTENSIONS:
        if name.endswith(extension):
            return name[: -len(extension)]
    return name


def _words(part: str) -> list[str]:
    # Not POSIX rules: a backslash in a Windows path must survive. Quotes stay on the words and
    # are stripped where a name is read.
    try:
        return shlex.split(part, posix=False)
    except ValueError:
        return part.split()


def command_names(command: str, _depth: int = 0) -> list[str]:
    """The program each command in a shell line runs: lower case, without its directory or
    ``.exe``, looking through ``env``, ``sudo``, ``uv run`` and the like, and into the text a
    ``bash -c`` or ``powershell -Command`` runs. Quotes are not tracked when splitting, so a
    separator inside a quoted message can add a name that is not a command: this errs towards
    finding a program, which is the safe side for a list of programs that bring content in."""
    names: list[str] = []
    for part in _SEPARATORS.split(command)[:MAX_PARTS]:
        words = _words(part)
        i = 0
        while i < len(words):
            word = words[i]
            if _ASSIGNMENT.match(word) or word in {"(", "{", "!"}:
                i += 1
            elif _program(word) in _WRAPPERS or word.startswith("-"):
                i += 1
            elif _program(word) == "uv" and words[i + 1 : i + 2] == ["run"]:
                i += 2
            else:
                break
        if i >= len(words):
            continue
        name = _program(words[i])
        if name:
            names.append(name)
        if name in _SHELLS and _depth < 2:
            for inner in words[i + 1 :]:
                inner = inner.strip("\"'")
                if " " in inner:
                    names += command_names(inner, _depth + 1)
    return names


def runs_any(command: str, programs: Sequence[str]) -> bool:
    wanted = {p.lower() for p in programs}
    return any(name in wanted for name in command_names(command))


def _outside(path: str) -> bool:
    """A path that is not inside the project: absolute on this system or on the other one (a
    ``/x`` path has no drive on Windows), or climbing out."""
    normal = path.replace("\\", "/")
    return (
        os.path.isabs(path)
        or normal.startswith("/")
        or bool(re.match(r"^[A-Za-z]:", normal))
        or normal == ".."
        or normal.startswith("../")
    )


def _child(directory: str) -> str:
    """A directory stands for what is under it: patterns such as ``**/vendor/**`` match the files
    in ``vendor``, not ``vendor`` itself."""
    return directory.rstrip("/") + "/_"


def read_targets(
    claude_tool: str,
    tool_input: dict[str, Any],
    paths: Sequence[str],
    search_root: str | None = None,
) -> list[str]:
    """Path-like strings a read, search or file listing looks at, for matching against the
    untrusted path patterns: the paths it names, the directory it searches, and the patterns it
    uses to choose files. ``search_root`` is the project-relative directory a search runs in."""
    found: list[str] = []
    for path in paths:
        found += [path, _child(path)]
    if search_root is not None and not _outside(search_root):
        found.append(_child(search_root))
    if claude_tool == "Glob":
        found.append(str(tool_input.get("pattern") or ""))
    if claude_tool == "Grep":
        found.append(str(tool_input.get("glob") or ""))
    return [f for f in found if f]
