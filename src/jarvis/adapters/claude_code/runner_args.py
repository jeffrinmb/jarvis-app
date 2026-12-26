"""Which arguments an auto-approved test or lint command may carry (ADR 0017, task P2.13).

A prefix such as ``uv run pytest`` says which program runs, not what it will do: options of pytest
and ruff write reports, truncate logs, empty directories, rewrite source and read more arguments
from a file. So after a configured test prefix only what is listed here is accepted. Anything else
makes the command a general shell call, which a person decides.

An option belongs here only if, on its own, it neither writes outside the tools' own caches nor
loads code or configuration named on the command line. A runner that is not listed accepts no
argument at all.

This closes the argument route only. What the tests and the tools' configuration files do once the
command runs is not limited here (RT-24; the sandbox, P4.2).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# A relative file, directory or node id inside the project. The first character rules out an
# option, an argument file (``@``), a home directory and an absolute path.
_PATH = re.compile(r"(?![A-Za-z]:)[A-Za-z0-9_.][A-Za-z0-9_./:+^-]*")
_NUMBER = re.compile(r"[0-9]{1,6}")
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.]*")
# Rule codes. Every comma-separated part is a plain code, so a shell that split the list apart
# could not turn a part into an option.
_CODES = re.compile(r"[A-Z]{1,6}[0-9]{0,4}(,[A-Z]{1,6}[0-9]{0,4})*")


def is_project_path(token: str) -> bool:
    return bool(_PATH.fullmatch(token)) and ".." not in re.split(r"/|::", token)


@dataclass(frozen=True)
class RunnerArguments:
    switches: frozenset[str]  # options that take no value
    # option -> what its value must look like. ``None`` means "a project path".
    options: dict[str, re.Pattern[str] | None] = field(default_factory=dict)
    cluster: re.Pattern[str] | None = None  # bundled short switches, such as ``-xq``

    def accept(self, tokens: list[str]) -> bool:
        """Whether every token is a listed switch, a listed option with a well-formed value, or
        a project path."""
        remaining = iter(tokens)
        for token in remaining:
            if not token.startswith("-"):
                if not is_project_path(token):
                    return False
                continue
            if token in self.switches or (self.cluster and self.cluster.fullmatch(token)):
                continue
            name, joined, value = token.partition("=")
            if name not in self.options or (joined and not name.startswith("--")):
                return False
            if not joined:
                value = next(remaining, "")
            wanted = self.options[name]
            if not (wanted.fullmatch(value) if wanted else is_project_path(value)):
                return False
        return True


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


def _one_of(choices: str) -> re.Pattern[str]:
    return re.compile("|".join(re.escape(c) for c in choices.split()))


_QUIETNESS = "-q --quiet -v --verbose -s --silent"
_PYTHON = re.compile(r"py3[0-9]{1,2}")

PYTEST = RunnerArguments(
    switches=_words(
        "--quiet --verbose --exitfirst --showlocals --last-failed --lf --failed-first --ff "
        "--new-first --nf --stepwise --sw --collect-only --co --no-header --no-summary "
        "--strict-markers --strict-config --disable-warnings"
    ),
    cluster=re.compile(r"-(?:[qvxsl]+|r[fEsxXpPaAwN]+)"),
    options={
        "-k": _NAME,
        "-m": _NAME,
        "--maxfail": _NUMBER,
        "--durations": _NUMBER,
        "--tb": _one_of("auto long short line native no"),
        "--color": _one_of("yes no auto"),
        "--capture": _one_of("fd sys no tee-sys"),
        "--deselect": None,
        "--ignore": None,
    },
)

RUFF_CHECK = RunnerArguments(
    switches=_words(
        f"{_QUIETNESS} --no-fix --diff --statistics --show-fixes --no-cache --exit-zero "
        "--preview --no-preview --show-files --show-settings"
    ),
    options={
        "--output-format": _one_of(
            "full concise grouped json json-lines junit github gitlab azure pylint rdjson sarif"
        ),
        "--select": _CODES,
        "--extend-select": _CODES,
        "--ignore": _CODES,
        "--target-version": _PYTHON,
        "--line-length": _NUMBER,
    },
)

RUFF_FORMAT_CHECK = RunnerArguments(
    switches=_words(f"{_QUIETNESS} --diff --no-cache --preview --no-preview"),
    options={"--target-version": _PYTHON, "--line-length": _NUMBER},
)

# Runner, recognised by the words a configured prefix starts with. ``ruff format`` is listed only
# with ``--check``: without it the command rewrites files.
RUNNERS: tuple[tuple[tuple[str, ...], RunnerArguments], ...] = (
    (("uv", "run", "pytest"), PYTEST),
    (("uv", "run", "python", "-m", "pytest"), PYTEST),
    (("python", "-m", "pytest"), PYTEST),
    (("pytest",), PYTEST),
    (("uv", "run", "ruff", "check"), RUFF_CHECK),
    (("ruff", "check"), RUFF_CHECK),
    (("uv", "run", "ruff", "format", "--check"), RUFF_FORMAT_CHECK),
    (("ruff", "format", "--check"), RUFF_FORMAT_CHECK),
)


def arguments_allowed(prefix: list[str], rest: list[str]) -> bool:
    """Whether ``rest`` may follow the configured test prefix ``prefix``. The prefix itself is
    configuration and is trusted as written."""
    if not rest:
        return True
    for head, arguments in RUNNERS:
        if tuple(prefix[: len(head)]) == head:
            return arguments.accept(rest)
    return False  # an unknown runner: nothing is known about what its arguments do
