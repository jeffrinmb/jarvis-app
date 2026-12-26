"""Arguments of auto-approved test and lint commands (ADR 0017, task P2.13).

Two things are checked: which commands the classifier still treats as read or test, and, with the
real pytest and ruff, that every listed option exists and changes no file but the tools' caches.
"""

import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

from jarvis.adapters.claude_code.config import HookConfig
from jarvis.adapters.claude_code.mapping import classify_shell
from jarvis.adapters.claude_code.runner_args import PYTEST, RUFF_CHECK, RUFF_FORMAT_CHECK

CONFIG = HookConfig()


@pytest.mark.parametrize(
    "command",
    [
        "uv run pytest",
        "uv run pytest -q",
        "uv run pytest -xvs tests/test_a.py::test_one",
        "uv run pytest -ra -k parser -m slow",
        "uv run pytest --maxfail=1 --tb short --durations 5",
        "uv run pytest --deselect tests/test_a.py::test_one --ignore=tests/slow",
        "uv run pytest 'tests/test_a.py'",
        'uv run pytest "tests/test_a.py" -q',
        "uv run ruff check .",
        "uv run ruff check src tests --output-format=github --select E,F401",
        "uv run ruff check --diff --no-fix",
        "uv run ruff format --check --diff src",
    ],
)
def test_listed_arguments_stay_a_test_run(command):
    assert classify_shell(command, CONFIG) == "test"


@pytest.mark.parametrize(
    "command",
    [
        # options that write, delete or rewrite
        "uv run pytest --junitxml=report.xml",
        "uv run pytest --junit-xml report.xml",
        "uv run pytest --log-file=run.log",
        "uv run pytest --basetemp=src",
        "uv run pytest --cache-clear",
        "uv run ruff check -o report.txt",
        "uv run ruff check -oreport.txt",
        "uv run ruff check --output-file report.txt",
        "uv run ruff check --fix",
        "uv run ruff check --fix-only",
        "uv run ruff check --unsafe-fixes",
        "uv run ruff check --add-noqa",
        "uv run ruff check --cache-dir elsewhere",
        "uv run ruff check --watch",
        # options that load code or configuration
        "uv run pytest -p some_plugin",
        "uv run pytest -c other.ini",
        "uv run pytest -o addopts=-q",
        "uv run pytest --rootdir elsewhere",
        "uv run ruff check --config other.toml",
        # arguments from a file
        "uv run pytest @args.txt",
        "uv run ruff check @args.txt",
        "uv run ruff format --check @args.txt",
        # paths that leave the project
        "uv run pytest ../elsewhere",
        "uv run pytest tests/../../elsewhere",
        "uv run pytest /srv/other",
        "uv run pytest C:/other",
        "uv run pytest ~/other",
        "uv run pytest --ignore ../elsewhere",
        # not a listed form
        "uv run pytest --maxfail",
        "uv run pytest --maxfail=many",
        "uv run pytest --tb=--basetemp",
        "uv run pytest -k --basetemp=src",
        "uv run pytest -k=name",
        "uv run pytest -xp",
        "uv run pytest --quie",
        "uv run ruff check --select=--fix",
        "uv run ruff check --select E,--fix",
        "uv run ruff format --check --no-fix --fix",
    ],
)
def test_anything_else_is_a_general_shell_command(command):
    assert classify_shell(command, CONFIG) == "run"


@pytest.mark.parametrize(
    "command",
    [
        # PowerShell ends a word that starts with a quoted string at the closing quote
        "uv run pytest 'tests'--basetemp src",
        'uv run pytest "tests"--basetemp src',
        "git diff 'HEAD'--output=notes.txt",
        'git log "main"--output=notes.txt',
        # and the other ways of quoting only a part of a word
        "git diff HEAD'x'",
        "uv run pytest --tb='short'",
        "git diff 'a''b'",
    ],
)
def test_a_partly_quoted_word_is_never_read_or_test(command):
    assert classify_shell(command, CONFIG) == "run"


@pytest.mark.parametrize(
    "command",
    ["git diff 'HEAD'", 'git log "main" -- docs', "git status", "ls 'docs'  \"src\""],
)
def test_wholly_quoted_words_still_read(command):
    assert classify_shell(command, CONFIG) == "read"


def test_a_runner_nothing_is_known_about_accepts_no_arguments():
    config = HookConfig(shell_test_prefixes=[["npm", "test"]])
    assert classify_shell("npm test", config) == "test"
    assert classify_shell("npm test docs", config) == "run"
    assert classify_shell("npm test --verbose", config) == "run"


def test_a_longer_configured_prefix_keeps_its_runner_rules():
    config = HookConfig(shell_test_prefixes=[["uv", "run", "pytest", "tests/unit"]])
    assert classify_shell("uv run pytest tests/unit -q", config) == "test"
    assert classify_shell("uv run pytest tests/unit --basetemp=src", config) == "run"


# ---------- the lists against the real tools ----------

_CACHES = {"__pycache__", ".pytest_cache", ".ruff_cache"}


def _project(root: Path) -> Path:
    files = {
        "pytest.ini": "[pytest]\nmarkers =\n    slow: slow\n",
        "ruff.toml": "",
        "src/module.py": "import os\nimport sys\nx  =  1\n",  # lint and format findings
        "tests/test_a.py": "def test_one():\n    pass\n\n\ndef test_two():\n    assert 0\n",
        "tests/test_b.py": "def test_three():\n    pass\n",
    }
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _snapshot(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): (
            hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "directory"
        )
        for path in root.rglob("*")
        if not _CACHES & set(path.relative_to(root).parts)
    }


def _run(project: Path, *command: str) -> int:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "RUFF_"))}
    # Reason: this interpreter with a fixed argument list (no shell), in a throwaway directory.
    done = subprocess.run(  # nosec B603
        [sys.executable, "-m", *command],
        cwd=project,
        env=env,
        capture_output=True,
        timeout=120,
        check=False,
    )
    return done.returncode


def _assert_harmless(tmp_path: Path, runs: list[list[str]], usage_error: set[int]) -> None:
    project = _project(tmp_path / "project")
    before = _snapshot(project)
    for command in runs:
        assert _run(project, *command) not in usage_error, f"{command}: the tool rejected it"
        assert _snapshot(project) == before, f"{command} changed the project"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["project"]


def test_listed_pytest_arguments_exist_and_write_nothing_but_caches(tmp_path):
    collect = {"--collect-only", "--co"}
    switches = sorted(PYTEST.switches - collect)
    values = [
        ["-k", "one"],
        ["-m", "slow"],
        ["--maxfail=1"],
        ["--durations", "3"],
        ["--tb=short"],
        ["--color", "no"],
        ["--capture=sys"],
        ["--deselect", "tests/test_a.py::test_two"],
        ["--ignore=tests/test_b.py"],
    ]
    assert {v[0].partition("=")[0] for v in values} == set(PYTEST.options)
    runs = [switches, ["-xvsl", "-ra"], ["-qq", "-rfE"], *values]
    runs += [[switch] for switch in sorted(collect)]
    for run in runs:
        assert PYTEST.accept(run), run
    # 3: internal error, 4: usage error
    _assert_harmless(tmp_path, [["pytest", *run] for run in runs], {3, 4})


@pytest.mark.parametrize(
    ("command", "arguments"),
    [(["ruff", "check"], RUFF_CHECK), (["ruff", "format", "--check"], RUFF_FORMAT_CHECK)],
    ids=["check", "format-check"],
)
def test_listed_ruff_arguments_exist_and_write_nothing_but_caches(tmp_path, command, arguments):
    samples = {
        "--select": ["E,F401"],
        "--extend-select": ["I"],
        "--ignore": ["E501"],
        "--target-version": ["py312"],
        "--line-length": ["100"],
        "--output-format": (
            "full concise grouped json json-lines junit github gitlab azure pylint rdjson sarif"
        ).split(),
    }
    # each switch alone: some of them end the run before the others would take effect
    runs = [[switch] for switch in sorted(arguments.switches)]
    runs += [[option, value] for option in arguments.options for value in samples[option]]
    for run in runs:
        assert arguments.accept(run), run
    _assert_harmless(tmp_path, [[*command, *run, "."] for run in runs], {2})
