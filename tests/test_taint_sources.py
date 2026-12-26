"""Untrusted content that arrives through a command-line client or a third-party directory
(ADR 0020, task P2.16)."""

import pytest

from jarvis.adapters.claude_code import HookConfig
from jarvis.adapters.claude_code.mapping import exposure_for, taint_targets
from jarvis.adapters.claude_code.taint_sources import command_names, read_targets, runs_any
from jarvis.core.schemas import TrustLabel

CFG = HookConfig()


# ---------- which programs a command line runs ----------


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("gh issue view 42", ["gh"]),
        ("GH.EXE issue view 42", ["gh"]),
        (r"C:\tools\gh.exe issue list", ["gh"]),
        (r'& "C:\Program Files\GitHub CLI\gh.exe" issue list', ["gh"]),
        ('"C:/Program Files/GitHub CLI/gh.exe" pr view 7', ["gh"]),
        ("/usr/bin/gh api repos/x/y/issues", ["gh"]),
        ("uv run gh pr view 7", ["gh"]),
        ("uv run --no-sync gh pr view 7", ["gh"]),
        ("env GH_TOKEN=x gh issue view 1", ["gh"]),
        ("GH_PAGER= gh issue list", ["gh"]),
        ("sudo -n gh issue list", ["gh"]),
        ("cd docs && gh issue view 3", ["cd", "gh"]),
        ("git status; gh pr checks", ["git", "gh"]),
        ("git log | gh api -", ["git", "gh"]),
        ("echo done\ngh issue view 9", ["echo", "gh"]),
        ("(gh issue view 1)", ["gh"]),
        ("$(gh issue view 1)", ["gh"]),
        ("& gh issue view 1", ["gh"]),
        ('bash -c "gh issue view 1"', ["bash", "gh"]),
        ('powershell -NoProfile -Command "gh pr view 2 --comments"', ["powershell", "gh"]),
        ("", []),
        ("   ", []),
    ],
)
def test_the_program_each_command_runs(command, expected):
    assert command_names(command) == expected


def test_a_name_inside_an_argument_is_not_a_program():
    assert command_names("git commit -m 'fix gh issue view'") == ["git"]
    assert command_names("grep gh README.md") == ["grep"]
    assert not runs_any("git log --grep=gh", ["gh"])


def test_unbalanced_quotes_still_find_the_program():
    assert "gh" in command_names("gh issue view 'unterminated")


def test_the_list_of_programs_is_the_caller_s():
    assert runs_any("glab mr view 3", CFG.untrusted_commands)
    assert not runs_any("glab mr view 3", ["gh"])
    assert runs_any("GH issue view 3", ["gh"])
    assert not runs_any("gh issue view 3", [])


# ---------- what a search or a read looks at ----------


def test_a_directory_stands_for_what_is_under_it():
    got = read_targets("Grep", {"pattern": "x"}, ["node_modules"])
    assert "node_modules/_" in got
    assert "node_modules" in got


def test_a_search_with_no_path_looks_at_where_it_runs():
    got = read_targets("Grep", {"pattern": "x"}, [], "vendor/lib")
    assert got == ["vendor/lib/_"]


@pytest.mark.parametrize("root", ["/elsewhere", "C:/elsewhere", "C:\\elsewhere", "..", "../x"])
def test_a_root_outside_the_project_adds_nothing(root):
    assert read_targets("Grep", {"pattern": "x"}, [], root) == []


def test_the_patterns_that_choose_files_are_looked_at():
    assert "vendor/**/*.md" in read_targets("Glob", {"pattern": "vendor/**/*.md"}, [])
    assert "**/node_modules/**" in read_targets("Grep", {"glob": "**/node_modules/**"}, [])
    assert read_targets("Read", {"pattern": "ignored"}, []) == []


def exposure(tool, tool_input, cwd=None, tool_id="fs.read", cfg=CFG, project="/proj"):
    from jarvis.adapters.claude_code.mapping import paths_for

    paths = paths_for(tool, tool_input, project)
    targets = taint_targets(tool, tool_input, paths, cwd or project, project)
    return exposure_for(tool, tool_id, tool_input, paths, cfg, targets).trust


@pytest.mark.parametrize(
    ("tool", "tool_input"),
    [
        ("Grep", {"pattern": "x", "path": "/proj/node_modules"}),
        ("Grep", {"pattern": "x", "path": "/proj/a/node_modules"}),
        ("Grep", {"pattern": "x", "path": "/proj/vendor/lib"}),
        ("Grep", {"pattern": "x", "glob": "**/node_modules/**/*.md"}),
        ("Glob", {"pattern": "node_modules/**/*.md"}),
        ("Glob", {"pattern": "**/vendor/**"}),
        ("Glob", {"pattern": "*.md", "path": "/proj/third_party"}),
        ("Read", {"file_path": "/proj/node_modules/pkg/readme.md"}),
    ],
)
def test_searching_a_third_party_directory_is_untrusted(tool, tool_input):
    assert exposure(tool, tool_input) == [TrustLabel.UNTRUSTED]


def test_a_search_run_from_inside_a_third_party_directory_is_untrusted():
    got = exposure("Grep", {"pattern": "x"}, cwd="/proj/node_modules/pkg")
    assert got == [TrustLabel.UNTRUSTED]


@pytest.mark.parametrize(
    ("tool", "tool_input"),
    [
        ("Grep", {"pattern": "x", "path": "/proj/src"}),
        ("Grep", {"pattern": "x"}),
        ("Grep", {"pattern": "x", "glob": "*.py"}),
        ("Glob", {"pattern": "src/**/*.py"}),
        ("Glob", {"pattern": "*.md", "path": "/proj/docs"}),
        ("Read", {"file_path": "/proj/src/vendor_notes.py"}),
        ("Grep", {"pattern": "x", "path": "/proj/src/vendors"}),
    ],
)
def test_searching_the_projects_own_code_is_internal(tool, tool_input):
    assert exposure(tool, tool_input) == [TrustLabel.INTERNAL]


def test_the_untrusted_patterns_are_the_callers():
    cfg = HookConfig(untrusted_paths=["**/generated/**"])
    assert exposure("Grep", {"pattern": "x", "path": "/proj/node_modules"}, cfg=cfg) == [
        TrustLabel.INTERNAL
    ]
    assert exposure("Grep", {"pattern": "x", "path": "/proj/generated"}, cfg=cfg) == [
        TrustLabel.UNTRUSTED
    ]


# ---------- shell commands ----------


def shell(command, cwd=None, cfg=CFG):
    return exposure("Bash", {"command": command}, cwd, "shell.run", cfg)


@pytest.mark.parametrize(
    "command",
    [
        "gh issue view 42",
        "uv run gh pr view 7 --comments",
        "git status && gh pr checks 7",
        "glab mr view 3",
        "cat node_modules/pkg/readme.md",
        "git show HEAD:vendor/lib/readme.md",
        "ls third_party",
    ],
)
def test_commands_that_bring_content_in_are_untrusted(command):
    assert shell(command) == [TrustLabel.UNTRUSTED]


def test_a_command_run_from_inside_a_third_party_directory_is_untrusted():
    assert shell("cat readme.md", cwd="/proj/vendor/lib") == [TrustLabel.UNTRUSTED]
    assert shell("cd vendor/lib && cat readme.md") == [TrustLabel.UNTRUSTED]


@pytest.mark.parametrize(
    "command",
    ["git status", "uv run pytest -q", "git commit -m 'mention gh issue view'", "cat src/a.py"],
)
def test_ordinary_commands_stay_internal(command):
    assert shell(command) == [TrustLabel.INTERNAL]


def test_the_programs_are_configurable():
    assert shell("gh issue view 1", cfg=HookConfig(untrusted_commands=[])) == [TrustLabel.INTERNAL]
    custom = HookConfig(untrusted_commands=["tickets"])
    assert shell("tickets show 4", cfg=custom) == [TrustLabel.UNTRUSTED]


def test_the_default_list_names_the_common_ticket_clients():
    assert {"gh", "glab"} <= set(CFG.untrusted_commands)
