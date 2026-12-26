"""What a call reaches beyond the paths it plainly names (ADR 0018, task P2.14).

The search tool itself is not run here. That it skips what git ignores, except for files its
``glob`` selects, was checked by hand against the desktop app's tool.
"""

import os
import subprocess
from pathlib import Path

import pytest

from jarvis.adapters.claude_code import reach
from jarvis.adapters.claude_code.config import HookConfig
from jarvis.adapters.claude_code.mapping import build_action, classify_shell, protected_paths
from jarvis.adapters.claude_code.payload import HookInput
from jarvis.core.schemas import Policy, parse_yaml_model
from jarvis.core.schemas.action import SessionState

CONFIG = HookConfig()
EXAMPLE_POLICY = Path(__file__).resolve().parent.parent / "examples" / "claude-code" / "policy.yaml"


def make_project(root: Path, *files: str, ignore: str | None = None) -> Path:
    """A directory with the given files. With ``ignore``, a git repository ignoring those lines."""
    root.mkdir(parents=True, exist_ok=True)
    for name in files:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("EXAMPLE=not-a-real-value\n", encoding="utf-8")
    if ignore is not None:
        (root / ".gitignore").write_text(ignore, encoding="utf-8")
        _git(root, "init", "--quiet", "--template=")
    return root


def _git(repo: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # Reason: git from PATH with a fixed argument list (no shell), in a throwaway directory.
    subprocess.run(  # nosec B603 B607
        ["git", "-C", str(repo), *args], check=True, capture_output=True, timeout=60, env=env
    )


def paths(project: Path, tool: str, cwd: Path | None = None, **tool_input) -> list[str]:
    inp = HookInput(
        hook_event_name="PreToolUse",
        session_id="s1",
        cwd=str(cwd or project),
        tool_name=tool,
        tool_input=tool_input,
    )
    return build_action(inp, CONFIG, str(project), SessionState()).action.paths


def searched(project: Path, **tool_input) -> list[str]:
    return sorted(paths(project, "Grep", pattern=".", **tool_input))


# ---------- content searches ----------


def test_a_search_skips_what_git_ignores(tmp_path):
    project = make_project(
        tmp_path / "p", ".env", "secrets/token.txt", "src/a.py", ignore=".env\nsecrets/\n"
    )
    assert searched(project) == []
    assert searched(project, output_mode="content") == []


def test_a_search_reports_a_secrets_file_git_does_not_ignore(tmp_path):
    project = make_project(tmp_path / "p", "src/server.key", "src/a.py", ignore=".env\n")
    assert searched(project) == ["src/server.key"]  # in every output mode: names leak too


def test_outside_git_nothing_is_skipped(tmp_path):
    project = make_project(tmp_path / "p", ".env", "src/a.py")
    assert searched(project) == [".env"]


@pytest.mark.parametrize("glob", ["*", ".env", "*.env", ".env*", "**/.env", "{.env,*.py}", "**"])
def test_a_glob_that_selects_an_ignored_file_reaches_it(tmp_path, glob):
    project = make_project(tmp_path / "p", ".env", "src/a.py", ignore=".env\n")
    assert searched(project, glob=glob) == [".env"]


@pytest.mark.parametrize("glob", ["*.py", "**/*.ts", "*.{ts,tsx}", "src/**/*.md", "*.py, *.md"])
def test_a_glob_that_cannot_select_it_does_not(tmp_path, glob):
    project = make_project(tmp_path / "p", ".env", "certs/a.pem", ignore=".env\ncerts/\n")
    assert searched(project, glob=glob) == []


def test_an_exclusion_alone_does_not_unlock_ignored_files(tmp_path):
    project = make_project(tmp_path / "p", ".env", "src/a.py", ignore=".env\n")
    assert searched(project, glob="!*.py") == []


def test_naming_a_directory_searches_what_is_in_it(tmp_path):
    project = make_project(
        tmp_path / "p", "secrets/token.txt", "src/a.py", "build/.env", ignore="build/\n"
    )
    assert searched(project, path="secrets") == ["secrets", "secrets/token.txt"]
    assert searched(project, path="build") == ["build", "build/.env"]  # ignored, but named
    assert searched(project, path="src") == ["src"]
    assert searched(project, path=str(project / "src")) == ["src"]


def test_a_named_file_is_not_listed_again(tmp_path):
    project = make_project(tmp_path / "p", ".env")
    assert searched(project, path=".env") == [".env"]


def test_the_search_tools_own_ignore_file_can_undo_gitignore(tmp_path):
    project = make_project(tmp_path / "p", ".env", "src/a.py", ignore=".env\n")
    (project / ".ignore").write_text("build/\n", encoding="utf-8")
    assert searched(project) == []
    (project / ".ignore").write_text("!.env\n", encoding="utf-8")
    assert searched(project) == [".env"]


def test_a_repository_inside_the_project_is_searched(tmp_path):
    project = make_project(tmp_path / "p", "src/a.py", ignore=".env\n")
    make_project(project / "nested", ".env", ignore="x\n")
    assert searched(project) == ["nested/.env"]


def test_without_git_the_tree_is_walked(tmp_path, monkeypatch):
    project = make_project(tmp_path / "p", ".env", ignore=".env\n")
    monkeypatch.setattr(reach, "_git_executable", lambda project_dir: None)
    assert searched(project) == [".env"]


def test_a_tree_too_large_to_list_goes_to_a_person(tmp_path, monkeypatch):
    project = make_project(tmp_path / "p", "a.txt", "b.txt", "c.txt")
    monkeypatch.setattr(reach, "MAX_LISTED", 2)
    assert searched(project) == [reach.UNKNOWN_SCOPE]


def test_only_a_few_files_are_named(tmp_path):
    project = make_project(tmp_path / "p", *[f"k/{n}.key" for n in range(20)])
    assert len(searched(project)) == reach.MAX_REPORTED


def test_git_is_never_taken_from_the_project(tmp_path, monkeypatch):
    project = make_project(tmp_path / "p", "git", "git.exe")
    monkeypatch.setenv("PATH", os.pathsep.join([str(project), ".", ""]))
    assert reach._git_executable(str(project)) is None


def test_a_search_outside_the_project_is_not_listed(tmp_path, monkeypatch):
    project = make_project(tmp_path / "p")
    outside = make_project(tmp_path / "elsewhere", ".env")
    monkeypatch.setattr(reach, "_files_under", lambda *a, **k: pytest.fail("listed"))
    assert paths(project, "Grep", pattern=".", path=str(outside)) == [str(outside)]
    assert paths(project, "Grep", cwd=outside, pattern=".")  # no path: the working directory


# ---------- file searches ----------


@pytest.mark.parametrize("pattern", ["../**/*", "**/../../*", "{..,src}/*", "~/*"])
def test_a_pattern_that_climbs_out_is_a_path_outside(tmp_path, pattern):
    assert paths(make_project(tmp_path / "p"), "Glob", pattern=pattern) == [".."]


def test_an_absolute_pattern_is_judged_by_where_it_points(tmp_path):
    project = make_project(tmp_path / "p", "src/a.py")
    outside = (tmp_path / "elsewhere").as_posix()
    assert os.path.isabs(paths(project, "Glob", pattern=f"{outside}/*.txt")[0])
    assert paths(project, "Glob", pattern=f"{project.as_posix()}/src/*.py") == ["src"]
    assert paths(project, "Glob", pattern="src/**/*.py") == []


# ---------- shell arguments ----------


@pytest.mark.parametrize(
    "command",
    [
        "git show HEAD:.env",
        "git show HEAD:config/.env.local",
        "git show :0:secrets/token",
        "git show HEAD:.ENV",
        "git diff HEAD -- .env",
        "git log -p -- certs/server.pem",
        "git diff --no-index /dev/null notes.txt",
        "git diff --no-index docs src",
        "git diff /etc/hostname docs/a.md",
        "git diff ../other/a docs/a.md",
        "git diff -O../order HEAD",
        "git log --since=1 -- ../x",
        "git diff ~/notes",
        "ls ..",
        "ls /",
        "ls ~",
        "uv run ruff check .env",
        "uv run ruff check secrets/token.txt",
        "uv run ruff format --check --diff .env",
        "uv run pytest .env",
    ],
)
def test_a_command_that_reaches_a_protected_or_outside_file_asks(tmp_path, command):
    project = make_project(tmp_path / "p", "secrets/token.txt")
    assert classify_shell(command, CONFIG, str(project)) == "run"
    assert classify_shell(command, CONFIG) == "run"  # and without a project to resolve against


@pytest.mark.parametrize(
    ("command", "kind"),
    [
        ("git status", "read"),
        ("git diff HEAD~3..main -- docs", "read"),
        ("git log --oneline -n5 origin/main...HEAD", "read"),
        ("git show HEAD:docs/a.md", "read"),
        ("git log secrets", "read"),  # no such directory here: a branch or a word
        ("ls .env", "read"),  # a name, not the content
        ("ls -la", "read"),
        ("uv run pytest -k secrets", "test"),
        ("uv run ruff check src tests", "test"),
    ],
)
def test_ordinary_commands_are_unchanged(tmp_path, command, kind):
    project = make_project(tmp_path / "p", "docs/a.md", "src/a.py", "tests/test_a.py")
    assert classify_shell(command, CONFIG, str(project)) == kind


def test_an_existing_secrets_directory_is_protected_by_name(tmp_path):
    project = make_project(tmp_path / "p", "secrets/token.txt")
    assert classify_shell("git diff HEAD -- secrets", CONFIG, str(project)) == "run"
    assert classify_shell("ls secrets", CONFIG, str(project)) == "read"  # names only


def test_an_absolute_path_inside_the_project_is_still_a_read(tmp_path):
    project = make_project(tmp_path / "p", "docs/a.md", ".env")
    inside = (project / "docs" / "a.md").as_posix()
    assert classify_shell(f"git diff {inside}", CONFIG, str(project)) == "read"
    secret = (project / ".env").as_posix()
    assert classify_shell(f"git diff {secret}", CONFIG, str(project)) == "run"


def test_naming_a_secret_in_a_revision_marks_the_session(tmp_path):
    inp = HookInput(
        hook_event_name="PreToolUse",
        session_id="s1",
        tool_name="Bash",
        tool_input={"command": "git show HEAD:.env"},
    )
    plan = build_action(inp, CONFIG, str(tmp_path), SessionState())
    assert [c.value for c in plan.exposure.data] == ["restricted"]


def test_the_policys_never_paths_are_protected_too():
    example = parse_yaml_model(EXAMPLE_POLICY.read_text(encoding="utf-8"), Policy)
    assert set(protected_paths(CONFIG, example)) == set(CONFIG.sensitive_paths)
    policy = example.model_copy(
        update={
            "never": [
                example.never[0].model_copy(
                    update={
                        "when": example.never[0].when.model_copy(update={"paths": ["ledger/**"]})
                    }
                )
            ]
        }
    )
    assert "ledger/**" in protected_paths(CONFIG, policy)
    assert (
        classify_shell("git diff ledger/a", CONFIG, None, protected_paths(CONFIG, policy)) == "run"
    )


@pytest.mark.parametrize(
    ("command", "cwd"),
    [
        ("git show HEAD:./token.txt", "secrets"),
        ("git diff HEAD -- token.txt", "secrets"),
        ("cd secrets && git show HEAD:./token.txt", "."),
        ("git log -p", ".."),  # run from outside the project
    ],
)
def test_arguments_are_read_from_where_the_command_runs(tmp_path, command, cwd):
    project = make_project(tmp_path / "p", "secrets/token.txt")
    inp = HookInput(
        hook_event_name="PreToolUse",
        session_id="s1",
        cwd=str(project / cwd),
        tool_name="Bash",
        tool_input={"command": command},
    )
    assert build_action(inp, CONFIG, str(project), SessionState()).action.tool_id == "shell.run"


def test_a_repository_around_the_project_does_not_hide_its_files(tmp_path):
    make_project(tmp_path, ignore="p/\n")
    project = make_project(tmp_path / "p", ".env")
    assert searched(project) == [".env"]
