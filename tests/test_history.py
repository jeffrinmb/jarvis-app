"""Git commands that print what a revision holds do not name the secrets in it (ADR 0021, P2.17)."""

import shutil
import subprocess

import pytest

from jarvis.adapters.claude_code import HookConfig, history
from jarvis.adapters.claude_code.history import history_reaches, prints_patches
from jarvis.adapters.claude_code.mapping import classify_command

CFG = HookConfig()
PROTECTED = CFG.sensitive_paths

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is needed")


def git(repo, *args):
    done = subprocess.run(
        [
            "git",
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
            "-C",
            str(repo),
            *args,
        ],
        capture_output=True,
        check=True,
        text=True,
    )
    return done.stdout.strip()


@pytest.fixture
def repo(tmp_path):
    """HEAD~3 adds .env and a.md, HEAD~2 removes .env, HEAD~1 renames it with a change under
    another name... see the commits below; the working tree holds no secret."""
    root = tmp_path / "proj"
    root.mkdir()
    git(root, "init", "-q", "--initial-branch=main")
    (root / "docs").mkdir()
    (root / "docs" / "a.md").write_text("one\n", encoding="utf-8")
    (root / "src").mkdir()
    (root / "src" / "x.py").write_text("x = 1\n", encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-qm", "plain")  # HEAD~4
    (root / ".env").write_text("KEY=value\nOTHER=value2\n", encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-qm", "secret")  # HEAD~3
    (root / ".env").unlink()
    git(root, "add", "-A")
    git(root, "commit", "-qm", "remove the secret")  # HEAD~2
    (root / "docs" / "a.md").write_text("one\ntwo\n", encoding="utf-8")
    git(root, "commit", "-qam", "docs")  # HEAD~1
    (root / "src" / "x.py").write_text("x = 2\n", encoding="utf-8")
    git(root, "commit", "-qam", "code")  # HEAD
    return root


def kind(repo, command, **more):
    return classify_command(command, CFG, str(repo), PROTECTED, **more)


@pytest.mark.parametrize(
    "command",
    [
        "git show HEAD~3",
        "git show HEAD~3 --stat",
        "git show --stat HEAD~3",
        "git show -s HEAD~3",
        "git show main~3",
        "git diff HEAD~4 HEAD~3",
        "git diff HEAD~4..HEAD~3",
        "git diff HEAD~4...HEAD~3",
        "git diff HEAD~3 HEAD~2 --stat",
        "git log -p",
        "git log -p -3",
        "git log --patch --stat",
        "git log -u",
        "git log --all -p",
        "git log -p --format=short",
        "git log -pn10",
        "git show :/secret",
    ],
)
def test_a_command_whose_revisions_hold_a_secret_asks(repo, command):
    assert kind(repo, command) == "run"


@pytest.mark.parametrize(
    "command",
    [
        "git show",
        "git show HEAD",
        "git show HEAD~1",
        "git show --stat HEAD",
        "git show HEAD:docs/a.md",
        "git show HEAD~2:docs/a.md",
        "git diff",
        "git diff HEAD~1",
        "git diff HEAD~1 HEAD",
        "git diff HEAD~1 HEAD -- docs",
        "git diff HEAD~4 HEAD",  # the secret came and went: the net change holds none
        "git diff --stat HEAD~2 HEAD",
        "git diff HEAD~1 -- src/x.py",
        "git log",
        "git log --oneline",
        "git log -5 --oneline",
        "git log --stat",
        "git log -p -- docs",
        "git log -p -- src",
        "git log -p HEAD~2..HEAD",
        "git log -p -1",
        "git status",
    ],
)
def test_a_command_whose_revisions_hold_none_is_a_read(repo, command):
    assert kind(repo, command) == "read"


def test_a_path_limit_that_leaves_out_the_secret_is_enough(repo):
    assert kind(repo, "git log -p -- docs src") == "read"
    assert kind(repo, "git show HEAD~3 -- docs") == "read"


def test_a_path_limit_that_names_the_secret_is_the_path_checks_to_decide(repo):
    assert kind(repo, "git show HEAD~3 -- .env") == "run"
    assert kind(repo, "git log -p -- .env") == "run"


def test_a_bare_blob_hash_asks(repo):
    blob = git(repo, "rev-parse", "HEAD~3:.env")
    assert kind(repo, f"git show {blob}") == "run"
    assert kind(repo, f"git diff {blob} {blob}") == "run"
    assert kind(repo, f"git show {git(repo, 'rev-parse', 'HEAD:docs/a.md')}") == "run"


def test_a_tag_stands_for_its_commit(repo):
    git(repo, "tag", "-a", "-m", "old", "old", "HEAD~3")
    git(repo, "tag", "new", "HEAD")
    assert kind(repo, "git show old") == "run"
    assert kind(repo, "git show new") == "read"


def test_a_renamed_secret_is_listed_under_its_old_name_too(repo):
    (repo / ".env").write_text("KEY=value\nOTHER=value2\nTHIRD=3\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "again")
    git(repo, "mv", ".env", "settings.txt")
    git(repo, "commit", "-qm", "rename")
    assert kind(repo, "git show HEAD") == "run"
    assert kind(repo, "git diff HEAD~1 HEAD") == "run"


def test_a_secret_in_the_working_tree_changes_what_git_diff_prints(repo):
    (repo / ".env").write_text("KEY=value\n", encoding="utf-8")
    git(repo, "add", "-f", ".env")
    assert kind(repo, "git diff --cached") == "run"
    assert kind(repo, "git diff --staged") == "run"
    git(repo, "commit", "-qm", "secret again")
    (repo / ".env").write_text("KEY=changed\n", encoding="utf-8")
    assert kind(repo, "git diff") == "run"


def test_other_protected_names_count(repo):
    (repo / "secrets").mkdir()
    (repo / "secrets" / "token.txt").write_text("t\n", encoding="utf-8")
    (repo / "deploy.PEM").write_text("k\n", encoding="utf-8")
    git(repo, "add", "-f", ".")
    git(repo, "commit", "-qm", "more")
    assert kind(repo, "git show HEAD") == "run"
    git(repo, "rm", "-rq", "secrets")
    git(repo, "commit", "-qm", "gone")
    assert kind(repo, "git show HEAD") == "run"  # the deleted secrets directory
    assert kind(repo, "git show HEAD~1 --stat") == "run"


def test_a_command_run_from_a_subdirectory_is_checked_as_well(repo):
    assert kind(repo, "git show HEAD~3", cwd=str(repo / "docs")) == "run"
    assert kind(repo, "git show HEAD", cwd=str(repo / "docs")) == "read"


def test_outside_a_repository_there_is_nothing_to_print(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    assert kind(plain, "git show HEAD") == "read"
    assert kind(plain, "git log -p") == "read"
    assert kind(plain, "git diff") == "read"


def test_a_revision_git_cannot_resolve_asks(repo):
    assert kind(repo, "git show nosuchrevision") == "run"
    assert kind(repo, "git diff nosuchrevision HEAD") == "run"


def test_commands_that_print_no_files_are_not_looked_at(repo, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("git was run")

    monkeypatch.setattr(history, "_listing", refuse)
    monkeypatch.setattr(history, "_git", refuse)
    for command in ("git log", "git log --oneline -5", "git status", "git rev-parse HEAD"):
        assert kind(repo, command) == "read"


# ---------- failing closed ----------


def test_git_that_cannot_be_found_asks(repo, monkeypatch):
    monkeypatch.setattr(history, "_git_executable", lambda _project: None)
    assert kind(repo, "git show HEAD") == "run"


def test_too_much_output_asks(repo, monkeypatch):
    monkeypatch.setattr(history, "MAX_LISTING_BYTES", 5)
    assert kind(repo, "git log -p") == "run"


def test_a_listing_that_takes_too_long_asks(repo, monkeypatch):
    monkeypatch.setattr(history, "LISTING_TIMEOUT_SECONDS", 0)
    assert kind(repo, "git show HEAD") == "run"


def test_a_listing_that_fails_asks(repo, monkeypatch):
    real = history._listing
    monkeypatch.setattr(history, "_listing", lambda g, d, a: (real(g, d, a)[0] or 1, b"", False))
    assert kind(repo, "git show HEAD") == "run"


def test_without_protected_paths_there_is_nothing_to_find(repo):
    assert history_reaches("show", ["HEAD~3"], str(repo), str(repo), []) is False


def test_other_git_commands_are_not_this_modules_business(repo):
    assert history_reaches("status", [], str(repo), str(repo), PROTECTED) is False


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        (["-p"], True),
        (["--patch"], True),
        (["--patch-with-stat"], True),
        (["-u"], True),
        (["-pn5"], True),
        (["-L1,3:a.py"], True),
        (["--cc"], True),
        (["--word-diff"], True),
        (["--oneline"], False),
        (["-5"], False),
        (["--stat", "-n", "3"], False),
        (["--format=%H"], False),
        (["--", "-p"], False),
    ],
)
def test_the_flags_that_make_a_log_print_files(arguments, expected):
    assert prints_patches(arguments) is expected
