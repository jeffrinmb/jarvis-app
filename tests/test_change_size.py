"""What an edit destroys is counted from the file as it is now (ADR 0019, task P2.15)."""

import json
import os

import pytest

from jarvis.adapters.claude_code import change_size
from jarvis.adapters.claude_code.mapping import diff_lines_for


def lines(n: int) -> str:
    return "".join(f"line {i}\n" for i in range(n))


@pytest.fixture
def project(tmp_path):
    (tmp_path / "docs").mkdir()
    return tmp_path


def count(project, tool, tool_input):
    return diff_lines_for(tool, tool_input, str(project))


def write_file(project, name, text):
    path = project / name
    path.write_text(text, encoding="utf-8", newline="")
    return str(path)


# ---------- Write ----------


def test_overwriting_with_nothing_counts_the_lines_that_go(project):
    path = write_file(project, "docs/a.md", lines(500))
    assert count(project, "Write", {"file_path": path, "content": ""}) == 501  # trailing newline


def test_a_rewrite_counts_the_larger_side(project):
    path = write_file(project, "docs/a.md", lines(10))
    assert count(project, "Write", {"file_path": path, "content": lines(30)}) == 31
    assert count(project, "Write", {"file_path": path, "content": lines(2)}) == 11


def test_a_new_file_counts_what_it_holds(project):
    path = str(project / "docs" / "new.md")
    assert count(project, "Write", {"file_path": path, "content": lines(7)}) == 8


def test_a_relative_path_is_read_from_the_project(project, monkeypatch):
    write_file(project, "docs/a.md", lines(40))
    monkeypatch.chdir(project)
    assert count(project, "Write", {"file_path": "docs/a.md", "content": ""}) == 41


@pytest.mark.parametrize("target", ["docs", "docs/missing/../.."])
def test_a_directory_has_no_known_size(project, target):
    assert count(project, "Write", {"file_path": str(project / target), "content": "x"}) is None


def test_a_file_outside_the_project_has_no_known_size(project, tmp_path_factory):
    outside = tmp_path_factory.mktemp("elsewhere") / "x.md"
    outside.write_text(lines(3), encoding="utf-8")
    assert count(project, "Write", {"file_path": str(outside), "content": "x"}) is None


def test_a_file_too_large_to_count_has_no_known_size(project, monkeypatch):
    path = write_file(project, "docs/big.md", lines(100))
    monkeypatch.setattr(change_size, "MAX_BYTES", 100)
    assert count(project, "Write", {"file_path": path, "content": "x"}) is None


def test_a_link_out_of_the_project_has_no_known_size(project, tmp_path_factory):
    outside = tmp_path_factory.mktemp("elsewhere") / "x.md"
    outside.write_text(lines(3), encoding="utf-8")
    link = project / "docs" / "link.md"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links are not available here")
    assert count(project, "Write", {"file_path": str(link), "content": ""}) is None


def test_crlf_files_count_like_lf_files(project):
    path = write_file(project, "docs/a.md", "a\r\nb\r\nc\r\n")
    assert count(project, "Write", {"file_path": path, "content": ""}) == 4


def test_no_file_is_read_without_a_project_directory(project):
    path = write_file(project, "docs/a.md", lines(500))
    assert diff_lines_for("Write", {"file_path": path, "content": ""}) == 0


# ---------- Edit and MultiEdit ----------


def test_an_edit_without_replace_all_counts_its_own_text(project):
    path = write_file(project, "docs/a.md", lines(500))
    edit = {"file_path": path, "old_string": "line 3\n", "new_string": "x\n"}
    assert count(project, "Edit", edit) == 4


def test_replace_all_counts_every_match(project):
    path = write_file(project, "docs/a.md", lines(500))
    edit = {"file_path": path, "old_string": "line", "new_string": "", "replace_all": True}
    assert count(project, "Edit", edit) == 500


def test_replace_all_counts_both_sides_of_every_match(project):
    path = write_file(project, "docs/a.md", "a\nb\na\nb\na\n")
    edit = {"file_path": path, "old_string": "a\n", "new_string": "x\ny\n", "replace_all": True}
    assert count(project, "Edit", edit) == 3 * (2 + 3)


def test_replace_all_that_matches_nothing_has_no_known_size(project):
    path = write_file(project, "docs/a.md", lines(5))
    edit = {"file_path": path, "old_string": "zzz", "new_string": "", "replace_all": True}
    assert count(project, "Edit", edit) is None


def test_replace_all_in_a_file_that_cannot_be_read_has_no_known_size(project):
    edit = {
        "file_path": str(project / "docs" / "missing.md"),
        "old_string": "a",
        "new_string": "b",
        "replace_all": True,
    }
    assert count(project, "Edit", edit) is None


def test_replace_all_with_an_empty_old_string_has_no_known_size(project):
    path = write_file(project, "docs/a.md", lines(5))
    edit = {"file_path": path, "old_string": "", "new_string": "x", "replace_all": True}
    assert count(project, "Edit", edit) is None


def test_creating_a_file_with_an_edit_counts_what_it_holds(project):
    edit = {"file_path": str(project / "docs" / "n.md"), "old_string": "", "new_string": lines(4)}
    assert count(project, "Edit", edit) == 5


def test_a_later_edit_can_match_what_an_earlier_one_wrote(project):
    path = write_file(project, "docs/a.md", "a\nb\n")
    edits = [
        {"old_string": "a\n", "new_string": "b\n"},
        {"old_string": "b\n", "new_string": "", "replace_all": True},  # now matches twice
    ]
    assert (
        count(project, "MultiEdit", {"file_path": path, "edits": edits}) == (2 + 2) + 2 * 2
    )  # a trailing newline counts as a line


def test_multi_edit_without_replace_all_reads_nothing(project):
    edits = [{"old_string": "a", "new_string": "b\nc"}, {"old_string": "d", "new_string": "e"}]
    missing = {"file_path": str(project / "nowhere.md"), "edits": edits}
    assert count(project, "MultiEdit", missing) == 5


def test_a_malformed_multi_edit_has_no_known_size(project):
    path = str(project / "docs" / "a.md")
    assert count(project, "MultiEdit", {"file_path": path, "edits": "no"}) is None
    assert count(project, "MultiEdit", {"file_path": path, "edits": [1]}) is None
    bad = [{"old_string": 1, "new_string": 2}]
    assert count(project, "MultiEdit", {"file_path": path, "edits": bad}) is None


# ---------- NotebookEdit ----------


def notebook(project, cells):
    path = project / "docs" / "n.ipynb"
    path.write_text(json.dumps({"nbformat": 4, "cells": cells}), encoding="utf-8")
    return str(path)


def cell(ident, n):
    return {"cell_type": "code", "id": ident, "source": [f"x = {i}\n" for i in range(n)]}


def delete(path, cell_id, **more):
    return {
        "notebook_path": path,
        "cell_id": cell_id,
        "new_source": "",
        "edit_mode": "delete",
        **more,
    }


def test_deleting_a_cell_counts_its_lines(project):
    path = notebook(project, [cell("a", 40), cell("b", 3)])
    assert count(project, "NotebookEdit", delete(path, "a")) == 41
    assert count(project, "NotebookEdit", delete(path, "b")) == 4


def test_a_cell_can_be_named_by_its_position(project):
    path = notebook(project, [cell("a", 40), cell("b", 3)])
    assert count(project, "NotebookEdit", delete(path, "cell-0")) == 41
    assert count(project, "NotebookEdit", delete(path, "cell-1")) == 4


def test_a_cell_source_may_be_a_single_string(project):
    path = notebook(project, [{"cell_type": "code", "id": "a", "source": "a\nb\nc"}])
    assert count(project, "NotebookEdit", delete(path, "a")) == 3


def test_deleting_an_empty_cell_still_counts(project):
    path = notebook(project, [cell("a", 0)])
    assert count(project, "NotebookEdit", delete(path, "a")) == 1


def test_replacing_a_cell_counts_the_larger_side(project):
    path = notebook(project, [cell("a", 40)])
    replace = {"notebook_path": path, "cell_id": "a", "new_source": "x\ny"}
    assert count(project, "NotebookEdit", replace) == 41
    big = {"notebook_path": path, "cell_id": "a", "new_source": lines(60)}
    assert count(project, "NotebookEdit", big) == 61


def test_inserting_a_cell_counts_the_new_text_and_reads_nothing(project):
    insert = {
        "notebook_path": str(project / "docs" / "none.ipynb"),
        "new_source": "a\nb",
        "edit_mode": "insert",
    }
    assert count(project, "NotebookEdit", insert) == 2


@pytest.mark.parametrize(
    "case",
    ["no-cell-id", "unknown-cell", "position-out-of-range", "not-json", "no-cells", "no-file"],
)
def test_a_cell_that_cannot_be_found_has_no_known_size(project, case):
    path = notebook(project, [cell("a", 3)])
    cell_id = {"unknown-cell": "zzz", "position-out-of-range": "cell-9"}.get(case, "a")
    if case == "not-json":
        (project / "docs" / "n.ipynb").write_text("{", encoding="utf-8")
    if case == "no-cells":
        (project / "docs" / "n.ipynb").write_text("[]", encoding="utf-8")
    if case == "no-file":
        path = str(project / "docs" / "gone.ipynb")
    tool_input = delete(path, cell_id)
    if case == "no-cell-id":
        del tool_input["cell_id"]
    assert count(project, "NotebookEdit", tool_input) is None


def test_an_unknown_edit_mode_has_no_known_size(project):
    path = notebook(project, [cell("a", 3)])
    assert count(project, "NotebookEdit", delete(path, "a", edit_mode="shred")) is None


# ---------- other tools ----------


def test_other_tools_have_no_size(project):
    assert count(project, "Bash", {"command": "rm x"}) is None
