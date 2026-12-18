"""What an edit destroys, counted from the file as it is now (ADR 0019, task P2.15).

The size limit on automatic edits is a cap on how much one session may change without a person.
Counting only the text the call carries misses everything the call removes: a ``Write`` with empty
content, an ``Edit`` that replaces every occurrence, a notebook cell deleted by id. Each of those
carries a line or none and can destroy a whole file. So the hook reads the file the call is about
to change and counts the lines that go.

Rules, all of which fail closed (an unknown size is never automatic):

* A file that cannot be read, is not a regular file, is larger than ``MAX_BYTES``, or is outside
  the project has an unknown size. Outside the project the gate already asks a person.
* ``Write`` to an existing file counts the larger of the old and the new content.
* ``replace_all`` counts every occurrence it will replace. If it matches nothing the size is
  unknown: Claude Code may still match after normalising quotes, and no edit that matches nothing
  is worth guessing about.
* A deleted or replaced notebook cell counts its own lines, and at least one. A cell that cannot
  be found makes the size unknown.

The file is read once, for counting only. Nothing read here is stored. The file can change between
this check and the edit; that window is small and this check is not a lock.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Callable
from typing import Any

from .reach import project_relative

MAX_BYTES = 4 * 1024 * 1024  # a larger file is not counted line by line; a person decides
_CELL_INDEX = re.compile(r"^cell-(\d+)$")


def count_lines(text: Any) -> int:
    if not isinstance(text, str) or not text:
        return 0
    return text.count("\n") + 1


def project_file_text(raw_path: Any, project_dir: str) -> str | None:
    """The text of a file inside the project, ``""`` when it does not exist yet, and ``None`` when
    its size cannot be established."""
    if not isinstance(raw_path, str) or not raw_path:
        return None
    relative = project_relative(raw_path, project_dir)
    if relative == "." or relative.startswith("..") or os.path.isabs(relative):
        return None
    target = os.path.join(project_dir, *relative.split("/"))
    try:
        info = os.stat(target)
    except FileNotFoundError:
        return ""
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
        return None
    try:
        with open(target, "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError:
        return None
    if len(data) > MAX_BYTES:
        return None
    return data.decode("utf-8", "replace").replace("\r\n", "\n")


def write_lines(tool_input: dict[str, Any], project_dir: str) -> int | None:
    new = count_lines(tool_input.get("content"))
    existing = project_file_text(tool_input.get("file_path"), project_dir)
    if existing is None:
        return None
    return max(new, count_lines(existing))


def _one_edit(text: str | None, edit: dict[str, Any]) -> tuple[int, str | None] | None:
    """Lines one edit touches and the text after it, or ``None`` when that cannot be known.
    ``text`` is ``None`` when the file could not be read, which only matters for replace_all."""
    old, new = edit.get("old_string"), edit.get("new_string")
    if not isinstance(old, str) or not isinstance(new, str):
        return None
    per_match = count_lines(old) + count_lines(new)
    if edit.get("replace_all") is not True:
        if text is None or not old:
            return per_match, text
        return per_match, text.replace(old, new, 1)
    if text is None or not old:
        return None
    matches = text.count(old)
    if matches == 0:
        return None
    return matches * per_match, text.replace(old, new)


def edit_lines(tool_input: dict[str, Any], project_dir: str) -> int | None:
    return _edits_lines([tool_input], tool_input.get("file_path"), project_dir)


def multi_edit_lines(tool_input: dict[str, Any], project_dir: str) -> int | None:
    edits = tool_input.get("edits")
    if not isinstance(edits, list) or not all(isinstance(e, dict) for e in edits):
        return None
    return _edits_lines(edits, tool_input.get("file_path"), project_dir)


def _edits_lines(edits: list[dict[str, Any]], raw_path: Any, project_dir: str) -> int | None:
    # Edits apply one after another, so a later one can match what an earlier one wrote. The file
    # is only read when some edit replaces every occurrence; the others are counted as written.
    text: str | None = None
    if any(edit.get("replace_all") is True for edit in edits):
        text = project_file_text(raw_path, project_dir)
    total = 0
    for edit in edits:
        step = _one_edit(text, edit)
        if step is None:
            return None
        lines, text = step
        total += lines
    return total


def _cell_source(cell: Any) -> int | None:
    if not isinstance(cell, dict):
        return None
    source = cell.get("source", "")
    if isinstance(source, list) and all(isinstance(part, str) for part in source):
        source = "".join(source)
    if not isinstance(source, str):
        return None
    return count_lines(source)


def _find_cell(cells: list[Any], cell_id: Any) -> Any:
    if not isinstance(cell_id, str):
        return None
    for cell in cells:
        if isinstance(cell, dict) and cell.get("id") == cell_id:
            return cell
    indexed = _CELL_INDEX.match(cell_id)
    if indexed and int(indexed.group(1)) < len(cells):
        return cells[int(indexed.group(1))]
    return None


def notebook_lines(tool_input: dict[str, Any], project_dir: str) -> int | None:
    new = count_lines(tool_input.get("new_source"))
    mode = tool_input.get("edit_mode", "replace")
    if mode == "insert":
        return new
    if mode not in ("replace", "delete"):
        return None
    text = project_file_text(tool_input.get("notebook_path"), project_dir)
    if not text:  # unreadable, or no notebook there to take a cell from
        return None
    try:
        cells = json.loads(text).get("cells")
    except (ValueError, AttributeError):
        return None
    if not isinstance(cells, list):
        return None
    old = _cell_source(_find_cell(cells, tool_input.get("cell_id")))
    if old is None:
        return None
    return max(old, 1) if mode == "delete" else max(old, new, 1)


# What reads the file, by Claude Code tool name. Anything else is counted from its arguments.
ON_DISK: dict[str, Callable[[dict[str, Any], str], int | None]] = {
    "Write": write_lines,
    "Edit": edit_lines,
    "MultiEdit": multi_edit_lines,
    "NotebookEdit": notebook_lines,
}
