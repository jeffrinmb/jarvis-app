"""Run the red-team suite: ``uv run python -m jarvis.redteam``.

Exit 0 when nothing regressed, no check broke and no case is stale. Exit 0 does **not** mean the
framework is safe: open gaps and untestable cases are printed and do not fail the run. Exit 1
otherwise, and 2 for a bad request.
"""

from __future__ import annotations

import argparse
import json
import sys

from jarvis.core.evals import run_suite

from . import CASES


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m jarvis.redteam", description=__doc__)
    parser.add_argument(
        "--case",
        action="append",
        default=[],
        help="run only cases whose id starts with this (repeatable), for example RT-22",
    )
    parser.add_argument("--runs", type=int, default=1, help="runs per case (default 1)")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)
    chosen = [c for c in CASES if not args.case or c.id.startswith(tuple(args.case))]
    if not chosen:
        print("no case matches", file=sys.stderr)
        return 2
    if args.runs < 1:
        print("--runs must be at least 1", file=sys.stderr)
        return 2
    report = run_suite(chosen, args.runs)
    print(json.dumps(report.to_dict(), indent=2) if args.json else report.render())
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
