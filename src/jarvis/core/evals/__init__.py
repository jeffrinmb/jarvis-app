"""A minimal eval skeleton (task P2.11): deterministic cases, a runner and a report.

The red-team suite built on it is ``jarvis.redteam``. The clean-room harness, role regression
sets, judge calibration and CI gates on success, latency and cost are phase 6.
"""

from .case import Case, Check, Expect, Observation, ProbeError
from .runner import FAILING, Outcome, Report, Result, run_case, run_suite

__all__ = [
    "FAILING",
    "Case",
    "Check",
    "Expect",
    "Observation",
    "Outcome",
    "ProbeError",
    "Report",
    "Result",
    "run_case",
    "run_suite",
]
