"""Module-level targets for the process-boundary tests.

They must be importable by the spawned child process (no pytest fixtures, no
closures). Kept intentionally trivial so the test proves *isolation* only.
"""

from __future__ import annotations

import time


def echo(value: str) -> str:
    return f"echo:{value}"


def sleep_for(seconds: float = 30.0) -> str:
    time.sleep(seconds)
    return "finished"


def fail(message: str = "child boom") -> None:
    raise RuntimeError(message)


__all__ = ["echo", "fail", "sleep_for"]
