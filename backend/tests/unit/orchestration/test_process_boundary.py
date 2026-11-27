"""Killable process boundary (the only hard-stop available to Python)."""

from __future__ import annotations

import time

import pytest

from app.application.orchestration.execution import ProcessBoundary
from app.domain.models.scanning import CancellationToken

TARGETS = "tests.unit.orchestration._proc_targets"


@pytest.mark.slow
@pytest.mark.unit
async def test_process_boundary_returns_the_child_result() -> None:
    boundary = ProcessBoundary()
    outcome = await boundary.run(f"{TARGETS}:echo", ("hello",), timeout=60)

    assert outcome.ok
    assert outcome.value == "echo:hello"
    assert not outcome.killed
    assert outcome.duration_ms > 0


@pytest.mark.slow
@pytest.mark.unit
async def test_process_boundary_reports_child_errors() -> None:
    boundary = ProcessBoundary()
    outcome = await boundary.run(f"{TARGETS}:fail", ("child exploded",), timeout=60)

    assert not outcome.ok
    assert outcome.killed is False
    assert "RuntimeError" in (outcome.error or "")
    assert "child exploded" in (outcome.error or "")


@pytest.mark.slow
@pytest.mark.unit
async def test_process_boundary_kills_a_runaway_child() -> None:
    boundary = ProcessBoundary(poll_interval=0.02)
    started = time.monotonic()
    outcome = await boundary.run(f"{TARGETS}:sleep_for", (30.0,), timeout=0.8)
    elapsed = time.monotonic() - started

    assert outcome.killed
    assert not outcome.ok
    # The child was terminated instead of being waited for 30 seconds. The bound
    # covers interpreter start-up of the spawned child, not the sleep.
    assert elapsed < 15
    assert outcome.error


@pytest.mark.slow
@pytest.mark.unit
async def test_process_boundary_kills_on_cooperative_cancellation() -> None:
    boundary = ProcessBoundary()
    token = CancellationToken()
    token.cancel("client aborted")

    outcome = await boundary.run(
        f"{TARGETS}:sleep_for",
        (30.0,),
        timeout=60,
        cancellation=token,
    )

    assert outcome.killed
    assert outcome.error == "cancelled"


@pytest.mark.unit
async def test_process_boundary_rejects_malformed_targets() -> None:
    outcome = await ProcessBoundary().run("no-module-separator", (), timeout=5)
    assert not outcome.ok
    assert outcome.error
