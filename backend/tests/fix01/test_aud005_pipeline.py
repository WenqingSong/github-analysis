"""BE-AUD-005 — pipeline-level provenance handling (in-memory).

The reuse is explicit: the pipeline only skips its own resolution when the
submission declares that admission resolved metadata/commit for it. A submission
without that provenance stays self-contained, which is what the previous
behaviour (and the direct-pipeline callers) rely on.
"""

from __future__ import annotations

from uuid import UUID, uuid4

import pytest

from app.application.orchestration.pipeline import ScanSubmission
from app.domain.enums import ScanStatus
from app.domain.models.task import ScanTask
from tests.unit.orchestration.support import build_bundle

pytestmark = pytest.mark.unit


def _seed(bundle, *, resolved_at_admission: bool) -> tuple[UUID, str]:
    metadata = bundle.provider.metadata
    commit = bundle.provider.commit
    repository = bundle.repository_store.upsert(metadata)
    task = ScanTask(
        id=uuid4(),
        repository_id=repository.id,
        commit_sha=commit.sha,
        status=ScanStatus.QUEUED,
        progress=0,
        current_stage=ScanStatus.QUEUED.value,
        created_at=bundle.clock.now(),
    )
    bundle.task_store.create(task)
    bundle.pipeline.dependencies.submissions.add(
        task.id,
        ScanSubmission(
            ref=bundle.provider.ref,
            metadata=metadata,
            commit=commit,
            resolved_at_admission=resolved_at_admission,
        ),
    )
    return task.id, commit.sha


async def test_pipeline_resolves_the_provider_without_admission_provenance(settings):
    bundle = build_bundle(settings=settings)
    task_id, _ = _seed(bundle, resolved_at_admission=False)

    await bundle.pipeline.run(task_id)

    task = bundle.task_store.get(task_id)
    assert task.status is ScanStatus.COMPLETED
    assert bundle.provider.calls == ["get_metadata", "resolve_commit", "fetch_snapshot"]


async def test_pipeline_reuses_the_admitted_commit_without_provider_calls(settings):
    bundle = build_bundle(settings=settings)
    task_id, commit_sha = _seed(bundle, resolved_at_admission=True)

    await bundle.pipeline.run(task_id)

    task = bundle.task_store.get(task_id)
    assert task.status is ScanStatus.COMPLETED
    assert task.commit_sha == commit_sha
    # Only the snapshot download may reach the provider on this path.
    assert bundle.provider.calls == ["fetch_snapshot"]
    report = bundle.report_store.get(task.report_id)
    assert report is not None and report.commit_sha == commit_sha
