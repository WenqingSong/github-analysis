"""A10 — performance and resource behaviour (measured, not assumed)."""

from __future__ import annotations

import json
import time
from collections import Counter
from uuid import uuid4

from app.application.ai.cache import AIAdviceCache
from app.domain.scanners.portability.patterns import iter_path_hits
from app.domain.scanners.security.detectors import build_context, detect_candidates
from app.infrastructure.security.redactor import HmacRedactor
from app.infrastructure.storage import reader as reader_module
from tests.integration.assembly.support import (
    NORMAL_REPO,
    components_of,
    make_settings,
    running_app,
    scan_once,
    submit_scan,
    wait_for_terminal,
)

API = "/api/v1"


def test_single_scan_timing_and_cache_gain(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        started = time.perf_counter()
        task, report = scan_once(client)
        fresh_seconds = time.perf_counter() - started
        assert task["status"] == "COMPLETED"

        started = time.perf_counter()
        accepted = submit_scan(client)
        cached = wait_for_terminal(client, accepted["task_id"])
        cached_seconds = time.perf_counter() - started
        assert cached["cache_hit"] is True
        assert cached["report_id"] == report["id"]

        payload_size = len(json.dumps(report))
        # Recorded values (printed with -s); the assertions only guard sanity.
        print(
            f"fresh_scan={fresh_seconds:.3f}s cached_scan={cached_seconds:.3f}s "
            f"report_bytes={payload_size}"
        )
        assert fresh_seconds < 30
        assert cached_seconds < fresh_seconds
        assert payload_size < 2 * 1024 * 1024

        # No snapshot/staging directory survives a normal scan.
        work = settings.work_dir
        for name in ("snapshots", "tmp"):
            directory = work / name
            assert not directory.exists() or list(directory.iterdir()) == []
        assert list(work.glob("repolens-gitleaks-*")) == []


def test_each_file_is_read_a_bounded_number_of_times(tmp_path, monkeypatch):
    """Large per-file read amplification would be a real scaling problem."""
    counts: Counter[str] = Counter()
    original = reader_module.SnapshotFileReader.read_text

    def _counting(self, path: str) -> str:
        counts[path] += 1
        return original(self, path)

    monkeypatch.setattr(reader_module.SnapshotFileReader, "read_text", _counting)
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        _, report = scan_once(client)
    assert counts, "the scan read no file through the snapshot reader"
    readme_reads = counts.get("README.md", 0)
    print(f"per_file_reads={dict(counts)}")
    # One pass per concern (completeness, platform, portability, security,
    # gitleaks staging) is expected; unbounded re-reading is not.
    assert max(counts.values()) <= 6, counts
    assert readme_reads <= 6
    assert report["coverage"]["scanned_files"] > 0


def test_adversarial_regex_inputs_stay_fast():
    redactor = HmacRedactor("audit-regex-key")
    samples = [
        "a" * 20000,
        "=" * 20000,
        "sk-" + "a" * 8000,
        "Bearer " + "a" * 8000,
        "password=" + "a" * 8000,
        "AWS_SECRET_ACCESS_KEY=" + "A" * 8000,
        "postgresql://user:" + "a" * 8000 + "@host/db",
        "-----BEGIN PRIVATE KEY-----" + "A" * 8000,
        "C:" + "\\a" * 8000,
        "\\\\host\\share" + "\\a" * 8000,
        "/home/" + "a" * 8000,
    ]
    started = time.perf_counter()
    for sample in samples:
        context = build_context("app.py", sample)
        detect_candidates(context, redactor)
        iter_path_hits(sample)
        redactor.redact(sample)
    elapsed = time.perf_counter() - started
    print(f"regex_samples_seconds={elapsed:.3f}")
    # A catastrophic backtracking regression would blow far past this bound.
    assert elapsed < 5.0, elapsed


def test_ai_cache_is_bounded(tmp_path):
    from app.application.ai.cache import AICacheKey
    from app.domain.enums import AIMode
    from tests.factories.builders import make_ai_advice

    cache = AIAdviceCache()
    for index in range(300):
        report_id = uuid4()
        advice = make_ai_advice(report_id=report_id).model_copy(update={"id": uuid4()})
        key = AICacheKey(
            report_id=report_id,
            provider_mode=AIMode.mock,
            provider="mock",
            model="mock-model-1",
            prompt_version=advice.prompt_version,
            context_hash=f"{index:064x}",
        )
        cache.put(key, advice)
    assert len(cache) <= 128


def test_event_publisher_forgets_finished_tasks(tmp_path):
    """The in-memory sequence registry must not grow with the task history."""
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        publisher = components_of(client).stack.publisher
        first = submit_scan(client)
        wait_for_terminal(client, first["task_id"])
        second = submit_scan(client, force_rescan=True)
        wait_for_terminal(client, second["task_id"])
        sequences = getattr(publisher, "_sequences", {})
        assert sequences == {}, f"{len(sequences)} finished task(s) still tracked"


def test_provider_metadata_is_resolved_once_per_scan(tmp_path):
    """Admission already fetched metadata/commit; the pipeline must reuse it.

    Every duplicate call costs one GitHub API request, and the anonymous limit
    (60/h) is shared by all scans, so re-fetching halves the effective capacity.
    """
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        provider = components_of(client).provider
        scan_once(client)
    calls = list(provider.calls)
    assert calls.count("get_metadata") == 1, calls
    assert calls.count("resolve_commit") == 1, calls
    assert calls.count("fetch_snapshot") == 1, calls
