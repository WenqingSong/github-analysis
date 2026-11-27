"""BE-FIX-03: ``src/bin/`` must not be treated as build output.

``DEFAULT_EXCLUDED_PATTERNS`` contains ``bin/`` and the matcher applies it to
every directory component (BE-AUD-010 / DR-5). That silently drops Rust binary
targets, which by convention live in ``src/bin/*.rs`` as ordinary source files.

The fix is deliberately narrow: only a ``bin`` directory whose parent is ``src``
is exempt. ``bin/`` at the repository root (or ``build/bin``) is still excluded.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from app.core.clock import SystemClock
from app.core.limits import DEFAULT_EXCLUDED_PATTERNS
from app.domain.enums import ExcludedReason
from app.infrastructure.storage.archive import ExtractedFile
from app.infrastructure.storage.inventory import InventoryBuilder, path_is_excluded
from tests.factories.builders import make_scan_policy
from tests.integration.assembly.support import make_settings, running_app, scan_once

RUST_FILES = {
    "Cargo.toml": '[package]\nname = "worker"\nversion = "0.1.0"\n',
    "src/main.rs": 'fn main() {\n    println!("worker");\n}\n',
    "src/bin/worker.rs": (
        'const CACHE: &str = r"C:\\Users\\developer\\AppData\\Local\\worker";\n'
        '\nfn main() {\n    println!("{}", CACHE);\n}\n'
    ),
}


def test_rust_binary_targets_are_indexed_as_source(tmp_path: Path) -> None:
    files = {
        "Cargo.toml": RUST_FILES["Cargo.toml"],
        "src/main.rs": RUST_FILES["src/main.rs"],
        "src/bin/worker.rs": RUST_FILES["src/bin/worker.rs"],
        "src/bin/tools/helper.rs": "pub fn helper() {}\n",
        "bin/legacy.sh": "#!/bin/sh\necho legacy\n",
        "build/generated.rs": "pub fn generated() {}\n",
    }
    extracted: list[ExtractedFile] = []
    for path, text in files.items():
        target = tmp_path.joinpath(*path.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = text.encode("utf-8")
        target.write_bytes(payload)
        extracted.append(
            ExtractedFile(
                path=path,
                size_bytes=len(payload),
                content_hash=hashlib.sha256(payload).hexdigest(),
                head=payload[:1024],
            )
        )

    policy = make_scan_policy(excluded_patterns=DEFAULT_EXCLUDED_PATTERNS)
    inventory = InventoryBuilder(policy, SystemClock()).build(
        commit_sha="b" * 40,
        root_prefix="",
        files=tuple(extracted),
        root=tmp_path,
    )
    by_path = inventory.by_path()

    assert by_path["src/bin/worker.rs"].eligible is True
    assert by_path["src/bin/tools/helper.rs"].eligible is True
    # Everything else is still build output / non-source.
    assert by_path["bin/legacy.sh"].eligible is False
    assert by_path["bin/legacy.sh"].excluded_reason is ExcludedReason.EXCLUDED_PATTERN
    assert by_path["build/generated.rs"].excluded_reason is ExcludedReason.EXCLUDED_PATTERN


@pytest.mark.parametrize(
    ("path", "excluded"),
    [
        ("src/bin/worker.rs", False),
        ("crate/src/bin/worker.rs", False),
        ("bin/worker.rs", True),
        ("tools/bin/worker.rs", True),
        ("src/bin_notes.rs", False),
    ],
)
def test_only_src_bin_is_exempt(path: str, excluded: bool) -> None:
    assert path_is_excluded(path, ("bin/",)) is excluded


def test_rust_binary_target_files_are_scanned_end_to_end(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=RUST_FILES) as client:
        _, report = scan_once(client)

    evidence_paths = {
        str(evidence["file_path"])
        for finding in report["findings"]
        for evidence in finding["evidence"]
    }
    assert "src/bin/worker.rs" in evidence_paths, evidence_paths
    assert any(finding["rule_id"] == "PTH-001" for finding in report["findings"])
