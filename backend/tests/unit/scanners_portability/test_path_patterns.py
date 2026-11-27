"""Unit tests: hardcoded path patterns (PTH-001 … PTH-005).

All samples are synthetic; no real developer path or credential is used.
"""

from __future__ import annotations

import pytest

from app.domain.enums import Confidence, Severity
from app.domain.scanners.portability.patterns import iter_path_hits

#: Rendered text of a Windows path, a JSON escaped copy and a POSIX slash copy.
WINDOWS = r"C:\Users\developer\project"
WINDOWS_JSON = r"C:\\Users\\developer\\project"
WINDOWS_FORWARD = "C:/work/app"
UNC = r"\\fileserver\teamshare\builds"
UNC_JSON = r"\\\\fileserver\\teamshare\\builds"


def rules_for(line: str) -> list[str]:
    return [hit.rule_id for hit in iter_path_hits(line)]


def normalized_for(line: str) -> list[str]:
    return [hit.normalized for hit in iter_path_hits(line)]


@pytest.mark.unit
@pytest.mark.parametrize(
    "line",
    [
        f'config_path = r"{WINDOWS}"',
        f'config_path = "{WINDOWS_JSON}"',
        f"cd {WINDOWS_FORWARD}",
        f"path: {WINDOWS}",
    ],
)
def test_pth_001_windows_absolute_paths(line: str) -> None:
    assert "PTH-001" in rules_for(line)


@pytest.mark.unit
def test_pth_001_json_escape_normalises_to_single_separators() -> None:
    hits = iter_path_hits(f'path = "{WINDOWS_JSON}"')
    assert hits
    assert hits[0].normalized == WINDOWS
    assert hits[0].severity is Severity.HIGH


@pytest.mark.unit
def test_pth_001_plain_drive_path_is_medium() -> None:
    hits = iter_path_hits(r"output_dir = r'D:\build\artifacts'")
    assert hits
    assert hits[0].severity is Severity.MEDIUM


@pytest.mark.unit
@pytest.mark.parametrize(
    "line",
    [
        'template = "/Users/developer/project/index.html"',
        "open('/Users/developer/project/data.csv')",
    ],
)
def test_pth_002_macos_home(line: str) -> None:
    assert "PTH-002" in rules_for(line)


@pytest.mark.unit
@pytest.mark.parametrize(
    "line",
    [
        'template = "/home/developer/project/index.html"',
        "export APP_HOME=/home/developer/app",
        '{"home": "/home/developer/app"}',
    ],
)
def test_pth_003_linux_home(line: str) -> None:
    assert "PTH-003" in rules_for(line)


@pytest.mark.unit
@pytest.mark.parametrize("line", [f'share = r"{UNC}"', f'share = "{UNC_JSON}"'])
def test_pth_004_unc_share(line: str) -> None:
    assert "PTH-004" in rules_for(line)


@pytest.mark.unit
@pytest.mark.parametrize(
    "line",
    [
        'mount = "/mnt/c/dev/app"',
        'volume = "/Volumes/External/project"',
        'media = "/media/dev/usb/backup"',
        'cygwin = "/cygdrive/c/tools"',
        'brew = "/opt/homebrew/bin/python3.12"',
        'home = "~/project/app"',
    ],
)
def test_pth_005_environment_bound_roots(line: str) -> None:
    assert "PTH-005" in rules_for(line)


@pytest.mark.unit
def test_pth_005_home_shortcut_is_low() -> None:
    hits = iter_path_hits('script = "~/project/app"')
    assert hits and hits[0].severity is Severity.LOW
    assert hits[0].confidence is Confidence.MEDIUM


@pytest.mark.unit
@pytest.mark.parametrize(
    "line",
    [
        "from app.services import loader",
        'path = "src/app/main.py"',
        'path = "./relative/file.txt"',
        "COPY . /app",
        "WORKDIR /app",
        "RUN pip install -r requirements.txt",
        "#!/usr/bin/env python3",
        "include /etc/nginx/mime.types;",
        "log_path = /var/log/repolens/app.log",
        "socket_path = /run/app.sock",
    ],
)
def test_relative_and_system_paths_are_not_reported(line: str) -> None:
    assert rules_for(line) == []


@pytest.mark.unit
@pytest.mark.parametrize(
    "line",
    [
        'url = "https://example.com/home/index.html"',
        'url = "https://github.com/Users/example/repo"',
        'url = "https://api.example.com/users/developer/project"',
        'link = "file:///Users/developer/project"',
    ],
)
def test_url_paths_are_not_reported(line: str) -> None:
    assert rules_for(line) == []


@pytest.mark.unit
@pytest.mark.parametrize(
    "line",
    [
        r'pattern = re.compile(r"^[A-Z]:\\")',
        r'pattern = re.compile(r"/Users/(\w+)/project")',
        r'test_glob = "C:\\Users\\*"',
        r'doc = "/home/<user>/project"',
        'code = "/Users/$USER/project"',
        'code = "/home/user/project"',
        'shared = "/Users/Shared"',
        'api = "/api/v1/home/user"',
    ],
)
def test_patterns_and_placeholders_are_not_reported(line: str) -> None:
    assert rules_for(line) == []


@pytest.mark.unit
def test_multiple_distinct_paths_are_all_reported() -> None:
    line = 'copy("/Users/developer/a", "/home/developer/b")'
    assert rules_for(line) == ["PTH-002", "PTH-003"]


@pytest.mark.unit
def test_overlapping_windows_and_home_matches_do_not_duplicate() -> None:
    hits = iter_path_hits(r'p = "C:\Users\developer\project"')
    assert len(hits) == 1
    assert hits[0].rule_id == "PTH-001"


@pytest.mark.unit
def test_same_path_twice_in_one_line_collapses() -> None:
    hits = iter_path_hits('a = "/Users/dev/x"; b = "/Users/dev/x"')
    assert [hit.rule_id for hit in hits] == ["PTH-002", "PTH-002"]
    assert normalized_for('a = "/Users/dev/x"; b = "/Users/dev/x"') == [
        "/Users/dev/x",
        "/Users/dev/x",
    ]


# ---------------------------------------------------------------------------
# Quoted paths with spaces (Windows profile paths, project folders)
# ---------------------------------------------------------------------------
@pytest.mark.unit
@pytest.mark.parametrize(
    "line",
    [
        r'config = "C:\Program Files\My App\config.ini"',
        r"config = 'C:\Program Files\My App\config.ini'",
        'config = "D:/Build Output/app"',
        r'{"path": "C:\\Program Files\\My App\\config.ini"}',
    ],
)
def test_pth_001_quoted_windows_paths_with_spaces(line: str) -> None:
    hits = iter_path_hits(line)
    assert hits
    assert hits[0].rule_id == "PTH-001"


@pytest.mark.unit
def test_pth_001_quoted_windows_path_is_normalised_and_high() -> None:
    hits = iter_path_hits(r'config = "C:\Program Files\My App\config.ini"')
    assert hits[0].normalized == r"C:\Program Files\My App\config.ini"
    assert hits[0].severity is Severity.HIGH


@pytest.mark.unit
@pytest.mark.parametrize(
    ("line", "rule_id", "normalized"),
    [
        (
            'path = "/Users/developer/My Project/data.csv"',
            "PTH-002",
            "/Users/developer/My Project/data.csv",
        ),
        (
            "path = '/home/developer/My Project/run.sh'",
            "PTH-003",
            "/home/developer/My Project/run.sh",
        ),
        ('path = "/mnt/c/Program Files/app"', "PTH-005", "/mnt/c/Program Files/app"),
        (
            'path = "/Volumes/External Drive/project"',
            "PTH-005",
            "/Volumes/External Drive/project",
        ),
        (
            'path = "/opt/homebrew/My Cellar/bin/python"',
            "PTH-005",
            "/opt/homebrew/My Cellar/bin/python",
        ),
    ],
)
def test_quoted_posix_paths_with_spaces(line: str, rule_id: str, normalized: str) -> None:
    hits = iter_path_hits(line)
    assert [hit.rule_id for hit in hits] == [rule_id]
    assert hits[0].normalized == normalized


@pytest.mark.unit
@pytest.mark.parametrize(
    "line",
    [
        'path = "/Users/Shared/My Folder"',
        'path = "/Users/developer"',
        'path = "/home/developer"',
        r'pattern = "/Users/[\w ]+/project"',
        'url = "https://example.com/Users/developer/My Project"',
        'path = "relative/Users/developer/My Project"',
    ],
)
def test_quoted_false_positives_are_not_reported(line: str) -> None:
    assert iter_path_hits(line) == []
