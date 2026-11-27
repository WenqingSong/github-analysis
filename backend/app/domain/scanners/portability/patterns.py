"""Hardcoded absolute path patterns (PTH-001 … PTH-005).

Principles
----------
Only *environment bound* absolute paths are portability risks: they encode the
machine, user or mount layout of the developer who wrote them. System
conventions (``/usr/bin/env``, ``/etc/nginx``, ``/app`` inside an image) and
relative paths are not risks and must never be reported.

Every raw match is therefore post-validated:

* the token must look like a path (no glob/regex metacharacters such as
  ``* ? [ ] ( ) { } | ^ $ +`` and nothing that continues into a pattern),
  which filters regular expressions and globs;
* the token must start at a path boundary and must not be the tail of a URL
  (``https://example.com/Users/foo`` is a URL path, not a local path);
* the token must contain a concrete, non-placeholder segment;
* the leading root must be an environment bound root (drive letter, user
  home, UNC share, WSL/macOS/Linux mount, home shortcut).

Documentation files, Dockerfiles and comment lines are filtered by the scanner
(see :mod:`app.domain.scanners.portability.scanner`), not here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.domain.enums import Confidence, Severity

#: Windows drive-qualified absolute path, e.g. ``C:\Users\dev`` or ``C:/work``.
PTH_WINDOWS = "PTH-001"
#: macOS user home, e.g. ``/Users/dev/project``.
PTH_MACOS_HOME = "PTH-002"
#: Linux user home, e.g. ``/home/dev/project``.
PTH_LINUX_HOME = "PTH-003"
#: UNC network share, e.g. ``\\\\fileserver\\share`` (also JSON escaped).
PTH_UNC = "PTH-004"
#: Other environment bound absolute roots (WSL mounts, volumes, ``~/``).
PTH_ENV_BOUND = "PTH-005"

ALL_RULES: tuple[str, ...] = (
    PTH_WINDOWS,
    PTH_MACOS_HOME,
    PTH_LINUX_HOME,
    PTH_UNC,
    PTH_ENV_BOUND,
)

#: One path segment. Separators and glob/regex metacharacters are excluded so a
#: match never swallows a regex alternation, a character class or a wildcard.
_SEGMENT = r"[^\s\"'`<>|,;*?\[\](){}^$+=&\\/]"
#: Windows separators, single (``C:\x``) or escaped (``C:\\x`` in JSON).
_WIN_SEP = r"(?:\\{1,4}|/)"

#: A token must not continue a longer path or URL (``https://h/Users/x``).
_LEFT_BOUNDARY = r"(?<![\w.:/~@-])"

_WINDOWS_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_.$-])[A-Za-z]:" + _WIN_SEP + _SEGMENT + r"+(?:" + _WIN_SEP + _SEGMENT + r"+)*"
)
_MACOS_HOME_TOKEN = re.compile(
    _LEFT_BOUNDARY + r"/Users/(?P<name>" + _SEGMENT + r"+)(?P<rest>(?:/" + _SEGMENT + r"+)*)"
)
_LINUX_HOME_TOKEN = re.compile(
    _LEFT_BOUNDARY + r"/home/(?P<name>" + _SEGMENT + r"+)(?P<rest>(?:/" + _SEGMENT + r"+)*)"
)
_UNC_TOKEN = re.compile(
    # Leading ``\\`` is mandatory; later separators are single (``\\host\share``)
    # or doubled by JSON/C escaping (``\\\\host\\share``).
    r"(?<![\w$.])(?P<lead>\\{2,4})(?P<host>[A-Za-z0-9][A-Za-z0-9._-]{0,63})"
    r"(?:\\{1,4})(?P<share>[A-Za-z0-9$._-]{1,64})"
    r"(?P<rest>(?:\\{1,4}" + _SEGMENT + r"+)*)"
)

#: (label, compiled pattern). ``PTH-005`` aggregates several roots; the label
#: ends up in the finding description so the evidence stays useful.
_ENV_BOUND_TOKENS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "WSL drive mount (/mnt/<drive>)",
        re.compile(_LEFT_BOUNDARY + r"/mnt/(?P<name>[A-Za-z])(?P<rest>(?:/" + _SEGMENT + r"+)+)"),
    ),
    (
        "macOS volume (/Volumes/<volume>)",
        re.compile(
            _LEFT_BOUNDARY
            + r"/Volumes/(?P<name>"
            + _SEGMENT
            + r"+)(?P<rest>(?:/"
            + _SEGMENT
            + r"+)*)"
        ),
    ),
    (
        "Linux removable media (/media/<user>/<volume>)",
        re.compile(
            _LEFT_BOUNDARY
            + r"/media/(?P<name>"
            + _SEGMENT
            + r"+)(?P<rest>(?:/"
            + _SEGMENT
            + r"+)+)"
        ),
    ),
    (
        "Cygwin drive mount (/cygdrive/<drive>)",
        re.compile(
            _LEFT_BOUNDARY + r"/cygdrive/(?P<name>[A-Za-z])(?P<rest>(?:/" + _SEGMENT + r"+)+)"
        ),
    ),
    (
        "Apple Silicon Homebrew prefix (/opt/homebrew)",
        re.compile(_LEFT_BOUNDARY + r"/opt/homebrew(?P<rest>(?:/" + _SEGMENT + r"+)+)"),
    ),
    (
        "home directory shortcut (~/)",
        re.compile(_LEFT_BOUNDARY + r"~/(?P<rest>" + _SEGMENT + r"+(?:/" + _SEGMENT + r"+)*)"),
    ),
)

_URL_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
_CONTINUES_AS_PATTERN = re.compile(r"[\\/]{1,4}[*?\[{(]")

#: Quoted paths may contain spaces (``"C:\\Program Files\\App"``).  They are
#: matched as a whole and validated separately; the quote is the boundary so no
#: lookbehind is needed (``r"C:\..."`` must keep working).
_QUOTED_WINDOWS = re.compile(r"[\"'](?P<path>[A-Za-z]:[\\/][^\"'\n]{2,300})[\"']")
_QUOTED_POSIX = re.compile(
    r"[\"'](?P<path>/(?:Users|home|Volumes|mnt|media|cygdrive|opt/homebrew)/"
    r"[^\"'\n]{2,300})[\"']"
)
_PATTERN_METACHARACTERS = re.compile(r"[<>${}%|*?\[\]()^]")

#: Segments that are documentation placeholders rather than real user names.
_PLACEHOLDER_SEGMENTS: frozenset[str] = frozenset(
    {
        "user",
        "username",
        "user-name",
        "youruser",
        "your-user",
        "your_user",
        "yourusername",
        "your-username",
        "example",
        "examples",
        "sample",
        "samples",
        "placeholder",
        "someone",
        "someuser",
        "name",
        "xxx",
        "xxxx",
        "shared",
        "guest",
    }
)

#: UNC hosts that only appear in documentation.
_PLACEHOLDER_HOSTS: frozenset[str] = frozenset(
    {"localhost", "server", "host", "servername", "example", "server01"}
)

#: Windows segments that mean "this repository is bound to one machine profile".
_PROFILE_SEGMENTS: frozenset[str] = frozenset(
    {
        "users",
        "documents and settings",
        "appdata",
        "program files",
        "program files (x86)",
        "programdata",
        "windows",
    }
)

_TRAILING_JUNK = ".,;:'\"/\\"


@dataclass(frozen=True, slots=True)
class PathHit:
    """One validated hardcoded path occurrence inside a single line."""

    rule_id: str
    raw: str
    normalized: str
    start: int
    end: int
    severity: Severity
    confidence: Confidence
    detail: str


@dataclass(frozen=True, slots=True)
class PathRule:
    rule_id: str
    title: str
    description: str
    remediation: str
    severity: Severity
    confidence: Confidence


RULES: dict[str, PathRule] = {
    PTH_WINDOWS: PathRule(
        rule_id=PTH_WINDOWS,
        title="Hardcoded Windows absolute path",
        description=(
            "The source references a drive-qualified Windows path. Only the machine that "
            "wrote it has that drive layout, so builds, tests and runtime behaviour break on "
            "Linux, macOS and containers."
        ),
        remediation=(
            "Replace the literal with a relative path resolved from the project root, an "
            "environment variable, or a pathlib/os.path join against a configurable base."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    ),
    PTH_MACOS_HOME: PathRule(
        rule_id=PTH_MACOS_HOME,
        title="Hardcoded macOS user directory path",
        description=(
            "The source references an absolute path below /Users/<name>. The path only "
            "exists on the author's Mac and encodes their account name."
        ),
        remediation=(
            "Use a relative path, expanduser('~/...'), or a value loaded from configuration "
            "instead of embedding the developer home directory."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    ),
    PTH_LINUX_HOME: PathRule(
        rule_id=PTH_LINUX_HOME,
        title="Hardcoded Linux user directory path",
        description=(
            "The source references an absolute path below /home/<name>. It only exists on "
            "the author's workstation and leaks their account name."
        ),
        remediation=(
            "Use a relative path or a configured base directory instead of an absolute "
            "home directory literal."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    ),
    PTH_UNC: PathRule(
        rule_id=PTH_UNC,
        title="Hardcoded UNC network share path",
        description=(
            "The source references a UNC share (\\\\host\\share). It depends on a specific "
            "corporate network and name resolution that CI and containers do not have."
        ),
        remediation=(
            "Move the share location into configuration or mount it through an environment "
            "specific volume instead of hardcoding the server and share name."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    ),
    PTH_ENV_BOUND: PathRule(
        rule_id=PTH_ENV_BOUND,
        title="Hardcoded environment bound absolute path",
        description=(
            "The source references an absolute path tied to one environment (WSL drive "
            "mount, removable volume, Homebrew prefix or home shortcut). The path does not "
            "exist in a fresh checkout on another platform."
        ),
        remediation=(
            "Resolve the location at runtime (environment variable, configuration, "
            "expanduser) or use a repository relative path."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
    ),
}


def _inside_url(line: str, start: int) -> bool:
    """True when ``start`` sits inside a URL (``scheme://…`` or ``//host/…``)."""
    prefix = line[:start]
    last_scheme = None
    for match in _URL_SCHEME.finditer(prefix):
        last_scheme = match
    if last_scheme is not None and not re.search(r"[\s\"'`<>]", prefix[last_scheme.end() :]):
        return True
    return prefix.rstrip().endswith("//")


def _continues_as_pattern(line: str, end: int) -> bool:
    """True when the token is followed by ``\\*``, ``/[`` … i.e. a glob/regex."""
    return bool(_CONTINUES_AS_PATTERN.match(line[end : end + 5]))


def _strip_trailing(text: str) -> str:
    return text.rstrip(_TRAILING_JUNK)


def _is_placeholder(segment: str) -> bool:
    value = segment.strip().lower()
    if not value:
        return True
    if value.startswith(("$", "{", "%", "<", "{{", "}}", "[")):
        return True
    if value in _PLACEHOLDER_SEGMENTS:
        return True
    if re.fullmatch(r"x{3,}", value):
        return True
    return "your_" in value or "your-" in value


def _windows_normalized(raw: str) -> str:
    """Collapse JSON/C escaping so ``C:\\\\Users`` and ``C:\\Users`` compare equal."""
    return _strip_trailing(re.sub(r"\\{2,}", r"\\", raw))


def _split_windows(path: str) -> list[str]:
    return [part for part in re.split(r"[\\/]+", path) if part]


def _windows_hit(match: re.Match[str], line: str) -> PathHit | None:
    if _inside_url(line, match.start()) or _continues_as_pattern(line, match.end()):
        return None
    normalized = _windows_normalized(match.group(0))
    segments = _split_windows(normalized)
    if len(segments) < 2 or not re.fullmatch(r"[A-Za-z]:", segments[0]):
        return None
    tail = segments[1:]
    if not tail or _is_placeholder(tail[0]):
        return None
    rule = RULES[PTH_WINDOWS]
    profile = any(segment.lower() in _PROFILE_SEGMENTS for segment in tail)
    return PathHit(
        rule_id=PTH_WINDOWS,
        raw=match.group(0),
        normalized=normalized,
        start=match.start(),
        end=match.end(),
        severity=Severity.HIGH if profile else Severity.MEDIUM,
        confidence=rule.confidence,
        detail="user profile path" if profile else "drive-qualified path",
    )


def _user_home_hit(
    match: re.Match[str],
    line: str,
    rule_id: str,
) -> PathHit | None:
    if _inside_url(line, match.start()) or _continues_as_pattern(line, match.end()):
        return None
    name = match.group("name")
    if _is_placeholder(name) or len(name) < 2:
        return None
    normalized = _strip_trailing(match.group(0))
    if not normalized:
        return None
    depth = len([part for part in normalized.split("/") if part]) - 2
    if depth < 1:
        return None
    rule = RULES[rule_id]
    return PathHit(
        rule_id=rule_id,
        raw=match.group(0),
        normalized=normalized,
        start=match.start(),
        end=match.end(),
        severity=rule.severity,
        confidence=rule.confidence,
        detail=f"home of user '{name}'",
    )


def _unc_hit(match: re.Match[str], line: str) -> PathHit | None:
    if _inside_url(line, match.start()) or _continues_as_pattern(line, match.end()):
        return None
    host = match.group("host")
    share = match.group("share")
    if not host or not share:
        return None
    if _is_placeholder(host) or host.lower() in _PLACEHOLDER_HOSTS:
        return None
    tail = match.group("rest") or ""
    tail_segments = [part for part in re.split(r"\\{2,4}", tail) if part]
    normalized = f"\\\\{host}\\{share}"
    if tail_segments:
        normalized += "\\" + "\\".join(tail_segments)
    normalized = _strip_trailing(normalized)
    rule = RULES[PTH_UNC]
    return PathHit(
        rule_id=PTH_UNC,
        raw=match.group(0),
        normalized=normalized,
        start=match.start(),
        end=match.end(),
        severity=rule.severity,
        confidence=rule.confidence,
        detail=f"UNC share '{share}' on host '{host}'",
    )


def _env_bound_hit(label: str, match: re.Match[str], line: str) -> PathHit | None:
    if _inside_url(line, match.start()) or _continues_as_pattern(line, match.end()):
        return None
    name = match.groupdict().get("name")
    if name is not None and _is_placeholder(name):
        return None
    normalized = _strip_trailing(match.group(0))
    if len(normalized) < 6:
        return None
    rule = RULES[PTH_ENV_BOUND]
    severity = rule.severity
    confidence = rule.confidence
    if label.startswith("home directory shortcut"):
        # ``~/`` is the idiomatic portable form on POSIX shells: a smell, not a bug.
        severity = Severity.LOW
        confidence = Confidence.MEDIUM
    return PathHit(
        rule_id=PTH_ENV_BOUND,
        raw=match.group(0),
        normalized=normalized,
        start=match.start(),
        end=match.end(),
        severity=severity,
        confidence=confidence,
        detail=label,
    )


def _quoted_windows_hit(match: re.Match[str], line: str) -> PathHit | None:
    inner = match.group("path").strip()
    if not inner or _PATTERN_METACHARACTERS.search(inner):
        return None
    if _inside_url(line, match.start("path")):
        return None
    normalized = _windows_normalized(inner)
    segments = _split_windows(normalized)
    if len(segments) < 2 or not re.fullmatch(r"[A-Za-z]:", segments[0]):
        return None
    tail = segments[1:]
    if not tail or any(not part.strip() for part in tail) or _is_placeholder(tail[0]):
        return None
    profile = any(part.lower() in _PROFILE_SEGMENTS for part in tail)
    rule = RULES[PTH_WINDOWS]
    return PathHit(
        rule_id=PTH_WINDOWS,
        raw=inner,
        normalized=normalized,
        start=match.start("path"),
        end=match.end("path"),
        severity=Severity.HIGH if profile else Severity.MEDIUM,
        confidence=rule.confidence,
        detail="user profile path" if profile else "drive-qualified path",
    )


def _quoted_posix_hit(match: re.Match[str], line: str) -> PathHit | None:
    inner = match.group("path").strip()
    if not inner or _PATTERN_METACHARACTERS.search(inner):
        return None
    if _inside_url(line, match.start("path")):
        return None
    parts = [part for part in inner.split("/") if part]
    if len(parts) < 3:
        # ``/Users/developer`` alone is context, not a hardcoded project path.
        return None
    root = parts[0].lower()
    name = parts[1]
    if root == "users":
        rule_id = PTH_MACOS_HOME
        detail = f"home of user '{name}'"
    elif root == "home":
        rule_id = PTH_LINUX_HOME
        detail = f"home of user '{name}'"
    else:
        rule_id = PTH_ENV_BOUND
        detail = _env_bound_label(root)
        if detail is None:
            return None
    single_character_roots = {"mnt", "cygdrive"}
    if _is_placeholder(name) or (len(name) < 2 and root not in single_character_roots):
        return None
    rule = RULES[rule_id]
    return PathHit(
        rule_id=rule_id,
        raw=inner,
        normalized="/" + "/".join(parts),
        start=match.start("path"),
        end=match.end("path"),
        severity=rule.severity,
        confidence=rule.confidence,
        detail=detail,
    )


def _env_bound_label(root: str) -> str | None:
    if root == "mnt":
        return "WSL drive mount (/mnt/<drive>)"
    if root == "volumes":
        return "macOS volume (/Volumes/<volume>)"
    if root == "media":
        return "Linux removable media (/media/<user>/<volume>)"
    if root == "cygdrive":
        return "Cygwin drive mount (/cygdrive/<drive>)"
    if root == "opt":
        return "Apple Silicon Homebrew prefix (/opt/homebrew)"
    return None


def iter_path_hits(line: str) -> list[PathHit]:
    """Return every validated hardcoded path occurrence in ``line``.

    Occurrences are returned in source order and never overlap: the first
    (most specific) rule wins for a given span.
    """
    if not line or len(line) < 6:
        return []
    hits: list[PathHit] = []

    for match in _QUOTED_WINDOWS.finditer(line):
        hit = _quoted_windows_hit(match, line)
        if hit is not None:
            hits.append(hit)

    for match in _QUOTED_POSIX.finditer(line):
        hit = _quoted_posix_hit(match, line)
        if hit is not None:
            hits.append(hit)

    for match in _WINDOWS_TOKEN.finditer(line):
        hit = _windows_hit(match, line)
        if hit is not None:
            hits.append(hit)

    for match in _MACOS_HOME_TOKEN.finditer(line):
        hit = _user_home_hit(match, line, PTH_MACOS_HOME)
        if hit is not None:
            hits.append(hit)

    for match in _LINUX_HOME_TOKEN.finditer(line):
        hit = _user_home_hit(match, line, PTH_LINUX_HOME)
        if hit is not None:
            hits.append(hit)

    for match in _UNC_TOKEN.finditer(line):
        hit = _unc_hit(match, line)
        if hit is not None:
            hits.append(hit)

    for label, pattern in _ENV_BOUND_TOKENS:
        for match in pattern.finditer(line):
            hit = _env_bound_hit(label, match, line)
            if hit is not None:
                hits.append(hit)

    return _deduplicate(hits)


def _deduplicate(hits: list[PathHit]) -> list[PathHit]:
    """Drop overlapping spans, keeping the first (highest priority) match."""
    ordered = sorted(hits, key=lambda hit: (hit.start, -(hit.end - hit.start)))
    result: list[PathHit] = []
    for hit in ordered:
        if any(hit.start < kept.end and kept.start < hit.end for kept in result):
            continue
        result.append(hit)
    return result


__all__ = [
    "ALL_RULES",
    "PTH_ENV_BOUND",
    "PTH_LINUX_HOME",
    "PTH_MACOS_HOME",
    "PTH_UNC",
    "PTH_WINDOWS",
    "RULES",
    "PathHit",
    "PathRule",
    "iter_path_hits",
]
