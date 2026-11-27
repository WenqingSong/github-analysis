"""Strict GitHub URL normalisation.

The user supplied string is never used for network I/O. It is parsed, every
component is validated, and a :class:`RepositoryRef` is rebuilt from the
validated owner/name, so the request target can only ever be
``https://github.com/<owner>/<repo>``.
"""

from __future__ import annotations

import re
from typing import Final
from urllib.parse import urlsplit

from app.core.errors import AppError, ErrorCode
from app.core.limits import MAX_URL_LENGTH
from app.domain.enums import RepositoryProviderName
from app.domain.models.repository import RepositoryRef

#: Hosts that serve GitHub repository pages. ``www`` is accepted and normalised
#: away; every other host (including lookalikes) is rejected.
GITHUB_WEB_HOSTS: Final[frozenset[str]] = frozenset({"github.com", "www.github.com"})
CANONICAL_HOST: Final[str] = "github.com"

_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_WINDOWS_DRIVE_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z]:")
_CONTROL_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")
_MAX_NAME_LENGTH: Final[int] = 100


def _invalid(reason: str) -> AppError:
    return AppError(
        ErrorCode.INVALID_REPOSITORY_URL,
        "Repository URL is invalid",
        details={"reason": reason},
    )


def _unsupported(host: str) -> AppError:
    return AppError(
        ErrorCode.UNSUPPORTED_PROVIDER,
        "Only public GitHub repositories are supported",
        details={"reason": "unsupported_host", "host": host[:64]},
    )


def _strip_git_suffix(name: str) -> str:
    if name.lower().endswith(".git"):
        return name[:-4]
    return name


def _validate_repo_segment(segment: str, *, field: str) -> str:
    lowered = segment.lower()
    if not lowered or len(lowered) > _MAX_NAME_LENGTH:
        raise _invalid(f"invalid_{field}")
    if _WINDOWS_DRIVE_RE.match(lowered):
        raise _invalid(f"invalid_{field}")
    if not _NAME_RE.fullmatch(lowered):
        raise _invalid(f"invalid_{field}")
    return lowered


def parse_github_url(url: str) -> RepositoryRef:
    """Validate and normalise a GitHub repository URL.

    Raises:
        AppError: ``INVALID_REPOSITORY_URL`` for malformed/non-HTTPS/credential
            bearing/over-long URLs, ``UNSUPPORTED_PROVIDER`` for other hosts.
    """
    if not isinstance(url, str):
        raise _invalid("url_must_be_a_string")
    if not url or url != url.strip():
        raise _invalid("url_must_not_be_empty_or_padded")
    if len(url) > MAX_URL_LENGTH:
        raise _invalid("url_too_long")
    if _CONTROL_RE.search(url) or any(char.isspace() for char in url):
        raise _invalid("url_contains_whitespace")
    if "?" in url or "#" in url:
        raise _invalid("url_has_query_or_fragment")

    try:
        split = urlsplit(url)
    except ValueError as exc:
        raise _invalid("url_not_parsable") from exc

    if not split.scheme:
        raise _invalid("url_not_absolute")
    if "@" in split.netloc:
        raise _invalid("url_contains_credentials")
    try:
        port = split.port
    except ValueError as exc:
        raise _invalid("url_port_invalid") from exc
    if port is not None:
        raise _invalid("url_has_explicit_port")

    host = (split.hostname or "").lower()
    if not host:
        raise _invalid("url_missing_host")
    if not host.isascii():
        raise _invalid("url_host_not_ascii")
    if host not in GITHUB_WEB_HOSTS:
        raise _unsupported(host)
    if split.scheme.lower() != "https":
        raise _invalid("url_must_use_https")

    raw_path = split.path
    if "%" in raw_path:
        raise _invalid("url_percent_encoded")
    if "\\" in raw_path:
        raise _invalid("url_backslash")
    if not raw_path.startswith("/"):
        raise _invalid("url_missing_path")

    trimmed = raw_path[1:]
    if trimmed.endswith("/"):
        trimmed = trimmed[:-1]
    segments = trimmed.split("/")
    if len(segments) != 2:
        raise _invalid("url_not_a_repository_root")

    owner_segment, name_segment = segments
    if any(segment in {"", ".", ".."} for segment in (owner_segment, name_segment)):
        raise _invalid("url_path_traversal")

    owner = _validate_repo_segment(owner_segment, field="owner")
    name = _validate_repo_segment(_strip_git_suffix(name_segment), field="name")
    if name in {".", ".."}:
        raise _invalid("invalid_name")

    return RepositoryRef(
        provider=RepositoryProviderName.GITHUB,
        owner=owner,
        name=name,
        canonical_url=f"https://{CANONICAL_HOST}/{owner}/{name}",
    )


__all__ = ["CANONICAL_HOST", "GITHUB_WEB_HOSTS", "parse_github_url"]
