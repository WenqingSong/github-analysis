"""Canned GitHub REST payloads shaped like the real API responses."""

from __future__ import annotations

from typing import Any

COMMIT_SHA = "0123456789abcdef0123456789abcdef01234567"
COMMIT_DATE = "2026-01-01T12:00:00Z"


def repo_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": 424242,
        "name": "demo-service",
        "full_name": "acme/demo-service",
        "owner": {"login": "acme", "type": "Organization"},
        "private": False,
        "visibility": "public",
        "archived": False,
        "fork": False,
        "default_branch": "main",
        "description": "Fixture repository",
        "language": "Python",
        "license": {"key": "mit", "spdx_id": "MIT", "name": "MIT License"},
        "stargazers_count": 7,
        "forks_count": 3,
        "size": 128,
        "html_url": "https://github.com/acme/demo-service",
    }
    payload.update(overrides)
    return payload


def commit_payload(
    *,
    sha: str = COMMIT_SHA,
    date: str = COMMIT_DATE,
    message: str = "Initial commit",
    author_name: str = "Fixture Author",
    login: str = "fixture-author",
) -> dict[str, Any]:
    return {
        "sha": sha,
        "commit": {
            "message": message,
            "author": {"name": author_name, "date": date, "email": "author@example.com"},
            "committer": {"name": "Committer", "date": date, "email": "committer@example.com"},
        },
        "author": {"login": login},
        "html_url": f"https://github.com/acme/demo-service/commit/{sha}",
    }


def commits_payload(**kwargs: Any) -> list[dict[str, Any]]:
    return [commit_payload(**kwargs)]


def archive_route_url(
    sha: str = COMMIT_SHA, *, owner: str = "acme", name: str = "demo-service"
) -> str:
    return f"https://codeload.github.com/{owner}/{name}/zip/{sha}"


def metadata_route_url(*, owner: str = "acme", name: str = "demo-service") -> str:
    return f"https://api.github.com/repos/{owner}/{name}"


def commits_route_url(*, owner: str = "acme", name: str = "demo-service") -> str:
    return f"https://api.github.com/repos/{owner}/{name}/commits"


def commit_by_sha_route_url(
    sha: str = COMMIT_SHA, *, owner: str = "acme", name: str = "demo-service"
) -> str:
    return f"{commits_route_url(owner=owner, name=name)}/{sha}"


__all__ = [
    "COMMIT_DATE",
    "COMMIT_SHA",
    "archive_route_url",
    "commit_by_sha_route_url",
    "commit_payload",
    "commits_payload",
    "commits_route_url",
    "metadata_route_url",
    "repo_payload",
]
