"""URL normalisation and hostile URL rejection (spec §5.1 / test item 1)."""

from __future__ import annotations

import pytest

from app.core.errors import AppError, ErrorCode
from app.domain.enums import RepositoryProviderName
from app.domain.models.repository import RepositoryRef
from app.domain.ports.repository import RepositoryProvider
from app.infrastructure.providers.github import GitHubProvider
from app.infrastructure.providers.url import parse_github_url


@pytest.mark.parametrize(
    ("url", "owner", "name"),
    [
        ("https://github.com/acme/demo", "acme", "demo"),
        ("https://github.com/acme/demo.git", "acme", "demo"),
        ("https://github.com/acme/demo/", "acme", "demo"),
        ("https://github.com/Acme/Demo", "acme", "demo"),
        ("HTTPS://GitHub.com/ACME/DEMO", "acme", "demo"),
        ("https://www.github.com/acme/demo", "acme", "demo"),
        ("https://github.com/acme.py/demo_service", "acme.py", "demo_service"),
        ("https://github.com/acme/demo-service-2.0", "acme", "demo-service-2.0"),
    ],
)
def test_valid_github_urls_are_normalised(url: str, owner: str, name: str) -> None:
    ref = parse_github_url(url)

    assert isinstance(ref, RepositoryRef)
    assert ref.provider is RepositoryProviderName.GITHUB
    assert ref.owner == owner
    assert ref.name == name
    assert ref.canonical_url == f"https://github.com/{owner}/{name}"
    assert ref.full_name == f"{owner}/{name}"


def test_provider_satisfies_the_frozen_repository_provider_port() -> None:
    provider = GitHubProvider.__new__(GitHubProvider)

    assert isinstance(provider, RepositoryProvider)
    assert provider.provider is RepositoryProviderName.GITHUB


def test_validate_url_is_synchronous_and_uses_normalisation() -> None:
    provider = GitHubProvider.__new__(GitHubProvider)  # no client needed for URL work

    ref = provider.validate_url("https://github.com/Acme/Demo.git/")

    assert ref.canonical_url == "https://github.com/acme/demo"


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/acme/demo",
        "ftp://github.com/acme/demo",
        "github.com/acme/demo",
        "//github.com/acme/demo",
        "https://user:pass@github.com/acme/demo",
        "https://github.com:443/acme/demo",
        "https://github.com:8443/acme/demo",
        "https://github.com:abc/acme/demo",
        "https://github.com/acme",
        "https://github.com/",
        "https://github.com",
        "https://github.com/acme/demo/tree/main",
        "https://github.com/acme/demo/issues",
        "https://github.com/acme/../etc",
        "https://github.com/acme/%2e%2e/demo",
        "https://github.com/acme/demo%2Fetc",
        "https://github.com/acme\\demo",
        "https://github.com/acme/demo?tab=readme",
        "https://github.com/acme/demo#readme",
        "https://github.com//demo",
        "https://github.com/acme//demo",
        " https://github.com/acme/demo",
        "https://github.com/acme/demo ",
        "https://github.com/acme/demo\n",
        "https://github.com/acme/.git",
        "",
    ],
)
def test_malicious_or_malformed_urls_are_rejected(url: str) -> None:
    with pytest.raises(AppError) as error:
        parse_github_url(url)

    assert error.value.code is ErrorCode.INVALID_REPOSITORY_URL
    if url.strip():
        assert url not in str(error.value.details)


@pytest.mark.parametrize(
    "url",
    [
        "https://gitlab.com/acme/demo",
        "https://bitbucket.org/acme/demo",
        "https://github.com.evil.com/acme/demo",
        "https://evilgithub.com/acme/demo",
        "https://notgithub.com/acme/demo",
        "https://github.com./acme/demo",
        "https://xn--github-9t0b.com/acme/demo",
    ],
)
def test_non_github_hosts_are_unsupported(url: str) -> None:
    with pytest.raises(AppError) as error:
        parse_github_url(url)

    assert error.value.code is ErrorCode.UNSUPPORTED_PROVIDER


def test_credentials_in_url_are_never_echoed() -> None:
    with pytest.raises(AppError) as error:
        parse_github_url("https://ghp_secrettoken@github.com/acme/demo")

    assert error.value.code is ErrorCode.INVALID_REPOSITORY_URL
    assert "ghp_secrettoken" not in str(error.value)
    assert "ghp_secrettoken" not in str(error.value.details)


def test_non_ascii_host_is_rejected() -> None:
    with pytest.raises(AppError) as error:
        parse_github_url("https://gíthub.com/acme/demo")

    assert error.value.code is ErrorCode.INVALID_REPOSITORY_URL


def test_over_long_url_is_rejected() -> None:
    with pytest.raises(AppError) as error:
        parse_github_url("https://github.com/" + "a" * 3000 + "/demo")

    assert error.value.code is ErrorCode.INVALID_REPOSITORY_URL


def test_non_string_input_is_rejected() -> None:
    with pytest.raises(AppError) as error:
        parse_github_url(None)  # type: ignore[arg-type]

    assert error.value.code is ErrorCode.INVALID_REPOSITORY_URL
