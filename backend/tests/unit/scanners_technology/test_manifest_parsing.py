"""Manifest parsing: valid, invalid and unreadable manifests."""

from __future__ import annotations

import json

from app.domain.enums import Ecosystem, ManifestKind
from app.domain.scanners.technology import parse_manifest
from tests.factories.builders import make_file_entry
from tests.fakes.fakes import InMemoryFileReader


def parse(path: str, text: str, *, too_large: bool = False):
    entry = make_file_entry(
        path,
        size_bytes=max(1, len(text.encode("utf-8"))),
        line_count=text.count("\n") + 1,
    )
    reader = InMemoryFileReader({path: text}, too_large={path} if too_large else ())
    return parse_manifest(entry, reader)


def test_requirements_counts_dependencies_and_windows_markers() -> None:
    parsed = parse(
        "requirements.txt",
        "# runtime\nfastapi==0.115.0\npython-dotenv  # env\n"
        'pywin32==306; sys_platform == "win32"\n-r dev-requirements.txt\n',
    )
    assert parsed.parsed is True
    assert parsed.kind is ManifestKind.REQUIREMENTS
    assert parsed.manifest.dependency_count == 3
    assert parsed.dependencies == ("fastapi", "python-dotenv", "pywin32")
    assert parsed.gated_dependencies == ("pywin32",)


def test_package_json_separates_production_and_optional() -> None:
    parsed = parse(
        "package.json",
        json.dumps(
            {
                "name": "demo",
                "scripts": {"start": "node index.js", "test": "jest"},
                "dependencies": {"express": "^4"},
                "devDependencies": {"jest": "^29"},
                "optionalDependencies": {"node-windows": "^1"},
            }
        ),
    )
    assert parsed.parsed is True
    assert parsed.dependencies == ("express",)
    assert set(parsed.optional_dependencies) == {"jest", "node-windows"}
    assert parsed.scripts == ("start", "test")
    assert parsed.declares_app_entry is True
    assert parsed.manifest.dependency_count == 3


def test_pyproject_optional_groups_and_scripts() -> None:
    parsed = parse(
        "pyproject.toml",
        (
            "[project]\n"
            'name = "demo"\n'
            'dependencies = ["fastapi>=0.115", "pydantic"]\n'
            "[project.optional-dependencies]\n"
            'dev = ["pytest"]\n'
            "[project.scripts]\n"
            'demo = "demo.cli:main"\n'
        ),
    )
    assert parsed.parsed is True
    assert set(parsed.dependencies) == {"fastapi", "pydantic"}
    assert parsed.optional_dependencies == ("pytest",)
    assert parsed.scripts == ("demo",)
    assert parsed.declares_app_entry is True
    assert parsed.declares_library is False


def test_pom_dependencies_packaging_and_plugin() -> None:
    parsed = parse(
        "pom.xml",
        (
            "<project><modelVersion>4.0.0</modelVersion>"
            "<packaging>jar</packaging>"
            "<dependencies>"
            "<dependency><groupId>org.springframework.boot</groupId>"
            "<artifactId>spring-boot-starter-web</artifactId></dependency>"
            "</dependencies>"
            "<build><plugins><plugin><artifactId>spring-boot-maven-plugin</artifactId>"
            "</plugin></plugins></build></project>"
        ),
    )
    assert parsed.parsed is True
    assert parsed.dependencies == ("org.springframework.boot:spring-boot-starter-web",)
    assert parsed.detail("packaging") == "jar"
    assert parsed.declares_app_entry is True


def test_csproj_exposes_target_framework_and_output_type() -> None:
    parsed = parse(
        "Demo.csproj",
        (
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
            "<OutputType>WinExe</OutputType>"
            "<TargetFrameworks>net8.0;net8.0-windows</TargetFrameworks>"
            "<UseWPF>true</UseWPF>"
            "</PropertyGroup><ItemGroup>"
            '<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />'
            "</ItemGroup></Project>"
        ),
    )
    assert parsed.parsed is True
    assert parsed.manifest.ecosystem is Ecosystem.DOTNET
    assert parsed.detail("OutputType") == "WinExe"
    assert parsed.detail("TargetFrameworks") == "net8.0;net8.0-windows"
    assert parsed.detail("UseWPF") == "true"
    assert parsed.dependencies == ("newtonsoft.json",)


def test_cargo_target_gated_windows_dependency() -> None:
    parsed = parse(
        "Cargo.toml",
        (
            '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
            '[dependencies]\nserde = "1"\noptional_dep = { version = "1", optional = true }\n\n'
            "[target.'cfg(windows)'.dependencies]\nwindows-sys = \"0.52\"\n"
        ),
    )
    assert parsed.parsed is True
    assert parsed.dependencies == ("serde",)
    assert parsed.optional_dependencies == ("optional_dep",)
    assert parsed.gated_dependencies == ("windows-sys",)


def test_go_mod_require_block() -> None:
    parsed = parse(
        "go.mod",
        "module example.com/demo\n\ngo 1.22\n\nrequire (\n"
        "\tgithub.com/gin-gonic/gin v1.10.0\n\tgolang.org/x/sys v0.20.0\n)\n",
    )
    assert parsed.parsed is True
    assert parsed.dependencies == ("github.com/gin-gonic/gin", "golang.org/x/sys")
    assert parsed.manifest.dependency_count == 2


def test_compose_environment_and_images() -> None:
    parsed = parse(
        "docker-compose.yml",
        (
            "services:\n"
            "  api:\n"
            "    image: postgres:16\n"
            "    platform: linux/amd64\n"
            "    environment:\n"
            "      - DATABASE_URL=postgres://localhost/db\n"
            "      REDIS_URL: redis://cache:6379\n"
            "    command: python -m app\n"
        ),
    )
    assert parsed.parsed is True
    assert parsed.kind is ManifestKind.COMPOSE
    assert parsed.detail("images") == "postgres:16"
    assert parsed.detail("platforms") == "linux/amd64"
    assert parsed.detail("environment") == "DATABASE_URL,REDIS_URL"
    assert parsed.declares_app_entry is True


def test_dockerfile_base_images_and_command() -> None:
    parsed = parse(
        "Dockerfile",
        'FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nCMD ["python", "-m", "app"]\n',
    )
    assert parsed.parsed is True
    assert parsed.kind is ManifestKind.DOCKERFILE
    assert parsed.detail("base_images") == "python:3.12-slim"
    assert parsed.detail("has_command") == "true"
    assert parsed.manifest.dependency_count is None


def test_invalid_json_is_reported() -> None:
    parsed = parse("package.json", '{"name": "demo",')
    assert parsed.parsed is False
    assert parsed.manifest.parse_error is not None
    assert parsed.manifest.dependency_count is None


def test_xml_doctype_is_rejected() -> None:
    parsed = parse(
        "pom.xml",
        '<!DOCTYPE project [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<project><artifactId>&xxe;</artifactId></project>",
    )
    assert parsed.parsed is False
    assert parsed.manifest.parse_error is not None


def test_unreadable_manifest_is_not_silently_parsed() -> None:
    parsed = parse("requirements.txt", "fastapi\n", too_large=True)
    assert parsed.parsed is False
    assert parsed.manifest.parse_error is not None
    assert "could not be read" in parsed.manifest.parse_error


def test_unknown_manifest_name_is_reported() -> None:
    entry = make_file_entry("deps.weird", size_bytes=4, line_count=1)
    parsed = parse_manifest(entry, InMemoryFileReader({"deps.weird": "a\n"}))
    assert parsed.parsed is False
    assert parsed.manifest.parse_error == "unrecognised manifest name"
