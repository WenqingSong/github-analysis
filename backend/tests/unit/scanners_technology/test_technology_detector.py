"""Technology detector: required repository shapes and ecosystems."""

from __future__ import annotations

import inspect
import json

from app.domain.enums import Ecosystem, ManifestKind, ProjectKind
from app.domain.ports.scanner import TechnologyDetector
from app.domain.scanners.technology import DefaultTechnologyDetector
from tests.unit.scanners_technology.repo_fixture import build_repo, detect_profile

NODE_APPLICATION = {
    "README.md": (
        "# Storefront\n\n"
        "## Installation\n\n```bash\nnpm ci\n```\n\n"
        "## Run\n\n```bash\nnpm start\n```\n"
    ),
    "package.json": json.dumps(
        {
            "name": "storefront",
            "version": "1.0.0",
            "scripts": {"start": "node dist/index.js", "build": "tsc"},
            "dependencies": {"express": "^4.19.0", "react": "^18.2.0"},
            "devDependencies": {"typescript": "^5.4.0"},
        }
    ),
    "package-lock.json": "{}",
    "tsconfig.json": json.dumps({"compilerOptions": {"strict": True}}),
    "src/index.ts": "console.log('boot');\n",
    "src/app.ts": "export const app = 1;\n",
}

PYTHON_APPLICATION = {
    "README.md": "# Service\n\n## Install\n\npip install -r requirements.txt\n\n## Run\n\nuvicorn app.main:app\n",
    "requirements.txt": "fastapi==0.115.0\nuvicorn==0.30.0\n",
    "app/__init__.py": "",
    "app/main.py": "app = object()\n",
}

JAVA_APPLICATION = {
    "pom.xml": (
        "<project><modelVersion>4.0.0</modelVersion>"
        "<groupId>com.example</groupId><artifactId>demo</artifactId>"
        "<packaging>jar</packaging>"
        "<dependencies><dependency><groupId>org.springframework.boot</groupId>"
        "<artifactId>spring-boot-starter-web</artifactId></dependency></dependencies>"
        "<build><plugins><plugin><groupId>org.springframework.boot</groupId>"
        "<artifactId>spring-boot-maven-plugin</artifactId></plugin></plugins></build>"
        "</project>"
    ),
    "src/main/java/com/example/Application.java": (
        "package com.example;\n"
        "public class Application {\n"
        "    public static void main(String[] args) {\n"
        '        System.out.println("boot");\n'
        "    }\n"
        "}\n"
    ),
}

GO_APPLICATION = {
    "go.mod": "module example.com/demo\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0\n",
    "main.go": 'package main\n\nfunc main() {\n\tprintln("boot")\n}\n',
}

RUST_APPLICATION = {
    "Cargo.toml": (
        '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
        '[[bin]]\nname = "demo"\npath = "src/main.rs"\n\n'
        '[dependencies]\naxum = "0.7"\n'
    ),
    "src/main.rs": 'fn main() {\n    println!("boot");\n}\n',
}

DOTNET_APPLICATION = {
    "Demo.csproj": (
        '<Project Sdk="Microsoft.NET.Sdk">'
        "<PropertyGroup><OutputType>Exe</OutputType>"
        "<TargetFramework>net8.0</TargetFramework></PropertyGroup>"
        '<ItemGroup><PackageReference Include="Microsoft.AspNetCore.OpenApi" Version="8.0.0" />'
        "</ItemGroup></Project>"
    ),
    "Program.cs": "var builder = WebApplication.CreateBuilder(args);\nbuilder.Build().Run();\n",
}


def test_full_node_application() -> None:
    profile = detect_profile(build_repo(NODE_APPLICATION))
    assert len(profile.projects) == 1
    project = profile.projects[0]
    assert project.kind is ProjectKind.APPLICATION
    assert project.languages == ("TypeScript",)
    assert project.root_path == ""
    assert project.is_monorepo_member is False
    assert [manifest.kind for manifest in project.manifests] == [ManifestKind.PACKAGE_JSON]
    assert project.manifests[0].parsed is True
    assert project.manifests[0].dependency_count == 3
    assert project.entrypoints == ("package.json",)
    technology_names = {technology.name for technology in project.technologies}
    assert {"TypeScript", "npm", "Express", "React"} <= technology_names
    assert profile.primary_language == "TypeScript"
    assert profile.is_monorepo is False
    assert profile.is_multi_language is False
    assert profile.is_documentation_only is False
    assert profile.is_library_only is False
    assert profile.has_known_technology is True


def test_full_python_application() -> None:
    profile = detect_profile(build_repo(PYTHON_APPLICATION))
    project = profile.projects[0]
    assert project.kind is ProjectKind.APPLICATION
    assert project.languages == ("Python",)
    assert project.manifests[0].ecosystem is Ecosystem.PYTHON
    assert project.manifests[0].dependency_count == 2
    assert "app/main.py" in project.entrypoints
    assert "FastAPI" in {technology.name for technology in project.technologies}
    assert profile.primary_language == "Python"


def test_java_maven_application() -> None:
    profile = detect_profile(build_repo(JAVA_APPLICATION))
    project = profile.projects[0]
    assert project.kind is ProjectKind.APPLICATION
    assert project.languages == ("Java",)
    assert project.manifests[0].kind is ManifestKind.POM
    assert project.manifests[0].parsed is True
    names = {technology.name for technology in project.technologies}
    assert {"Java", "Maven", "Spring Boot"} <= names
    assert "src/main/java/com/example/Application.java" in project.entrypoints


def test_go_application() -> None:
    profile = detect_profile(build_repo(GO_APPLICATION))
    project = profile.projects[0]
    assert project.languages == ("Go",)
    assert project.kind is ProjectKind.APPLICATION
    assert project.manifests[0].kind is ManifestKind.GO_MOD
    assert project.manifests[0].dependency_count == 1
    assert "main.go" in project.entrypoints


def test_rust_binary() -> None:
    profile = detect_profile(build_repo(RUST_APPLICATION))
    project = profile.projects[0]
    assert project.languages == ("Rust",)
    assert project.kind is ProjectKind.APPLICATION
    assert project.manifests[0].kind is ManifestKind.CARGO
    assert "src/main.rs" in project.entrypoints


def test_dotnet_application() -> None:
    profile = detect_profile(build_repo(DOTNET_APPLICATION))
    project = profile.projects[0]
    assert project.languages == ("C#",)
    assert project.kind is ProjectKind.APPLICATION
    assert project.manifests[0].kind is ManifestKind.CSPROJ
    assert "Program.cs" in project.entrypoints
    assert "NuGet" in {technology.name for technology in project.technologies}


def test_rust_library_without_explicit_lib_section() -> None:
    """``src/lib.rs`` alone makes a Cargo package a library, not an app."""
    repo = build_repo(
        {
            "Cargo.toml": '[package]\nname = "mylib"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1"\n',
            "src/lib.rs": "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
        }
    )
    profile = detect_profile(repo)
    project = profile.projects[0]
    assert project.kind is ProjectKind.LIBRARY
    assert project.entrypoints == ()
    assert profile.is_library_only is True


def test_rust_binary_next_to_library_is_an_application() -> None:
    repo = build_repo(
        {
            "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\n',
            "src/lib.rs": "pub fn shared() {}\n",
            "src/main.rs": 'fn main() {\n    println!("hi");\n}\n',
        }
    )
    profile = detect_profile(repo)
    project = profile.projects[0]
    assert project.kind is ProjectKind.APPLICATION
    assert "src/main.rs" in project.entrypoints


def test_documentation_only_repository() -> None:
    repo = build_repo(
        {
            "README.md": "# Handbook\n",
            "docs/guide.md": "# Guide\n",
            "docs/architecture.rst": "Guide\n=====\n",
            "LICENSE": "MIT\n",
            "assets/logo.png": "\x89PNG",
        },
        binary=("assets/logo.png",),
    )
    profile = detect_profile(repo)
    assert profile.is_documentation_only is True
    assert profile.has_known_technology is False
    assert profile.primary_language is None
    assert profile.is_monorepo is False
    assert [project.kind for project in profile.projects] == [ProjectKind.DOCUMENTATION]


def test_library_only_repository() -> None:
    repo = build_repo(
        {
            "pyproject.toml": (
                '[project]\nname = "mylib"\nversion = "0.1.0"\ndependencies = ["attrs>=23"]\n'
            ),
            "src/mylib/__init__.py": "__all__ = []\n",
            "src/mylib/core.py": "def add(a, b):\n    return a + b\n",
            "tests/test_core.py": "def test_add():\n    assert True\n",
        }
    )
    profile = detect_profile(repo)
    project = profile.projects[0]
    assert project.kind is ProjectKind.LIBRARY
    assert profile.is_library_only is True
    assert profile.has_known_technology is True
    assert project.entrypoints == ()


def test_same_language_monorepo_is_still_a_monorepo() -> None:
    repo = build_repo(
        {
            "README.md": "# Workspace\n",
            "packages/web/package.json": json.dumps({"name": "web", "main": "index.js"}),
            "packages/web/index.js": "module.exports = {};\n",
            "packages/api/package.json": json.dumps({"name": "api", "main": "index.js"}),
            "packages/api/index.js": "module.exports = {};\n",
        }
    )
    profile = detect_profile(repo)
    assert profile.is_monorepo is True
    assert profile.is_multi_language is False
    assert len(profile.projects) == 2
    assert {project.name for project in profile.projects} == {"web", "api"}
    assert all(project.is_monorepo_member for project in profile.projects)
    assert all(project.languages == ("JavaScript",) for project in profile.projects)


def test_multi_language_monorepo() -> None:
    repo = build_repo(
        {
            "README.md": "# Platform\n",
            "backend/requirements.txt": "fastapi\n",
            "backend/app/main.py": "app = object()\n",
            "frontend/package.json": json.dumps({"name": "frontend", "scripts": {"dev": "vite"}}),
            "frontend/src/main.tsx": "export const App = () => null;\n",
        }
    )
    profile = detect_profile(repo)
    assert profile.is_monorepo is True
    assert profile.is_multi_language is True
    assert {project.languages for project in profile.projects} == {("Python",), ("TypeScript",)}
    assert profile.primary_language in {"Python", "TypeScript"}


def test_multiple_independent_subprojects() -> None:
    repo = build_repo(
        {
            "services/api/go.mod": "module api\n",
            "services/api/main.go": "package main\n\nfunc main() {}\n",
            "services/worker/requirements.txt": "celery\n",
            "services/worker/worker.py": "print('work')\n",
            "tools/cli/Cargo.toml": '[package]\nname = "cli"\nversion = "0.1.0"\n',
            "tools/cli/src/main.rs": "fn main() {}\n",
        }
    )
    profile = detect_profile(repo)
    assert profile.is_monorepo is True
    assert len(profile.projects) == 3
    assert {project.root_path for project in profile.projects} == {
        "services/api",
        "services/worker",
        "tools/cli",
    }
    assert profile.is_multi_language is True


def test_container_and_shell_project() -> None:
    repo = build_repo(
        {
            "Dockerfile": 'FROM python:3.12-slim\nCMD ["python", "-m", "http.server"]\n',
            "docker-compose.yml": (
                "services:\n  api:\n    build: .\n    environment:\n      - APP_ENV=dev\n"
            ),
            "run.sh": "#!/usr/bin/env bash\npython -m http.server\n",
        }
    )
    profile = detect_profile(repo)
    project = profile.projects[0]
    assert project.languages == ("Shell",)
    assert project.kind is ProjectKind.SERVICE
    names = {technology.name for technology in project.technologies}
    assert {"Docker", "Docker Compose"} <= names


def test_unknown_technology_repository() -> None:
    repo = build_repo({"data/values.csv": "a,b\n1,2\n"})
    profile = detect_profile(repo)
    assert profile.projects == ()
    assert profile.has_known_technology is False
    assert profile.is_documentation_only is False
    assert profile.primary_language is None


def test_unparsable_manifest_is_reported_not_raised() -> None:
    repo = build_repo(
        {
            "README.md": "# Broken\n",
            "package.json": '{"name": "broken",',
            "index.js": "console.log('x');\n",
            "package-lock.json": "{}",
        }
    )
    profile = detect_profile(repo)
    project = profile.projects[0]
    manifest = project.manifests[0]
    assert manifest.parsed is False
    assert manifest.parse_error is not None
    assert manifest.dependency_count is None
    assert project.languages == ("JavaScript",)


def test_unreadable_manifest_degrades_gracefully() -> None:
    repo = build_repo(
        {"README.md": "# App\n", "package.json": '{"name": "app"}', "index.js": "x\n"},
        too_large=("package.json",),
    )
    profile = detect_profile(repo)
    project = profile.projects[0]
    manifest = project.manifests[0]
    assert manifest.parsed is False
    assert manifest.parse_error is not None
    assert manifest.dependency_count is None
    assert project.languages == ("JavaScript",)


def test_profile_is_deterministic() -> None:
    detector = DefaultTechnologyDetector()
    repo = build_repo(NODE_APPLICATION)
    first = detector.detect(repo.inventory, repo.reader)
    second = detector.detect(repo.inventory, repo.reader)
    assert first.projects == second.projects
    assert first.primary_language == second.primary_language
    assert first.is_multi_language == second.is_multi_language


def test_detector_implements_frozen_port() -> None:
    detector = DefaultTechnologyDetector()
    assert isinstance(detector, TechnologyDetector)
    assert detector.detector_id == "technology"
    assert detector.version == "1.0.0"


def test_detector_input_has_no_github_metadata() -> None:
    """Completeness must not depend on GitHub's primary_language field."""
    parameters = list(inspect.signature(DefaultTechnologyDetector.detect).parameters)
    assert parameters == ["self", "inventory", "reader"]
