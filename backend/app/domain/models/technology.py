"""Technology stack detection results."""

from __future__ import annotations

from pydantic import Field, model_validator

from app.domain.enums import Confidence, Ecosystem, ManifestKind, ProjectKind, TechnologyKind
from app.domain.models.common import (
    DomainModel,
    PosixRelativePath,
    RelativeDirPath,
    UtcDateTime,
)


class Technology(DomainModel):
    name: str = Field(min_length=1, max_length=100)
    kind: TechnologyKind
    version: str | None = Field(default=None, max_length=64)
    evidence_paths: tuple[PosixRelativePath, ...] = ()
    confidence: Confidence = Confidence.MEDIUM


class DependencyManifest(DomainModel):
    path: PosixRelativePath
    ecosystem: Ecosystem
    kind: ManifestKind
    parsed: bool = True
    dependency_count: int | None = Field(default=None, ge=0)
    parse_error: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def _check_parse_state(self) -> DependencyManifest:
        if self.parsed and self.parse_error is not None:
            raise ValueError("parsed manifests must not carry parse_error")
        if not self.parsed and self.parse_error is None:
            raise ValueError("unparsed manifests must declare parse_error")
        if not self.parsed and self.dependency_count is not None:
            raise ValueError("unparsed manifests cannot declare dependency_count")
        return self


class DetectedProject(DomainModel):
    """A project root discovered inside the snapshot."""

    name: str = Field(min_length=1, max_length=200)
    root_path: RelativeDirPath = ""
    kind: ProjectKind = ProjectKind.UNKNOWN
    languages: tuple[str, ...] = ()
    technologies: tuple[Technology, ...] = ()
    manifests: tuple[DependencyManifest, ...] = ()
    entrypoints: tuple[PosixRelativePath, ...] = ()
    is_monorepo_member: bool = False

    @property
    def manifest_paths(self) -> tuple[str, ...]:
        return tuple(manifest.path for manifest in self.manifests)


class TechnologyProfile(DomainModel):
    """Aggregate view that can express every required repository shape."""

    projects: tuple[DetectedProject, ...] = ()
    primary_language: str | None = Field(default=None, max_length=100)
    is_monorepo: bool = False
    is_multi_language: bool = False
    is_documentation_only: bool = False
    is_library_only: bool = False
    has_known_technology: bool = False
    detector_version: str = Field(default="1.0.0", max_length=32)
    detected_at: UtcDateTime

    @model_validator(mode="after")
    def _check_profile(self) -> TechnologyProfile:
        if self.is_documentation_only and self.has_known_technology:
            raise ValueError("documentation-only repositories cannot report known technology")
        if self.is_monorepo and not self.projects:
            raise ValueError("monorepo profile requires at least one detected project")
        if self.is_multi_language:
            languages = {lang for project in self.projects for lang in project.languages}
            if len(languages) < 2:
                raise ValueError("is_multi_language requires at least two distinct languages")
        return self

    @property
    def project_count(self) -> int:
        return len(self.projects)

    @property
    def all_technologies(self) -> tuple[Technology, ...]:
        seen: dict[str, Technology] = {}
        for project in self.projects:
            for technology in project.technologies:
                key = f"{technology.kind.value}:{technology.name.lower()}"
                seen.setdefault(key, technology)
        return tuple(seen.values())

    @property
    def manifests(self) -> tuple[DependencyManifest, ...]:
        return tuple(manifest for project in self.projects for manifest in project.manifests)


__all__ = ["DependencyManifest", "DetectedProject", "Technology", "TechnologyProfile"]
