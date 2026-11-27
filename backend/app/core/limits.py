"""Hard structural limits shared by indexers, scanners and the API.

Values here are contract-level upper bounds. Operational (tunable) limits live in
``app.core.config.Settings``; these constants bound what any configuration is
allowed to produce.
"""

from __future__ import annotations

from typing import Final

# --- API -------------------------------------------------------------------
DEFAULT_PAGE: Final[int] = 1
DEFAULT_PAGE_SIZE: Final[int] = 20
MAX_PAGE_SIZE: Final[int] = 100

# --- Text / evidence -------------------------------------------------------
MAX_PATH_LENGTH: Final[int] = 1024
MAX_TITLE_LENGTH: Final[int] = 200
MAX_DESCRIPTION_LENGTH: Final[int] = 4000
MAX_SNIPPET_LENGTH: Final[int] = 500
MAX_ERROR_MESSAGE_LENGTH: Final[int] = 2000
MAX_COMMIT_MESSAGE_LENGTH: Final[int] = 10000
MAX_URL_LENGTH: Final[int] = 2048

# --- Snapshot / indexing ---------------------------------------------------
MAX_CONCURRENT_SCANS_HARD_LIMIT: Final[int] = 8
MAX_INVENTORY_FILES_HARD_LIMIT: Final[int] = 200_000
MAX_TEXT_BYTES_PER_FILE: Final[int] = 1024 * 1024

#: Directory / file patterns excluded from every scanner by default.
DEFAULT_EXCLUDED_PATTERNS: Final[tuple[str, ...]] = (
    ".git/",
    "node_modules/",
    "vendor/",
    "dist/",
    "build/",
    "target/",
    "obj/",
    "bin/",
    "__pycache__/",
    ".venv/",
    "venv/",
    ".mypy_cache/",
    ".pytest_cache/",
    ".ruff_cache/",
    ".next/",
    ".nuxt/",
    "coverage/",
    "__MACOSX/",
)

#: Extensions treated as binary without content sniffing.
BINARY_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".webp",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".jar",
        ".war",
        ".class",
        ".pyc",
        ".pyo",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".bin",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".mov",
        ".avi",
        ".webm",
        ".sqlite",
        ".db",
        ".lockb",
    }
)

#: Extensions treated as text without content sniffing.
TEXT_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".java",
        ".kt",
        ".kts",
        ".go",
        ".rs",
        ".rb",
        ".php",
        ".cs",
        ".fs",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".hpp",
        ".m",
        ".mm",
        ".swift",
        ".scala",
        ".sh",
        ".bash",
        ".zsh",
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".vbs",
        ".sql",
        ".json",
        ".jsonc",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".properties",
        ".xml",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".sass",
        ".less",
        ".md",
        ".markdown",
        ".rst",
        ".txt",
        ".gradle",
        ".mod",
        ".sum",
        ".lock",
        ".tf",
        ".tfvars",
        ".proto",
        ".graphql",
        ".dockerfile",
        ".makefile",
        ".gitignore",
        ".editorconfig",
    }
)

#: Filenames (case-insensitive) that are always treated as text.
TEXT_FILENAMES: Final[frozenset[str]] = frozenset(
    {
        "dockerfile",
        "makefile",
        "gemfile",
        "procfile",
        "readme",
        "license",
        "notice",
        "changelog",
        "pipfile",
        "rakefile",
        "jenkinsfile",
        ".gitignore",
        ".gitattributes",
        ".dockerignore",
        ".editorconfig",
        ".env",
        ".env.example",
    }
)

__all__ = [
    "BINARY_EXTENSIONS",
    "DEFAULT_EXCLUDED_PATTERNS",
    "DEFAULT_PAGE",
    "DEFAULT_PAGE_SIZE",
    "MAX_COMMIT_MESSAGE_LENGTH",
    "MAX_CONCURRENT_SCANS_HARD_LIMIT",
    "MAX_DESCRIPTION_LENGTH",
    "MAX_ERROR_MESSAGE_LENGTH",
    "MAX_INVENTORY_FILES_HARD_LIMIT",
    "MAX_PAGE_SIZE",
    "MAX_PATH_LENGTH",
    "MAX_SNIPPET_LENGTH",
    "MAX_TEXT_BYTES_PER_FILE",
    "MAX_TITLE_LENGTH",
    "MAX_URL_LENGTH",
    "TEXT_EXTENSIONS",
    "TEXT_FILENAMES",
]
