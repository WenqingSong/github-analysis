"""Cross-cutting security helpers that every layer may import (BE-FIX-03).

The only member is the shared path sanitiser used to keep credential-shaped file
names out of everything that leaves the process. It lives in ``app.domain`` so
that scanners, persistence adapters and export/AI code can all reuse one rule
without introducing a circular dependency.
"""

from app.domain.security.paths import PathSanitizer, sanitize_path

__all__ = ["PathSanitizer", "sanitize_path"]
