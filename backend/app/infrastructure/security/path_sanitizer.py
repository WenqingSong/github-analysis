"""Construction of the shared :class:`PathSanitizer` (BE-FIX-03).

The sanitiser needs a :class:`~app.domain.ports.support.Redactor`, which is an
infrastructure concern (HMAC key + the BE-04 credential patterns). Two ways to
obtain one exist:

* :func:`build_path_sanitizer` - bind the application redactor (used by
  composition-level callers and by tests that want a deterministic key);
* :func:`default_path_sanitizer` - process-level fallback used by adapters that
  have no access to ``Settings`` (persistence). ``Redactor.redact`` is key
  independent and ``hash_secret`` is never called through a path sanitiser, so
  the fallback uses a random, process-local key that is never persisted or
  logged.
"""

from __future__ import annotations

import secrets
import threading

from app.domain.ports.support import Redactor
from app.domain.security.paths import PathSanitizer
from app.infrastructure.security.redactor import HmacRedactor

#: Bytes of the random key used by the fallback redactor (32 bytes = 256 bits).
_FALLBACK_KEY_BYTES = 32

_LOCK = threading.Lock()
_DEFAULT: PathSanitizer | None = None


def build_path_sanitizer(redactor: Redactor | None = None) -> PathSanitizer:
    """Bind ``redactor`` or create a redaction-only one."""
    if redactor is None:
        redactor = HmacRedactor(secrets.token_hex(_FALLBACK_KEY_BYTES))
    return PathSanitizer(redactor)


def default_path_sanitizer() -> PathSanitizer:
    """Process-wide sanitiser for adapters without settings access."""
    global _DEFAULT
    if _DEFAULT is None:
        with _LOCK:
            if _DEFAULT is None:
                _DEFAULT = build_path_sanitizer()
    return _DEFAULT


def reset_default_path_sanitizer() -> None:
    """Drop the cached fallback (test isolation only)."""
    global _DEFAULT
    with _LOCK:
        _DEFAULT = None


__all__ = [
    "build_path_sanitizer",
    "default_path_sanitizer",
    "reset_default_path_sanitizer",
]
