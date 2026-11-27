"""System clock adapter implementing the :class:`~app.domain.ports.Clock` port."""

from __future__ import annotations

import time
from datetime import datetime, timezone


class SystemClock:
    """UTC wall clock plus a monotonic clock for deadlines."""

    def now(self) -> datetime:
        return datetime.now(tz=timezone.utc)

    def monotonic(self) -> float:
        return time.monotonic()


__all__ = ["SystemClock"]
