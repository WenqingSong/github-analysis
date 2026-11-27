"""Domain layer: framework-free models, enums, ports and pure analysis logic.

Hard rules (enforced by review, see CONTRACTS.md §1):
* no FastAPI / Starlette / SQLAlchemy / HTTPX imports;
* no network, filesystem or database access outside the port implementations;
* value objects are immutable.
"""

from __future__ import annotations

__all__ = ["enums", "models", "ports", "rules", "scanners", "scoring"]
