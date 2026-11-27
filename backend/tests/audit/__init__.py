"""BE-10 independent audit tests (read-only against production code).

Every module in this package belongs to the BE-10 audit. They are deliberately
*additional* to the 1 693 regression tests: they target contract compliance,
security boundaries, cross-module interactions and lifecycle edge cases.

A failing test in this package is evidence of a defect, not a broken test: the
assertion states the contract/expected behaviour, never the observed one.
"""
