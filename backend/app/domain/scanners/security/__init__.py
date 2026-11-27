"""Security dimension (BE-04): custom credential rules plus Gitleaks merging."""

from app.domain.scanners.security.context import FileFlags, classify_file
from app.domain.scanners.security.dedup import EngineHit, MergeReport, merge_engine_hits
from app.domain.scanners.security.detectors import (
    Candidate,
    FileContext,
    build_context,
    detect_candidates,
)
from app.domain.scanners.security.findings import FindingAccumulator, sanitize_path
from app.domain.scanners.security.rules import (
    ALL_RULES,
    RULES,
    SEC_001_OPENAI_KEY,
    SEC_002_TENCENT_SECRET_ID,
    SEC_003_AWS_CREDENTIAL,
    SEC_004_GITHUB_TOKEN,
    SEC_005_BEARER_TOKEN,
    SEC_006_PRIVATE_KEY,
    SEC_007_COMMITTED_ENV_FILE,
    SEC_008_DB_PASSWORD,
    SEC_009_DB_CONNECTION_STRING,
    SEC_010_GITLEAKS,
    RuleSpec,
    gitleaks_family,
)
from app.domain.scanners.security.scanner import SCANNER_ID, SCANNER_VERSION, SecurityScanner

__all__ = [
    "ALL_RULES",
    "RULES",
    "SCANNER_ID",
    "SCANNER_VERSION",
    "SEC_001_OPENAI_KEY",
    "SEC_002_TENCENT_SECRET_ID",
    "SEC_003_AWS_CREDENTIAL",
    "SEC_004_GITHUB_TOKEN",
    "SEC_005_BEARER_TOKEN",
    "SEC_006_PRIVATE_KEY",
    "SEC_007_COMMITTED_ENV_FILE",
    "SEC_008_DB_PASSWORD",
    "SEC_009_DB_CONNECTION_STRING",
    "SEC_010_GITLEAKS",
    "Candidate",
    "EngineHit",
    "FileContext",
    "FileFlags",
    "FindingAccumulator",
    "MergeReport",
    "RuleSpec",
    "SecurityScanner",
    "build_context",
    "classify_file",
    "detect_candidates",
    "gitleaks_family",
    "merge_engine_hits",
    "sanitize_path",
]
