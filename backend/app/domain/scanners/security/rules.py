"""Security rule catalogue (SEC-001 … SEC-010) and Gitleaks alias mapping.

Design notes
------------
* A rule id identifies *what* was detected; ``family`` is the shared identity
  used by :func:`app.domain.rules.canonical.build_fingerprint`.  For rules that
  Gitleaks can also detect the family is the Gitleaks rule id, so a custom hit
  and an engine hit for the same value produce the same fingerprint
  (CONTRACTS.md §7.3).
* ``SEC-010`` is the supplemental bucket: its finding family/severity depend on
  the concrete Gitleaks rule and are therefore resolved at runtime.
* Severity/confidence here are the *base* values.  Documentation, examples and
  tests lower confidence (never discard the finding, CONTRACTS.md §10.9).
"""

from __future__ import annotations

from dataclasses import dataclass

from app.domain.enums import Confidence, FindingSource, Severity
from app.domain.rules.canonical import canonical_rule_family

SEC_001_OPENAI_KEY = "SEC-001"
SEC_002_TENCENT_SECRET_ID = "SEC-002"
SEC_003_AWS_CREDENTIAL = "SEC-003"
SEC_004_GITHUB_TOKEN = "SEC-004"
SEC_005_BEARER_TOKEN = "SEC-005"
SEC_006_PRIVATE_KEY = "SEC-006"
SEC_007_COMMITTED_ENV_FILE = "SEC-007"
SEC_008_DB_PASSWORD = "SEC-008"
SEC_009_DB_CONNECTION_STRING = "SEC-009"
SEC_010_GITLEAKS = "SEC-010"

ALL_RULES: tuple[str, ...] = (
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
)

#: Families whose findings always carry a secret-derived HMAC.
SECRET_FAMILIES: frozenset[str] = frozenset(
    {
        "openai-api-key",
        "tencent-cloud-secret-id",
        "aws-access-token",
        "aws-secret-access-key",
        "github-token",
        "hardcoded-bearer-token",
        "private-key",
        "plaintext-db-password",
        "database-connection-string",
    }
)


@dataclass(frozen=True, slots=True)
class RuleSpec:
    rule_id: str
    family: str
    title: str
    description: str
    remediation: str
    severity: Severity
    confidence: Confidence
    source: FindingSource


RULES: dict[str, RuleSpec] = {
    SEC_001_OPENAI_KEY: RuleSpec(
        rule_id=SEC_001_OPENAI_KEY,
        family="openai-api-key",
        title="Hardcoded OpenAI API key",
        description=(
            "The repository contains a value shaped like an OpenAI API key. Anybody with "
            "read access to the commit can use it to bill the owner's account; removing it "
            "from the latest revision is not enough because it stays in the Git history."
        ),
        remediation=(
            "Revoke the key in the OpenAI dashboard, move the value to an environment "
            "variable or secret manager, and purge it from the repository history."
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        source=FindingSource.CUSTOM_RULE,
    ),
    SEC_002_TENCENT_SECRET_ID: RuleSpec(
        rule_id=SEC_002_TENCENT_SECRET_ID,
        family="tencent-cloud-secret-id",
        title="Hardcoded Tencent Cloud secret id",
        description=(
            "The repository contains a Tencent Cloud SecretId literal. Combined with a "
            "SecretKey it grants API access to the account's cloud resources."
        ),
        remediation=(
            "Rotate the SecretId/SecretKey pair in the Tencent Cloud console and load it "
            "from a secret manager or CI secret instead of the repository."
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        source=FindingSource.CUSTOM_RULE,
    ),
    SEC_003_AWS_CREDENTIAL: RuleSpec(
        rule_id=SEC_003_AWS_CREDENTIAL,
        family="aws-access-token",
        title="Hardcoded AWS credential",
        description=(
            "The repository contains an AWS access key id or secret access key. Such a "
            "credential can be used to call AWS APIs under the owner's identity."
        ),
        remediation=(
            "Deactivate the key in IAM, issue a new one, store it in IAM Roles, SSO or a "
            "secret manager, and remove the literal from the repository history."
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        source=FindingSource.CUSTOM_RULE,
    ),
    SEC_004_GITHUB_TOKEN: RuleSpec(
        rule_id=SEC_004_GITHUB_TOKEN,
        family="github-token",
        title="Hardcoded GitHub token",
        description=(
            "The repository contains a GitHub personal access, OAuth, app or refresh token. "
            "It may allow reading private repositories or pushing code."
        ),
        remediation=(
            "Revoke the token on GitHub, use a fine-grained token stored as a CI secret, "
            "and remove it from the repository history."
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        source=FindingSource.CUSTOM_RULE,
    ),
    SEC_005_BEARER_TOKEN: RuleSpec(
        rule_id=SEC_005_BEARER_TOKEN,
        family="hardcoded-bearer-token",
        title="Hardcoded bearer token",
        description=(
            "An Authorization header (or an equivalent field) contains a literal bearer "
            "token. Bearer tokens are usually long lived and grant the full scope of the "
            "issuing service account."
        ),
        remediation=(
            "Stop committing the token, load it from the environment or a secret manager, "
            "and rotate it because it is already exposed to every reader of the repository."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        source=FindingSource.CUSTOM_RULE,
    ),
    SEC_006_PRIVATE_KEY: RuleSpec(
        rule_id=SEC_006_PRIVATE_KEY,
        family="private-key",
        title="Committed private key",
        description=(
            "A PEM/OpenSSH private key block is committed. Private keys must never be "
            "shared through a repository because they cannot be scoped or rate limited."
        ),
        remediation=(
            "Treat the key as compromised, rotate the corresponding public key everywhere "
            "it is trusted, and store the new private key outside the repository."
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        source=FindingSource.CUSTOM_RULE,
    ),
    SEC_007_COMMITTED_ENV_FILE: RuleSpec(
        rule_id=SEC_007_COMMITTED_ENV_FILE,
        family="committed-env-file",
        title="Sensitive .env file committed",
        description=(
            "A real environment file (.env and its local/production variants) is part of "
            "the commit. Environment files are meant to stay local; once committed their "
            "values are readable by everybody with repository access."
        ),
        remediation=(
            "Remove the file from the repository, add it to .gitignore, keep a "
            ".env.example with placeholders only, and rotate every value it contained."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        source=FindingSource.BUILTIN_RULE,
    ),
    SEC_008_DB_PASSWORD: RuleSpec(
        rule_id=SEC_008_DB_PASSWORD,
        family="plaintext-db-password",
        title="Plaintext database password",
        description=(
            "A database password is stored as a literal next to the connection settings. "
            "Every developer, CI log reader or repository fork gets access to the database."
        ),
        remediation=(
            "Move the password to an environment variable or a secret manager, rotate it, "
            "and grant the application a dedicated least-privilege database user."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        source=FindingSource.CUSTOM_RULE,
    ),
    SEC_009_DB_CONNECTION_STRING: RuleSpec(
        rule_id=SEC_009_DB_CONNECTION_STRING,
        family="database-connection-string",
        title="Database connection string with embedded credentials",
        description=(
            "A database URL embeds the user name and password (user:password@host). The "
            "credential is exposed in the repository and usually also ends up in logs and "
            "error pages."
        ),
        remediation=(
            "Rotate the database password, assemble the URL from separate environment "
            "variables at runtime, and never log the connection string."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        source=FindingSource.CUSTOM_RULE,
    ),
    SEC_010_GITLEAKS: RuleSpec(
        rule_id=SEC_010_GITLEAKS,
        family="generic-api-key",
        title="Secret detected by Gitleaks",
        description=(
            "The server-side Gitleaks ruleset detected a credential that no RepoLens custom "
            "rule covers. It is reported as a supplemental finding so it is not silently "
            "dropped."
        ),
        remediation=(
            "Confirm whether the value is a real credential, revoke it, load it from the "
            "environment or a secret manager, and remove it from the repository history."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        source=FindingSource.GITLEAKS,
    ),
}

#: Gitleaks rule id -> shared rule family.
GITLEAKS_FAMILIES: dict[str, str] = {
    "aws-access-token": "aws-access-token",
    "openai-api-key": "openai-api-key",
    "github-pat": "github-token",
    "github-fine-grained-pat": "github-token",
    "github-oauth": "github-token",
    "github-app-token": "github-token",
    "github-refresh-token": "github-token",
    "private-key": "private-key",
    "generic-api-key": "generic-api-key",
}

#: Gitleaks rule id -> custom rule whose finding it corroborates.
GITLEAKS_CORROBORATES: dict[str, str] = {
    "aws-access-token": SEC_003_AWS_CREDENTIAL,
    "openai-api-key": SEC_001_OPENAI_KEY,
    "github-pat": SEC_004_GITHUB_TOKEN,
    "github-fine-grained-pat": SEC_004_GITHUB_TOKEN,
    "github-oauth": SEC_004_GITHUB_TOKEN,
    "github-app-token": SEC_004_GITHUB_TOKEN,
    "github-refresh-token": SEC_004_GITHUB_TOKEN,
    "private-key": SEC_006_PRIVATE_KEY,
}

#: Base severity/confidence for Gitleaks-only findings (SEC-010).
GITLEAKS_SEVERITY: dict[str, tuple[Severity, Confidence]] = {
    "aws-access-token": (Severity.CRITICAL, Confidence.HIGH),
    "openai-api-key": (Severity.CRITICAL, Confidence.HIGH),
    "github-token": (Severity.CRITICAL, Confidence.HIGH),
    "private-key": (Severity.CRITICAL, Confidence.HIGH),
    "generic-api-key": (Severity.MEDIUM, Confidence.MEDIUM),
}
GITLEAKS_DEFAULT_SEVERITY: tuple[Severity, Confidence] = (Severity.HIGH, Confidence.MEDIUM)


def rule_spec(rule_id: str) -> RuleSpec:
    return RULES[rule_id]


def gitleaks_family(rule_id: str) -> str:
    """Map a Gitleaks rule id to the family used in fingerprints."""
    key = rule_id.strip().lower()
    mapped = GITLEAKS_FAMILIES.get(key)
    if mapped is not None:
        return mapped
    return canonical_rule_family(key)


def gitleaks_corroborates(rule_id: str) -> str | None:
    """Custom rule id that the Gitleaks rule id corroborates, if any."""
    return GITLEAKS_CORROBORATES.get(rule_id.strip().lower())


def gitleaks_severity(rule_id: str) -> tuple[Severity, Confidence]:
    family = gitleaks_family(rule_id)
    return GITLEAKS_SEVERITY.get(family, GITLEAKS_DEFAULT_SEVERITY)


def is_generic_gitleaks_rule(rule_id: str) -> bool:
    return rule_id.strip().lower() == "generic-api-key"


__all__ = [
    "ALL_RULES",
    "GITLEAKS_CORROBORATES",
    "GITLEAKS_DEFAULT_SEVERITY",
    "GITLEAKS_FAMILIES",
    "GITLEAKS_SEVERITY",
    "RULES",
    "SECRET_FAMILIES",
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
    "RuleSpec",
    "gitleaks_corroborates",
    "gitleaks_family",
    "gitleaks_severity",
    "is_generic_gitleaks_rule",
    "rule_spec",
]
