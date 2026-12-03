#!/usr/bin/env python3
"""PrePush-ZeroLeak (zeroleak.py)

A fast, zero-dependency local secret and security misconfiguration scanner with
interactive value-preserving auto-remediation and Git pre-commit hook support.

Supports Python, JS/TS, Go, PHP, Java, C#, Ruby, C/C++, SQL, YAML, JSON,
.env, Dockerfiles, shell scripts, and configuration files using Python 3
standard library modules only.
"""

from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import fnmatch
import json
import math
import os
import re
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# Enable VT100 ANSI color escape sequence processing on Windows consoles.
if os.name == "nt":
    os.system("")

VERSION = "1.0.0"

SEVERITY_LEVELS: Dict[str, int] = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
}

SEVERITY_FILTER_THRESHOLDS: Dict[str, int] = {
    "all": 1,
    "high": 2,
    "critical": 3,
}

IGNORED_DIRS: Set[str] = {
    ".git",
    "node_modules",
    "__pycache__",
    "venv",
    ".venv",
    "dist",
    "build",
}

IGNORED_SELF_NAMES: Set[str] = {
    "zeroleak.py",
    "zeroleak.exe",
}
if getattr(sys, "frozen", False):
    IGNORED_SELF_NAMES.add(Path(sys.executable).name.lower())

SECRET_FILE_GLOBS: Tuple[str, ...] = ("*.pem", "*.key", "*.pfx")
ENV_TEMPLATE_SUFFIXES: Tuple[str, ...] = (".example", ".sample", ".template", ".dist")

# Source code extensions where unquoted RHS after '=' / ':' is typically a variable/expression,
# not a literal secret string.
SOURCE_CODE_EXTENSIONS: Set[str] = {
    ".py",
    ".pyw",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".cs",
    ".rb",
    ".php",
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hpp",
    ".rs",
    ".swift",
    ".kt",
    ".kts",
    ".scala",
}

PLACEHOLDER_EXACT: Set[str] = {
    "changeme",
    "change_me",
    "change-me",
    "your_api_key",
    "your-api-key",
    "your_secret",
    "your-secret",
    "your_token",
    "your-token",
    "your_password",
    "your-password",
    "example",
    "sample",
    "test",
    "testing",
    "dummy",
    "placeholder",
    "default",
    "12345678",
    "123456789",
    "1234567890",
    "00000000",
    "null",
    "none",
    "nil",
    "undefined",
    "true",
    "false",
    "redacted_by_zeroleak",
    "redacted",
    "xxx",
    "xxxx",
    "todo",
    "fixme",
    "secret",
    "password",
    "apikey",
    "api_key",
    "token",
}

PLACEHOLDER_SUBSTRINGS: Tuple[str, ...] = (
    "redacted_by_zeroleak",
    "changeme",
    "change_me",
    "change-me",
    "your_api_key",
    "your-api-key",
    "your_secret",
    "your-secret",
    "your_token",
    "your-token",
    "your_password",
    "your-password",
    "placeholder",
    "replace_me",
    "replace-me",
    "replace_with",
    "insert_here",
    "enter_your",
    "put_your",
    "<your",
    "${",
    "{{",
    "example.com",
    "_example",
    "example_",
    "dummy_key",
    "dummy-key",
    "sample_key",
    "fake_key",
    "test_key",
    "mock_key",
    "xxxx",
    "****",
)

INLINE_IGNORE_RE = re.compile(r"(?:#|//)\s*zeroleak:ignore\b", re.IGNORECASE)
STANDALONE_IGNORE_RE = re.compile(r"^\s*(?:#|//)\s*zeroleak:ignore\b", re.IGNORECASE)

REDACTED_TOKEN = "REDACTED_BY_ZEROLEAK"
REDACTED_PRIVATE_KEY = "# [PRIVATE KEY REDACTED BY ZEROLEAK]"


# ---------------------------------------------------------------------------
# ANSI Color Utilities
# ---------------------------------------------------------------------------


class Colors:
    """Zero-dependency ANSI terminal color wrapper."""

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def blue(self, text: str) -> str:
        return self._wrap("34", text)

    def magenta(self, text: str) -> str:
        return self._wrap("35", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)

    def bright_red(self, text: str) -> str:
        return self._wrap("91;1", text)

    def severity_badge(self, severity: str) -> str:
        sev = severity.upper()
        if sev == "CRITICAL":
            return self.bright_red(f"[{sev}]")
        if sev == "HIGH":
            return self.red(f"[{sev}]")
        if sev == "MEDIUM":
            return self.yellow(f"[{sev}]")
        return f"[{sev}]"


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


ReplacementBuilder = Callable[[str], str]


@dataclass(frozen=True)
class Rule:
    """Represents a single secret or misconfiguration detection rule."""

    rule_id: str
    name: str
    category: str
    severity: str
    pattern: re.Pattern[str]
    check_entropy: bool = False
    min_entropy: float = 3.5
    skip_in_code_files: bool = False
    is_config_flag: bool = False
    is_db_uri: bool = False
    auto_fix: bool = True
    replacement: str | ReplacementBuilder = REDACTED_TOKEN
    remediation_note: str = "Replace secret with REDACTED_BY_ZEROLEAK and load from environment."


@dataclass
class Finding:
    """Represents a detected secret, unignored secret file, or misconfiguration."""

    rule_id: str
    rule_name: str
    category: str
    severity: str
    file_path: Path
    rel_path: str
    line: int
    column: int
    start_offset: int
    end_offset: int
    secret_value: str
    masked_secret: str
    entropy: float
    auto_fix: bool
    replacement_text: str
    is_unignored_file: bool
    remediation_note: str
    masked_line_snippet: str


# ---------------------------------------------------------------------------
# Entropy, Anti-False-Positive Filtering & Masking
# ---------------------------------------------------------------------------


def calculate_shannon_entropy(data: str) -> float:
    """Calculate the Shannon entropy (bits per character) of a string."""
    if not data:
        return 0.0
    length = len(data)
    counts: Dict[str, int] = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def mask_secret(secret: str, is_config_flag: bool = False) -> str:
    """Mask the middle of a leaked secret so full credentials are never printed."""
    if is_config_flag:
        return secret

    if "-----BEGIN" in secret:
        first_line = secret.splitlines()[0].strip()
        last_line = secret.splitlines()[-1].strip()
        return f"{first_line}***[REDACTED]***{last_line}"

    length = len(secret)
    if length <= 4:
        return "*" * length
    if length <= 10:
        return f"{secret[:2]}{'*' * (length - 4)}{secret[-2:]}"

    star_count = min(max(4, length - 7), 28)
    return f"{secret[:4]}{'*' * star_count}{secret[-3:]}"


def _looks_like_natural_language_phrase(value: str) -> bool:
    """Heuristic to skip multi-word UI messages/sentences in generic string rules."""
    if " " not in value:
        return False
    words = [w for w in value.strip().split() if w]
    if len(words) >= 3 and all(re.match(r"^[A-Za-z.,!?;:'\"()-]+$", w) for w in words):
        return True
    return False


def is_placeholder_or_benign(secret: str, rule: Rule) -> bool:
    """Evaluate whether a matched value is already redacted, a template, or a benign placeholder."""
    stripped = secret.strip()
    if not stripped:
        return True

    lower = stripped.lower()

    # Always ignore values already sanitized by ZeroLeak.
    if "redacted_by_zeroleak" in lower:
        return True

    if rule.is_config_flag:
        return False

    # DB URIs should ignore template credentials (${VAR}, {{VAR}}, <pass>, ***)
    if rule.is_db_uri:
        try:
            after_scheme = stripped.split("://", 1)[1]
            userinfo = after_scheme.split("@", 1)[0]
            db_pass = userinfo.split(":", 1)[1]
        except IndexError:
            return True
        db_pass_l = db_pass.lower()
        if not db_pass or db_pass_l in {"***", "****", "redacted", "%s"}:
            return True
        if (
            db_pass.startswith(("${", "{{", "<"))
            or db_pass.endswith(("}", ">"))
            or "redacted_by_zeroleak" in db_pass_l
        ):
            return True
        return False

    # Check template variables & URL/file-path shapes in generic / bearer rules.
    if rule.check_entropy or rule.rule_id == "AUTH_BEARER_TOKEN":
        if stripped.startswith(("http://", "https://", "file://", "/", "./", "../", "${", "{{", "<")):
            return True
        if lower in PLACEHOLDER_EXACT or lower.strip("*-_.") in PLACEHOLDER_EXACT:
            return True
        if any(sub in lower for sub in PLACEHOLDER_SUBSTRINGS):
            return True
        # Repeated single character or two-character patterns (e.g. "00000000", "abababab")
        if len(set(lower)) <= 2:
            return True

    if rule.check_entropy:
        if _looks_like_natural_language_phrase(stripped):
            return True
        if calculate_shannon_entropy(stripped) <= rule.min_entropy:
            return True

    return False


# ---------------------------------------------------------------------------
# Detection Rules Database
# ---------------------------------------------------------------------------


def _flip_bool_token(value: str) -> str:
    """Flip a boolean literal while preserving original casing."""
    if value == "True":
        return "False"
    if value == "False":
        return "True"
    if value == "true":
        return "false"
    if value == "false":
        return "true"
    if value == "TRUE":
        return "FALSE"
    if value == "FALSE":
        return "TRUE"
    return "false" if value.lower() == "true" else "true"


def build_rules() -> List[Rule]:
    """Build and return ordered detection rules (most specific to generic).

    CRITICAL INVARIANT: Every regex pattern defines a named group `(?P<secret>...)`
    capturing ONLY the secret/vulnerable token, excluding variable names, delimiters
    (=, :, =>, :=), whitespace, and surrounding quotes (" or ').
    """
    generic_var_names = (
        r"password|passwd|pwd|secret|api_?key|apikey|access_?token|auth_?token|"
        r"refresh_?token|bearer_?token|client_?secret|secret_?key|private_?key|"
        r"signing_?key|encryption_?key|db_?pass(?:word)?|auth_?key|access_?key|"
        r"gemini_?key|openai_?key|anthropic_?key|stripe_?key|token|credentials?"
    )

    return [
        # --- Cryptographic Material (Private Keys) ---
        Rule(
            rule_id="CRYPTO_PRIVATE_KEY",
            name="Private Key Block",
            category="Cryptographic Material",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?P<secret>-----BEGIN (?P<_kt>(?:(?:RSA|OPENSSH|EC|DSA|PGP|ENCRYPTED) )?"
                r"(?:PRIVATE KEY(?: BLOCK)?|(?:RSA|OPENSSH|EC|DSA|PGP) KEY))-----"
                r"[\s\S]{10,16384}?-----END (?P=_kt)-----)"
            ),
            replacement=REDACTED_PRIVATE_KEY,
            remediation_note="Remove private key block and store in a secure vault or .gitignore'd .pem/.key file.",
        ),
        # --- AI & Cloud APIs ---
        Rule(
            rule_id="AI_ANTHROPIC_KEY",
            name="Anthropic API Key",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![a-zA-Z0-9_-])(?P<secret>sk-ant-[a-zA-Z0-9_-]{20,})(?![a-zA-Z0-9_-])"
            ),
        ),
        Rule(
            rule_id="AI_OPENAI_KEY",
            name="OpenAI API Key",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![a-zA-Z0-9_-])(?P<secret>sk-(?!ant-)[a-zA-Z0-9_-]{20,})(?![a-zA-Z0-9_-])"
            ),
        ),
        Rule(
            rule_id="CLOUD_GOOGLE_API_KEY",
            name="Google / Gemini API Key",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![0-9A-Za-z_-])(?P<secret>AIza[0-9A-Za-z\-_]{35})(?![0-9A-Za-z_-])"
            ),
        ),
        Rule(
            rule_id="AI_HUGGINGFACE_TOKEN",
            name="HuggingFace Token",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![a-zA-Z0-9_])(?P<secret>hf_[a-zA-Z0-9]{30,})(?![a-zA-Z0-9_])"
            ),
        ),
        Rule(
            rule_id="AI_GROQ_KEY",
            name="Groq API Key",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![a-zA-Z0-9_])(?P<secret>gsk_[a-zA-Z0-9]{40,})(?![a-zA-Z0-9_])"
            ),
        ),
        Rule(
            rule_id="CLOUD_AWS_ACCESS_KEY_ID",
            name="AWS Access Key ID",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![0-9A-Z])(?P<secret>(?:AKIA|ASIA)[0-9A-Z]{16})(?![0-9A-Z])"
            ),
        ),
        Rule(
            rule_id="CLOUD_AWS_SECRET_KEY",
            name="AWS Secret Access Key",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r'(?i)(?<![A-Za-z0-9_])(?:["\']?(?:aws_secret_access_key|aws_secret_key|'
                r'secret_access_key|aws_secret)["\']?)\s*(?::=|=>|=(?!=)|:)\s*'
                r'["\']?(?P<secret>[A-Za-z0-9/+=]{40})["\']?(?![A-Za-z0-9/+=])'
            ),
        ),
        Rule(
            rule_id="VCS_GITHUB_TOKEN",
            name="GitHub Personal Access Token",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![0-9a-zA-Z_])(?P<secret>(?:ghp|gho|ghu|ghs|ghr)_[0-9a-zA-Z]{36}"
                r"|github_pat_[0-9a-zA-Z_]{22,})(?![0-9a-zA-Z_])"
            ),
        ),
        Rule(
            rule_id="VCS_GITLAB_TOKEN",
            name="GitLab Token",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![0-9a-zA-Z_-])(?P<secret>gl(?:pat|dt|rt|ft|oas|imt|cbt)-[0-9a-zA-Z_-]{20,})"
                r"(?![0-9a-zA-Z_-])"
            ),
        ),
        Rule(
            rule_id="PAYMENT_STRIPE_LIVE_KEY",
            name="Stripe Live Secret Key",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![0-9a-zA-Z_])(?P<secret>(?:sk|rk)_live_[0-9a-zA-Z]{24,})(?![0-9a-zA-Z_])"
            ),
        ),
        Rule(
            rule_id="PKG_NPM_TOKEN",
            name="npm Access Token",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![0-9a-zA-Z_])(?P<secret>npm_[A-Za-z0-9]{36})(?![0-9a-zA-Z_])"
            ),
        ),
        Rule(
            rule_id="PKG_PYPI_TOKEN",
            name="PyPI API Token",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![0-9a-zA-Z_-])(?P<secret>pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})"
                r"(?![0-9a-zA-Z_-])"
            ),
        ),
        Rule(
            rule_id="SAAS_SENDGRID_KEY",
            name="SendGrid API Key",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![0-9a-zA-Z_.-])(?P<secret>SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})"
                r"(?![0-9a-zA-Z_.-])"
            ),
        ),
        Rule(
            rule_id="CLOUD_DIGITALOCEAN_TOKEN",
            name="DigitalOcean Access Token",
            category="AI & Cloud APIs",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![0-9a-zA-Z_])(?P<secret>do[opr]_v1_[a-f0-9]{64})(?![0-9a-zA-Z_])"
            ),
        ),
        # --- Messaging & Bots ---
        Rule(
            rule_id="BOT_TELEGRAM_TOKEN",
            name="Telegram Bot Token",
            category="Messaging & Bots",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![0-9A-Za-z_-])(?P<secret>\d{8,10}:[A-Za-z0-9_-]{35})(?![0-9A-Za-z_-])"
            ),
        ),
        Rule(
            rule_id="BOT_DISCORD_TOKEN",
            name="Discord Bot Token",
            category="Messaging & Bots",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![A-Za-z0-9_-])(?P<secret>(?:mfa\.[A-Za-z0-9_-]{84}|"
                r"[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}))"
                r"(?![A-Za-z0-9_-])"
            ),
        ),
        Rule(
            rule_id="BOT_DISCORD_WEBHOOK",
            name="Discord Webhook URL",
            category="Messaging & Bots",
            severity="HIGH",
            pattern=re.compile(
                r"(?P<secret>https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api(?:/v\d+)?/"
                r"webhooks/\d{17,20}/[A-Za-z0-9_-]{60,72})"
            ),
        ),
        Rule(
            rule_id="BOT_SLACK_TOKEN",
            name="Slack API Token",
            category="Messaging & Bots",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?<![A-Za-z0-9_-])(?P<secret>xox(?:b|p|a|r|s|e)-(?:\d{10,13}-){1,3}"
                r"[A-Za-z0-9-]{20,}|xoxe\.xox[bp]-\d-[A-Za-z0-9-]{20,})(?![A-Za-z0-9_-])"
            ),
        ),
        Rule(
            rule_id="BOT_SLACK_WEBHOOK",
            name="Slack Webhook URL",
            category="Messaging & Bots",
            severity="HIGH",
            pattern=re.compile(
                r"(?P<secret>https://hooks\.slack\.com/services/"
                r"T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{20,30})"
            ),
        ),
        # --- Databases & Connection Strings ---
        Rule(
            rule_id="DB_CONNECTION_STRING",
            name="Database Connection URI with Credentials",
            category="Databases & Connection Strings",
            severity="CRITICAL",
            pattern=re.compile(
                r"(?i)(?P<secret>(?:postgres|postgresql|mysql|mariadb|mongodb|mongodb\+srv|"
                r"redis|rediss|mssql|sqlite):\/\/[^\s'\"<>`]+:[^\s'\"<>`@]+@[^\s'\"<>`]+)"
            ),
            is_db_uri=True,
        ),
        # --- Cryptographic Material / Tokens ---
        Rule(
            rule_id="CRYPTO_JWT_TOKEN",
            name="JSON Web Token (JWT)",
            category="Cryptographic Material",
            severity="HIGH",
            pattern=re.compile(
                r"(?<![A-Za-z0-9_-])(?P<secret>eyJ[A-Za-z0-9_-]{6,}\."
                r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,})(?![A-Za-z0-9_-])"
            ),
        ),
        Rule(
            rule_id="AUTH_BEARER_TOKEN",
            name="Hardcoded Bearer Token",
            category="Cryptographic Material",
            severity="HIGH",
            pattern=re.compile(
                r"(?i)\bBearer\s+(?P<secret>[A-Za-z0-9._~+/=-]{16,})(?![A-Za-z0-9._~+/=-])"
            ),
        ),
        # --- Generic Hardcoded Secrets (Entropy + Placeholder Filtered) ---
        Rule(
            rule_id="GENERIC_QUOTED_SECRET_DQ",
            name="Hardcoded Secret Assignment",
            category="Generic Hardcoded Secrets",
            severity="HIGH",
            pattern=re.compile(
                rf"(?i)(?<![A-Za-z0-9_.-])(?:[\"']|\$)?[A-Za-z0-9_.-]{{0,40}}"
                rf"(?:{generic_var_names})[\"']?\s*(?::=|=>|=(?!=)|:)\s*"
                r"\"(?P<secret>[^\"\r\n]{6,})\""
            ),
            check_entropy=True,
            min_entropy=3.5,
        ),
        Rule(
            rule_id="GENERIC_QUOTED_SECRET_SQ",
            name="Hardcoded Secret Assignment",
            category="Generic Hardcoded Secrets",
            severity="HIGH",
            pattern=re.compile(
                rf"(?i)(?<![A-Za-z0-9_.-])(?:[\"']|\$)?[A-Za-z0-9_.-]{{0,40}}"
                rf"(?:{generic_var_names})[\"']?\s*(?::=|=>|=(?!=)|:)\s*"
                r"'(?P<secret>[^'\r\n]{6,})'"
            ),
            check_entropy=True,
            min_entropy=3.5,
        ),
        Rule(
            rule_id="GENERIC_UNQUOTED_SECRET",
            name="Hardcoded Unquoted Secret Assignment",
            category="Generic Hardcoded Secrets",
            severity="HIGH",
            pattern=re.compile(
                rf"(?i)(?<![A-Za-z0-9_.-])(?:export\s+|ENV\s+)?[A-Za-z0-9_.-]{{0,40}}"
                rf"(?:{generic_var_names})\s*(?:=(?!=)|:)\s*"
                r"(?![$'\"\[{(<])(?P<secret>[^\s'\"#;,()\[\]{}]{8,})(?=\s*(?:#|//|$|;))"
            ),
            check_entropy=True,
            min_entropy=3.5,
            skip_in_code_files=True,
        ),
        # --- Dangerous Config Flags & Unsafe Functions ---
        Rule(
            rule_id="CONFIG_SSL_VERIFY_FALSE",
            name="SSL/TLS Verification Disabled (verify=False)",
            category="Security Misconfigurations",
            severity="HIGH",
            pattern=re.compile(
                r"(?i)(?<![A-Za-z0-9_])(?:[\"']?(?:verify|ssl_verify|verify_ssl|"
                r"tls_verify|verify_tls|check_hostname|rejectUnauthorized)[\"']?)"
                r"\s*(?::=|=>|=(?!=)|:)\s*[\"']?(?P<secret>false)[\"']?(?![A-Za-z0-9_])"
            ),
            is_config_flag=True,
            replacement=_flip_bool_token,
            remediation_note="Enable TLS certificate verification (verify=True / rejectUnauthorized: true).",
        ),
        Rule(
            rule_id="CONFIG_TLS_INSECURE_SKIP_VERIFY",
            name="TLS InsecureSkipVerify Enabled",
            category="Security Misconfigurations",
            severity="HIGH",
            pattern=re.compile(
                r"(?i)(?<![A-Za-z0-9_])[\"']?InsecureSkipVerify[\"']?"
                r"\s*(?::=|=>|=(?!=)|:)\s*[\"']?(?P<secret>true)[\"']?(?![A-Za-z0-9_])"
            ),
            is_config_flag=True,
            replacement=_flip_bool_token,
            remediation_note="Set InsecureSkipVerify to false.",
        ),
        Rule(
            rule_id="UNSAFE_EVAL_EXEC",
            name="Unsafe Dynamic Code Execution (eval/exec)",
            category="Security Misconfigurations",
            severity="HIGH",
            pattern=re.compile(
                r"(?<![.\w$])(?P<secret>eval|exec)(?=\s*\()"
            ),
            is_config_flag=True,
            auto_fix=False,
            replacement="",
            remediation_note="Replace eval()/exec() with safe parsers (e.g. json.loads / ast.literal_eval).",
        ),
        Rule(
            rule_id="CONFIG_DEBUG_TRUE",
            name="Debug Mode Enabled (DEBUG=True)",
            category="Security Misconfigurations",
            severity="MEDIUM",
            pattern=re.compile(
                r"(?i)(?<![A-Za-z0-9_])(?:[\"']?(?:[a-z0-9_]*_)?debug(?:_mode)?[\"']?)"
                r"\s*(?::=|=>|=(?!=)|:)\s*[\"']?(?P<secret>true)[\"']?(?![A-Za-z0-9_])"
            ),
            is_config_flag=True,
            replacement=_flip_bool_token,
            remediation_note="Disable debug mode before pushing to production (DEBUG=False).",
        ),
        Rule(
            rule_id="CONFIG_BIND_ALL_INTERFACES",
            name="Wildcard Network Binding (0.0.0.0)",
            category="Security Misconfigurations",
            severity="MEDIUM",
            pattern=re.compile(
                r"(?i)(?:(?<![A-Za-z0-9_])(?:host|bind|listen|addr|address|ip|server|"
                r"host_ip|bind_addr)\s*(?::=|=>|=(?!=)|:|\s)\s*\(?\s*[\"']?|[\"'])"
                r"(?P<secret>0\.0\.0\.0)(?=[:'\"\s,)]|$)"
            ),
            is_config_flag=True,
            replacement="127.0.0.1",
            remediation_note="Bind to 127.0.0.1 instead of exposing service on all interfaces (0.0.0.0).",
        ),
    ]


# ---------------------------------------------------------------------------
# .gitignore Parsing & File Traversal
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GitIgnoreRule:
    """Single compiled rule from a .gitignore file."""

    base_dir: Path
    regex: re.Pattern[str]
    negated: bool
    dir_only: bool
    raw_pattern: str


def _translate_gitignore_glob(pattern: str, anchored: bool) -> re.Pattern[str]:
    """Translate a .gitignore glob pattern into a compiled regular expression."""
    i = 0
    n = len(pattern)
    parts: List[str] = []

    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            parts.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                # Double asterisk **
                if i + 2 < n and pattern[i + 2] == "/":
                    parts.append("(?:.+/)?")
                    i += 3
                    continue
                if i > 0 and pattern[i - 1] == "/":
                    # Handled along with preceding / if needed; match any depth
                    parts.append(".*")
                    i += 2
                    continue
                parts.append(".*")
                i += 2
                continue
            parts.append("[^/]*")
            i += 1
            continue
        if ch == "?":
            parts.append("[^/]")
            i += 1
            continue
        if ch == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                parts.append(re.escape("["))
                i += 1
            else:
                cls_body = pattern[i + 1 : j]
                if cls_body.startswith("!"):
                    cls_body = "^" + cls_body[1:]
                parts.append(f"[{cls_body}]")
                i = j + 1
            continue
        parts.append(re.escape(ch))
        i += 1

    body = "".join(parts)
    if anchored:
        return re.compile(f"^{body}$")
    return re.compile(f"(?:^|/){body}$")


def parse_gitignore_file(gitignore_path: Path) -> List[GitIgnoreRule]:
    """Parse a .gitignore file into ordered GitIgnoreRule objects."""
    rules: List[GitIgnoreRule] = []
    try:
        content = gitignore_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return rules

    base_dir = gitignore_path.parent.resolve()
    for raw_line in content.splitlines():
        line = raw_line.rstrip("\r\n")
        # Strip trailing unescaped spaces
        while line.endswith(" ") and not line.endswith("\\ "):
            line = line[:-1]

        if not line or line.startswith("#"):
            continue

        negated = False
        if line.startswith("!"):
            negated = True
            line = line[1:]

        if line.startswith("\\#") or line.startswith("\\!"):
            line = line[1:]

        if not line:
            continue

        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        if not line:
            continue

        anchored = "/" in line
        if line.startswith("/"):
            line = line[1:]
        if not line:
            continue

        regex = _translate_gitignore_glob(line, anchored=anchored)
        rules.append(
            GitIgnoreRule(
                base_dir=base_dir,
                regex=regex,
                negated=negated,
                dir_only=dir_only,
                raw_pattern=raw_line.strip(),
            )
        )
    return rules


class GitIgnoreMatcher:
    """Evaluates paths against hierarchical .gitignore rules."""

    def __init__(self) -> None:
        self._rules_by_dir: Dict[Path, List[GitIgnoreRule]] = {}

    def load_for_dir(self, directory: Path) -> None:
        resolved = directory.resolve()
        if resolved in self._rules_by_dir:
            return
        gi_path = resolved / ".gitignore"
        if gi_path.is_file():
            self._rules_by_dir[resolved] = parse_gitignore_file(gi_path)
        else:
            self._rules_by_dir[resolved] = []

    def load_ancestors(self, target_dir: Path, stop_at: Optional[Path] = None) -> None:
        """Load .gitignore files from stop_at (or filesystem root) down to target_dir."""
        resolved_target = target_dir.resolve()
        chain: List[Path] = []
        current = resolved_target
        stop_resolved = stop_at.resolve() if stop_at else None

        while True:
            chain.append(current)
            if stop_resolved and current == stop_resolved:
                break
            parent = current.parent
            if parent == current:
                break
            current = parent

        for d in reversed(chain):
            self.load_for_dir(d)

    def _matches_rules_directly(self, path: Path, is_dir: bool) -> Optional[bool]:
        """Return True (ignored), False (explicitly un-ignored), or None (no match)."""
        resolved = path.resolve()
        state: Optional[bool] = None

        # Evaluate rules from outermost loaded ancestor down to closest parent
        candidate_dirs: List[Path] = []
        curr = resolved.parent
        while True:
            if curr in self._rules_by_dir:
                candidate_dirs.append(curr)
            parent = curr.parent
            if parent == curr:
                break
            curr = parent

        for base_dir in reversed(candidate_dirs):
            rules = self._rules_by_dir[base_dir]
            if not rules:
                continue
            try:
                rel_posix = resolved.relative_to(base_dir).as_posix()
            except ValueError:
                continue

            for rule in rules:
                if rule.dir_only and not is_dir:
                    continue
                if rule.regex.search(rel_posix):
                    state = not rule.negated
                elif not rule.negated and "/" not in rule.raw_pattern and fnmatch.fnmatchcase(resolved.name, rule.raw_pattern.lstrip("/")):
                    state = True
        return state

    def is_ignored(self, path: Path, is_dir: bool = False) -> bool:
        """Check if a path or any of its parent directories is ignored by .gitignore."""
        resolved = path.resolve()
        # Check ancestors up to highest loaded base directory
        ancestors: List[Path] = []
        curr = resolved.parent
        while curr in self._rules_by_dir:
            ancestors.append(curr)
            parent = curr.parent
            if parent == curr:
                break
            curr = parent

        for anc in reversed(ancestors):
            if self._matches_rules_directly(anc, is_dir=True) is True:
                return True

        return self._matches_rules_directly(resolved, is_dir=is_dir) is True


def find_git_root(start_path: Path) -> Optional[Path]:
    """Locate the nearest ancestor directory containing .git."""
    current = start_path.resolve()
    if current.is_file():
        current = current.parent
    while True:
        if (current / ".git").exists():
            return current
        parent = current.parent
        if parent == current:
            return None
        current = parent


def is_unignored_secret_filename(filename: str) -> bool:
    """Return True if filename is an environment or key/certificate file (.env, *.pem, *.key, *.pfx)."""
    lower = filename.lower()
    if lower == ".env":
        return True
    if lower.startswith(".env.") and not lower.endswith(ENV_TEMPLATE_SUFFIXES):
        return True
    return any(fnmatch.fnmatchcase(lower, pat) for pat in SECRET_FILE_GLOBS)


def is_binary_bytes(sample: bytes) -> bool:
    """Check for null bytes in the first 1024 bytes to identify binary files."""
    return b"\x00" in sample[:1024]


def read_text_preserving_encoding(file_path: Path) -> Optional[Tuple[str, str]]:
    """Read file bytes, skip binary files, and return (decoded_text, encoding_used)."""
    try:
        raw = file_path.read_bytes()
    except OSError:
        return None

    if is_binary_bytes(raw[:1024]):
        return None

    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("latin-1"), "latin-1"


def collect_scan_targets(
    target: Path,
    matcher: GitIgnoreMatcher,
) -> Tuple[List[Path], List[Path], int]:
    """Collect text files to scan and unignored secret files (.env, .pem, .key, .pfx).

    Returns:
        (scannable_files, unignored_secret_files, skipped_count)
    """
    scannable_files: List[Path] = []
    unignored_secret_files: List[Path] = []
    skipped_count = 0

    if target.is_file():
        if target.name.lower() in IGNORED_SELF_NAMES:
            return [], [], 1
        matcher.load_ancestors(target.parent, stop_at=find_git_root(target.parent))
        is_secret_file = is_unignored_secret_filename(target.name)
        ignored = matcher.is_ignored(target, is_dir=False)
        if ignored:
            return [], [], 1
        if is_secret_file:
            unignored_secret_files.append(target)
        scannable_files.append(target)
        return scannable_files, unignored_secret_files, 0

    git_root = find_git_root(target)
    matcher.load_ancestors(target, stop_at=git_root)

    for dirpath_str, dirnames, filenames in os.walk(target):
        current_dir = Path(dirpath_str)
        matcher.load_for_dir(current_dir)

        # Prune ignored directories in-place before descending
        kept_dirs: List[str] = []
        for dname in dirnames:
            if dname in IGNORED_DIRS or dname.lower() in IGNORED_DIRS:
                skipped_count += 1
                continue
            dpath = current_dir / dname
            if matcher.is_ignored(dpath, is_dir=True):
                skipped_count += 1
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in filenames:
            if fname.lower() in IGNORED_SELF_NAMES:
                skipped_count += 1
                continue

            fpath = current_dir / fname
            is_secret_file = is_unignored_secret_filename(fname)
            ignored = matcher.is_ignored(fpath, is_dir=False)

            if ignored:
                skipped_count += 1
                continue

            if is_secret_file:
                unignored_secret_files.append(fpath)

            scannable_files.append(fpath)

    return scannable_files, unignored_secret_files, skipped_count


# ---------------------------------------------------------------------------
# Concurrent Scanner Engine
# ---------------------------------------------------------------------------


def _build_line_index(text: str) -> Tuple[List[int], List[str]]:
    """Return 0-based line start offsets and line strings (without trailing line breaks)."""
    starts = [0]
    for match in re.finditer(r"\n", text):
        starts.append(match.end())
    lines = text.splitlines()
    return starts, lines


def _offset_to_line_col(line_starts: List[int], offset: int) -> Tuple[int, int]:
    """Convert a character offset into 1-based (line, column)."""
    idx = bisect.bisect_right(line_starts, offset) - 1
    line_num = idx + 1
    col_num = (offset - line_starts[idx]) + 1
    return line_num, col_num


def _is_inline_suppressed(lines: List[str], start_line: int, end_line: int) -> bool:
    """Check for `# zeroleak:ignore` or `// zeroleak:ignore` on matched lines or preceding comment."""
    for ln in range(start_line, end_line + 1):
        if 1 <= ln <= len(lines) and INLINE_IGNORE_RE.search(lines[ln - 1]):
            return True
    if start_line >= 2 and (start_line - 2) < len(lines):
        if STANDALONE_IGNORE_RE.match(lines[start_line - 2]):
            return True
    return False


def _make_masked_line_snippet(
    line_text: str,
    col: int,
    secret: str,
    masked: str,
) -> str:
    """Mask the secret occurrence within a single-line snippet for safe terminal display."""
    if "\n" in secret or "\r" in secret:
        return masked
    idx = col - 1
    if 0 <= idx <= len(line_text) and line_text[idx : idx + len(secret)] == secret:
        snippet = f"{line_text[:idx]}{masked}{line_text[idx + len(secret):]}"
    else:
        snippet = line_text.replace(secret, masked)
    snippet = snippet.strip()
    if len(snippet) > 120:
        snippet = snippet[:117] + "..."
    return snippet


def _compute_replacement(rule: Rule, secret: str) -> str:
    if not rule.auto_fix:
        return ""
    if callable(rule.replacement):
        return rule.replacement(secret)
    return rule.replacement


def _deduplicate_overlapping_findings(findings: List[Finding]) -> List[Finding]:
    """Keep higher-priority / higher-severity non-overlapping findings per file."""
    accepted: List[Finding] = []
    occupied_spans: List[Tuple[int, int]] = []

    for finding in findings:
        s, e = finding.start_offset, finding.end_offset
        overlaps = any(s < oe and os_ < e for os_, oe in occupied_spans)
        if not overlaps:
            accepted.append(finding)
            occupied_spans.append((s, e))

    accepted.sort(key=lambda f: (f.line, f.column, f.start_offset))
    return accepted


def scan_file(
    file_path: Path,
    root_dir: Path,
    rules: Sequence[Rule],
) -> Tuple[List[Finding], bool]:
    """Scan a single file against all rules. Returns (findings, was_scanned_as_text)."""
    loaded = read_text_preserving_encoding(file_path)
    if loaded is None:
        return [], False

    text, _ = loaded
    if not text:
        return [], True

    ext = file_path.suffix.lower()
    is_code_file = ext in SOURCE_CODE_EXTENSIONS
    try:
        rel_path = file_path.resolve().relative_to(root_dir.resolve()).as_posix()
    except ValueError:
        rel_path = file_path.name

    line_starts, lines = _build_line_index(text)
    raw_findings: List[Finding] = []

    for rule in rules:
        if rule.skip_in_code_files and is_code_file:
            continue

        for match in rule.pattern.finditer(text):
            try:
                secret = match.group("secret")
                start_off, end_off = match.span("secret")
            except IndexError:
                continue

            if not secret or start_off == end_off:
                continue

            if is_placeholder_or_benign(secret, rule):
                continue

            start_line, col = _offset_to_line_col(line_starts, start_off)
            end_line, _ = _offset_to_line_col(line_starts, max(start_off, end_off - 1))

            if _is_inline_suppressed(lines, start_line, end_line):
                continue

            entropy = calculate_shannon_entropy(secret)
            masked = mask_secret(secret, is_config_flag=rule.is_config_flag)
            line_text = lines[start_line - 1] if 1 <= start_line <= len(lines) else ""
            snippet = _make_masked_line_snippet(line_text, col, secret, masked)
            replacement_text = _compute_replacement(rule, secret)

            raw_findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    file_path=file_path,
                    rel_path=rel_path,
                    line=start_line,
                    column=col,
                    start_offset=start_off,
                    end_offset=end_off,
                    secret_value=secret,
                    masked_secret=masked,
                    entropy=round(entropy, 3),
                    auto_fix=rule.auto_fix,
                    replacement_text=replacement_text,
                    is_unignored_file=False,
                    remediation_note=rule.remediation_note,
                    masked_line_snippet=snippet,
                )
            )

    deduped = _deduplicate_overlapping_findings(raw_findings)
    return deduped, True


def run_scan(
    target: Path,
    rules: Sequence[Rule],
    severity_threshold: int = 1,
) -> Tuple[List[Finding], Dict[str, Any]]:
    """Run concurrent file traversal and secret/vulnerability scanning."""
    start_time = time.perf_counter()
    resolved_target = target.resolve()
    root_dir = resolved_target.parent if resolved_target.is_file() else resolved_target

    matcher = GitIgnoreMatcher()
    scannable_files, unignored_secret_files, skipped_count = collect_scan_targets(
        resolved_target, matcher
    )

    findings: List[Finding] = []
    scanned_text_files = 0
    binary_skipped = 0

    # Add findings for unignored secret files (.env, *.pem, *.key, *.pfx)
    unignored_set: Set[Path] = set()
    for sf in unignored_secret_files:
        unignored_set.add(sf.resolve())
        try:
            rel = sf.resolve().relative_to(root_dir).as_posix()
        except ValueError:
            rel = sf.name
        findings.append(
            Finding(
                rule_id="UNIGNORED_SECRET_FILE",
                rule_name="Unignored Secret/Key File",
                category="Exposed Secret Files",
                severity="CRITICAL",
                file_path=sf,
                rel_path=rel,
                line=1,
                column=1,
                start_offset=0,
                end_offset=0,
                secret_value=sf.name,
                masked_secret=sf.name,
                entropy=0.0,
                auto_fix=True,
                replacement_text="",
                is_unignored_file=True,
                remediation_note="Add file path to .gitignore while keeping local file intact.",
                masked_line_snippet=f"File '{rel}' is not ignored in .gitignore",
            )
        )

    # Scan files concurrently using ThreadPoolExecutor
    max_workers = min(32, max(4, (os.cpu_count() or 4) * 2))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {
            executor.submit(scan_file, fpath, root_dir, rules): fpath
            for fpath in scannable_files
        }
        for future in concurrent.futures.as_completed(future_map):
            file_findings, was_text = future.result()
            if was_text:
                scanned_text_files += 1
            else:
                binary_skipped += 1
            findings.extend(file_findings)

    # Filter by minimum severity threshold
    filtered_findings = [
        f for f in findings if SEVERITY_LEVELS.get(f.severity, 0) >= severity_threshold
    ]

    # Deterministic sort order
    filtered_findings.sort(
        key=lambda f: (
            -SEVERITY_LEVELS.get(f.severity, 0),
            f.rel_path,
            f.line,
            f.column,
            f.start_offset,
        )
    )

    elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
    stats: Dict[str, Any] = {
        "target": str(resolved_target),
        "root_dir": str(root_dir),
        "files_scanned": scanned_text_files,
        "files_skipped": skipped_count + binary_skipped,
        "unignored_secret_files_count": len(unignored_set),
        "elapsed_ms": elapsed_ms,
        "total_findings": len(filtered_findings),
        "severity_counts": {
            "CRITICAL": sum(1 for f in filtered_findings if f.severity == "CRITICAL"),
            "HIGH": sum(1 for f in filtered_findings if f.severity == "HIGH"),
            "MEDIUM": sum(1 for f in filtered_findings if f.severity == "MEDIUM"),
        },
    }
    return filtered_findings, stats


# ---------------------------------------------------------------------------
# Auto-Cleanup / Sanitizer
# ---------------------------------------------------------------------------


def sanitize_findings(
    findings: Sequence[Finding],
    root_dir: Path,
) -> Dict[str, Any]:
    """Automatically remediate findings without breaking code syntax.

    1. Appends unignored secret files (.env, .pem, .key, .pfx) to .gitignore while
       leaving the local files completely intact.
    2. Performs exact reverse-offset span replacement (`match.span("secret")`) on
       source/config files, preserving variable names, delimiters, quotes,
       UTF-8 encoding, and original line endings.
    """
    git_root = find_git_root(root_dir)
    gitignore_base = git_root if git_root and _is_subpath(root_dir, git_root) else root_dir
    gitignore_path = gitignore_base / ".gitignore"

    unignored_files: Set[Path] = {
        f.file_path.resolve() for f in findings if f.is_unignored_file
    }

    gitignore_added: List[str] = []
    if unignored_files:
        existing_lines: List[str] = []
        existing_raw = ""
        if gitignore_path.is_file():
            existing_raw = gitignore_path.read_text(encoding="utf-8", errors="replace")
            existing_lines = [ln.strip() for ln in existing_raw.splitlines()]

        existing_set = set(existing_lines)
        entries_to_add: List[str] = []
        for sf in sorted(unignored_files):
            try:
                rel_entry = sf.relative_to(gitignore_base).as_posix()
            except ValueError:
                rel_entry = sf.name
            if rel_entry not in existing_set and f"/{rel_entry}" not in existing_set:
                entries_to_add.append(rel_entry)
                existing_set.add(rel_entry)

        if entries_to_add:
            newline_seq = "\r\n" if "\r\n" in existing_raw else "\n"
            chunks: List[str] = []
            if existing_raw:
                chunks.append(existing_raw)
                if not existing_raw.endswith(("\n", "\r")):
                    chunks.append(newline_seq)
                chunks.append(newline_seq)
            if "# Added by PrePush-ZeroLeak" not in existing_set:
                chunks.append(f"# Added by PrePush-ZeroLeak{newline_seq}")
            for entry in entries_to_add:
                chunks.append(f"{entry}{newline_seq}")
            gitignore_path.write_bytes("".join(chunks).encode("utf-8"))
            gitignore_added = entries_to_add

    # Group content findings by file; skip mutating unignored secret files
    # so local .env / .pem / .key / .pfx files remain intact.
    content_by_file: Dict[Path, List[Finding]] = {}
    manual_review_findings: List[Finding] = []
    preserved_secret_file_findings = 0

    for f in findings:
        if f.is_unignored_file:
            continue
        if f.file_path.resolve() in unignored_files:
            preserved_secret_file_findings += 1
            continue
        if not f.auto_fix:
            manual_review_findings.append(f)
            continue
        content_by_file.setdefault(f.file_path, []).append(f)

    modified_files: List[Dict[str, Any]] = []
    errors: List[str] = []

    for fpath, file_findings in sorted(content_by_file.items(), key=lambda item: str(item[0])):
        loaded = read_text_preserving_encoding(fpath)
        if loaded is None:
            errors.append(f"Could not read {fpath} as text")
            continue

        text, encoding = loaded
        # Ensure non-overlapping spans sorted descending by start_offset
        sorted_desc = sorted(
            file_findings, key=lambda x: (x.start_offset, x.end_offset), reverse=True
        )

        new_text = text
        applied_count = 0
        last_start = len(text) + 1

        for item in sorted_desc:
            if item.end_offset > last_start:
                continue
            if item.start_offset < 0 or item.end_offset > len(new_text):
                continue
            # Verify the slice still matches the captured secret before overwriting
            if new_text[item.start_offset : item.end_offset] != item.secret_value:
                continue
            new_text = (
                new_text[: item.start_offset]
                + item.replacement_text
                + new_text[item.end_offset :]
            )
            last_start = item.start_offset
            applied_count += 1

        if applied_count > 0 and new_text != text:
            try:
                fpath.write_bytes(new_text.encode(encoding))
                modified_files.append(
                    {
                        "file": file_findings[0].rel_path,
                        "replacements": applied_count,
                    }
                )
            except OSError as exc:
                errors.append(f"Failed writing {fpath}: {exc}")

    return {
        "gitignore_path": str(gitignore_path) if gitignore_added else None,
        "gitignore_added": gitignore_added,
        "preserved_secret_files": sorted(
            str(p.relative_to(gitignore_base).as_posix())
            if _is_subpath(p, gitignore_base)
            else p.name
            for p in unignored_files
        ),
        "preserved_secret_file_findings": preserved_secret_file_findings,
        "modified_files": modified_files,
        "manual_review_findings": manual_review_findings,
        "errors": errors,
    }


def _is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Git Pre-Commit Hook Installer
# ---------------------------------------------------------------------------


def _resolve_git_dir(start_path: Path) -> Optional[Path]:
    """Resolve the actual .git directory (handling standard repos and git worktrees)."""
    git_root = find_git_root(start_path)
    if git_root is None:
        return None
    dot_git = git_root / ".git"
    if dot_git.is_dir():
        return dot_git
    if dot_git.is_file():
        try:
            content = dot_git.read_text(encoding="utf-8", errors="replace").strip()
            if content.lower().startswith("gitdir:"):
                raw_dir = content.split(":", 1)[1].strip()
                resolved = Path(raw_dir)
                if not resolved.is_absolute():
                    resolved = (git_root / resolved).resolve()
                return resolved
        except OSError:
            return None
    return None


def _sh_escape(path_str: str) -> str:
    return path_str.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")


def install_pre_commit_hook(target_path: Path, colors: Colors) -> int:
    """Install an executable .git/hooks/pre-commit hook blocking CRITICAL/HIGH leaks."""
    git_dir = _resolve_git_dir(target_path)
    if git_dir is None:
        print(
            colors.red(
                f"[!] Error: No .git repository found at or above '{target_path}'."
            ),
            file=sys.stderr,
        )
        return 1

    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"

    # Back up an existing custom hook if it wasn't created by ZeroLeak
    if hook_path.exists():
        try:
            existing = hook_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            existing = ""
        if "PrePush-ZeroLeak" not in existing:
            backup_path = hooks_dir / "pre-commit.backup"
            hook_path.replace(backup_path)
            print(colors.yellow(f"[*] Existing pre-commit hook backed up to {backup_path}"))

    if getattr(sys, "frozen", False):
        exe_posix = _sh_escape(Path(sys.executable).resolve().as_posix())
        invocation = f'"{exe_posix}" --no-prompt --severity high "$REPO_ROOT"'
    else:
        py_posix = _sh_escape(Path(sys.executable).resolve().as_posix())
        script_posix = _sh_escape(Path(__file__).resolve().as_posix())
        invocation = f'"{py_posix}" "{script_posix}" --no-prompt --severity high "$REPO_ROOT"'

    hook_script = (
        "#!/bin/sh\n"
        "# PrePush-ZeroLeak pre-commit hook\n"
        "# Blocks commits if CRITICAL or HIGH severity secrets/vulnerabilities are found.\n\n"
        'REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"\n'
        'echo "[ZeroLeak] Running pre-commit security scan..."\n'
        f"{invocation}\n"
        "STATUS=$?\n\n"
        "if [ $STATUS -ne 0 ]; then\n"
        '    echo ""\n'
        '    echo "[ZeroLeak] Commit BLOCKED: CRITICAL or HIGH security leaks detected."\n'
        '    echo "[ZeroLeak] Run zeroleak with --fix or remove the secrets before committing."\n'
        "    exit 1\n"
        "fi\n\n"
        "exit 0\n"
    )

    hook_path.write_bytes(hook_script.encode("utf-8"))
    current_mode = hook_path.stat().st_mode
    os.chmod(hook_path, current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    print(colors.green(f"[✓] Installed executable pre-commit hook at: {hook_path}"))
    print(colors.dim("    Commits will now be blocked if CRITICAL or HIGH issues are found."))
    return 0


# ---------------------------------------------------------------------------
# Console & JSON Reporting
# ---------------------------------------------------------------------------


def print_banner(colors: Colors) -> None:
    print(colors.cyan(colors.bold(f"PrePush-ZeroLeak v{VERSION}")) + colors.dim(" — Zero-Dependency Secret & Vulnerability Scanner"))
    print(colors.dim("=" * 72))


def print_console_report(
    findings: Sequence[Finding],
    stats: Dict[str, Any],
    colors: Colors,
) -> None:
    """Print formatted scan findings (with masked secrets) to stdout."""
    print(f"{colors.bold('Target:')}  {stats['target']}")
    print(
        f"{colors.bold('Scanned:')} {stats['files_scanned']} file(s) "
        f"({stats['files_skipped']} skipped) in {stats['elapsed_ms']} ms"
    )
    print()

    if not findings:
        print(colors.green(colors.bold("[✓] No leaks or security misconfigurations detected. Safe to push!")))
        return

    sev_counts = stats["severity_counts"]
    print(
        colors.bold("[!] Security Findings Detected: ")
        + f"{colors.bright_red(str(sev_counts['CRITICAL']) + ' CRITICAL')} | "
        + f"{colors.red(str(sev_counts['HIGH']) + ' HIGH')} | "
        + f"{colors.yellow(str(sev_counts['MEDIUM']) + ' MEDIUM')}"
    )
    print(colors.dim("-" * 72))

    current_file: Optional[str] = None
    for idx, finding in enumerate(findings, start=1):
        if finding.rel_path != current_file:
            current_file = finding.rel_path
            print(f"\n{colors.bold(colors.blue('File:'))} {colors.bold(current_file)}")

        badge = colors.severity_badge(finding.severity)
        location = f"L{finding.line}:C{finding.column}"
        print(
            f"  {idx:>2}. {badge} {colors.bold(finding.rule_name)} "
            + colors.dim(f"({finding.category} @ {location})")
        )
        print(f"      {colors.dim('Match:')}   {colors.magenta(finding.masked_secret)}")
        print(f"      {colors.dim('Snippet:')} {finding.masked_line_snippet}")
        if not finding.auto_fix:
            print(f"      {colors.yellow('Note:')}    {finding.remediation_note}")

    print()


def print_cleanup_summary(summary: Dict[str, Any], colors: Colors) -> None:
    """Print the summary of files ignored or sanitized during remediation."""
    print()
    print(colors.cyan(colors.bold("[*] Remediation Summary")))
    print(colors.dim("-" * 72))

    if summary["gitignore_added"]:
        print(
            colors.green(
                f"[+] Updated {summary['gitignore_path']} with {len(summary['gitignore_added'])} "
                f"pattern(s) (local files kept intact):"
            )
        )
        for entry in summary["gitignore_added"]:
            print(f"    - {entry}")

    for mod in summary["modified_files"]:
        print(
            colors.green(
                f"[✓] Sanitized {mod['file']} ({mod['replacements']} replacement(s))"
            )
        )

    if not summary["gitignore_added"] and not summary["modified_files"]:
        print(colors.yellow("[*] No files were automatically modified."))

    if summary["manual_review_findings"]:
        print(
            colors.yellow(
                f"\n[!] {len(summary['manual_review_findings'])} finding(s) require manual review "
                "(auto-fix skipped to preserve code syntax):"
            )
        )
        for f in summary["manual_review_findings"]:
            print(f"    - {f.rel_path}:L{f.line} [{f.rule_name}] -> {f.remediation_note}")

    for err in summary["errors"]:
        print(colors.red(f"[!] Error: {err}"), file=sys.stderr)


def build_json_payload(
    findings: Sequence[Finding],
    stats: Dict[str, Any],
    remediation: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a JSON-serializable report payload with masked secrets only."""
    serialized_findings = [
        {
            "rule_id": f.rule_id,
            "rule_name": f.rule_name,
            "category": f.category,
            "severity": f.severity,
            "file": f.rel_path,
            "line": f.line,
            "column": f.column,
            "masked_secret": f.masked_secret,
            "masked_snippet": f.masked_line_snippet,
            "entropy": f.entropy,
            "auto_fixable": f.auto_fix,
            "is_unignored_file": f.is_unignored_file,
            "remediation": f.remediation_note,
        }
        for f in findings
    ]

    payload: Dict[str, Any] = {
        "tool": "PrePush-ZeroLeak",
        "version": VERSION,
        "summary": stats,
        "findings": serialized_findings,
    }
    if remediation is not None:
        payload["remediation"] = {
            "gitignore_path": remediation["gitignore_path"],
            "gitignore_added": remediation["gitignore_added"],
            "preserved_secret_files": remediation["preserved_secret_files"],
            "modified_files": remediation["modified_files"],
            "manual_review_count": len(remediation["manual_review_findings"]),
            "errors": remediation["errors"],
        }
    return payload


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="zeroleak",
        description=(
            "PrePush-ZeroLeak: Fast, zero-dependency secret & security misconfiguration "
            "scanner with interactive auto-remediation."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=os.getcwd(),
        help="File or directory to scan (default: current working directory).",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Automatically sanitize findings without prompting.",
    )
    parser.add_argument(
        "--no-prompt",
        action="store_true",
        help="Scan only; skip the interactive y/n cleanup prompt.",
    )
    parser.add_argument(
        "--install-hook",
        action="store_true",
        help="Install an executable .git/hooks/pre-commit hook blocking CRITICAL/HIGH leaks.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output scan results in JSON format.",
    )
    parser.add_argument(
        "--severity",
        choices=("all", "high", "critical"),
        default="all",
        help="Minimum severity level to report (default: all).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output.",
    )
    return parser.parse_args(argv)


def _pause_if_double_clicked(launched_without_args: bool) -> None:
    if launched_without_args:
        try:
            input("\nPress Enter to exit...")
        except (EOFError, KeyboardInterrupt):
            pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    launched_without_args = argv is None and len(sys.argv) == 1
    args = parse_args(argv)

    use_color = (
        not args.no_color
        and not args.json
        and not os.environ.get("NO_COLOR")
        and sys.stdout.isatty()
    )
    colors = Colors(enabled=use_color)

    target_path = Path(args.path).resolve() if args.path else Path(os.getcwd()).resolve()

    if args.install_hook:
        exit_code = install_pre_commit_hook(target_path, colors)
        _pause_if_double_clicked(launched_without_args)
        return exit_code

    if not target_path.exists():
        if args.json:
            print(json.dumps({"error": f"Path does not exist: {target_path}"}, indent=2))
        else:
            print(colors.red(f"[!] Error: Target path does not exist: {target_path}"), file=sys.stderr)
        _pause_if_double_clicked(launched_without_args)
        return 1

    rules = build_rules()
    threshold = SEVERITY_FILTER_THRESHOLDS[args.severity]
    findings, stats = run_scan(target_path, rules, severity_threshold=threshold)
    root_dir = Path(stats["root_dir"])

    if args.json:
        remediation_summary: Optional[Dict[str, Any]] = None
        if args.fix and findings:
            remediation_summary = sanitize_findings(findings, root_dir)
        payload = build_json_payload(findings, stats, remediation=remediation_summary)
        print(json.dumps(payload, indent=2))
        if not findings:
            return 0
        if remediation_summary is not None:
            remaining = len(remediation_summary["manual_review_findings"]) + len(
                remediation_summary["errors"]
            )
            return 0 if remaining == 0 else 1
        return 1

    print_banner(colors)
    print_console_report(findings, stats, colors)

    if not findings:
        _pause_if_double_clicked(launched_without_args)
        return 0

    should_fix = False
    if args.fix:
        should_fix = True
    elif not args.no_prompt:
        try:
            answer = input(
                colors.bold("[?] Do you want to automatically sanitize/fix all found leaks? [y/N]: ")
            ).strip().lower()
            should_fix = answer in {"y", "yes"}
        except (EOFError, KeyboardInterrupt):
            print()
            should_fix = False

    if should_fix:
        summary = sanitize_findings(findings, root_dir)
        print_cleanup_summary(summary, colors)
        remaining = len(summary["manual_review_findings"]) + len(summary["errors"])
        _pause_if_double_clicked(launched_without_args)
        return 0 if remaining == 0 else 1

    _pause_if_double_clicked(launched_without_args)
    return 1


if __name__ == "__main__":
    sys.exit(main())