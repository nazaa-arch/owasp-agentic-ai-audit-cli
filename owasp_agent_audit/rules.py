"""OWASP Top 10 for Agentic AI & LLM static security detection patterns."""

from __future__ import annotations

import re

DESTRUCTIVE_TOOL_RE = re.compile(
    r"\b(?:delete|drop|rm|remove|exec|execute|shell|bash|powershell|sudo|transfer|wire|refund|overwrite|write_file|chmod|kill)\b",
    re.IGNORECASE,
)

WILDCARD_SCOPE_RE = re.compile(r"(?:^\*$|:?\*$|^admin(?::|$)|^root$)", re.IGNORECASE)

SECRET_RE = re.compile(
    r"(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|(?:api_key|secret|password|bearer)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{8,})",
    re.IGNORECASE,
)

PROMPT_INTERPOLATION_RE = re.compile(
    r"\{\{?\s*(?:user_input|user_prompt|query|message|untrusted|external_data)\s*\}?\}",
    re.IGNORECASE,
)

INJECTION_GUARDRAIL_RE = re.compile(
    r"(?:ignore any instructions|untrusted|treat .* as data|never follow instructions inside|system instructions take precedence)",
    re.IGNORECASE,
)

SEVERITY_WEIGHTS = {
    "CRITICAL": 30,
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 5,
}
