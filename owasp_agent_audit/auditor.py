"""Core static auditor for AI agent manifests, tool definitions, and system prompts."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List

from .rules import (
    DESTRUCTIVE_TOOL_RE,
    INJECTION_GUARDRAIL_RE,
    PROMPT_INTERPOLATION_RE,
    SECRET_RE,
    SEVERITY_WEIGHTS,
    WILDCARD_SCOPE_RE,
)


@dataclass(frozen=True)
class AuditFinding:
    owasp_id: str
    category: str
    severity: str
    target: str
    message: str
    remediation: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class AuditReport:
    agent_name: str
    risk_score: int
    risk_level: str
    findings: List[AuditFinding]

    def to_dict(self) -> dict:
        return {
            "agent_name": self.agent_name,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def _compute_risk_level(score: int) -> str:
    if score >= 70:
        return "CRITICAL"
    if score >= 45:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"


def audit_manifest(manifest: Dict[str, Any]) -> AuditReport:
    """Audit an AI agent manifest dictionary against OWASP Agentic AI risks."""
    agent_name = str(manifest.get("name", "unnamed-agent"))
    system_prompt = str(manifest.get("system_prompt", ""))
    tools = manifest.get("tools") or []
    permissions = manifest.get("permissions") or []
    findings: List[AuditFinding] = []

    # 1. ASI01 / LLM01: Prompt Injection Susceptibility
    if PROMPT_INTERPOLATION_RE.search(system_prompt) and not INJECTION_GUARDRAIL_RE.search(system_prompt):
        findings.append(
            AuditFinding(
                owasp_id="ASI01/LLM01",
                category="Prompt Injection",
                severity="HIGH",
                target="system_prompt",
                message="System prompt directly interpolates untrusted user/external variables without explicit instruction-hierarchy guardrails.",
                remediation="Delimit untrusted inputs clearly and add explicit instructions treating external text as data only.",
            )
        )

    # 2. ASI03 / LLM02: Sensitive Information Disclosure
    serialized = json.dumps(manifest)
    if SECRET_RE.search(serialized):
        findings.append(
            AuditFinding(
                owasp_id="ASI03/LLM02",
                category="Sensitive Information Disclosure",
                severity="CRITICAL",
                target="manifest",
                message="Potential hardcoded API key, token, or credential detected in agent manifest or system prompt.",
                remediation="Move secrets to an environment vault or runtime secret manager and never embed credentials in prompts.",
            )
        )

    # 3. ASI02 / LLM06: Excessive Agency (wildcard permissions)
    for scope in permissions:
        if WILDCARD_SCOPE_RE.search(str(scope)):
            findings.append(
                AuditFinding(
                    owasp_id="ASI02/LLM06",
                    category="Excessive Agency",
                    severity="HIGH",
                    target=f"permissions:{scope}",
                    message=f"Overly broad or wildcard permission scope '{scope}' violates least privilege.",
                    remediation="Replace wildcard/admin scopes with narrowly scoped read/write permissions.",
                )
            )

    # 4. Tool-level checks: Excessive Agency, Supply Chain, and HITL
    for tool in tools:
        t_name = str(tool.get("name", "unknown_tool"))
        t_desc = str(tool.get("description", ""))
        requires_confirmation = bool(tool.get("requires_confirmation") or tool.get("hitl"))
        endpoint = str(tool.get("endpoint") or tool.get("url") or "")
        version = str(tool.get("version") or "")
        source = str(tool.get("source") or "")

        if DESTRUCTIVE_TOOL_RE.search(f"{t_name} {t_desc}") and not requires_confirmation:
            findings.append(
                AuditFinding(
                    owasp_id="ASI02/LLM06",
                    category="Excessive Agency",
                    severity="CRITICAL",
                    target=f"tool:{t_name}",
                    message=f"Destructive or privileged tool '{t_name}' does not enforce human confirmation (requires_confirmation=true).",
                    remediation="Require explicit human-in-the-loop approval before executing destructive tool calls.",
                )
            )

        if endpoint.startswith("http://"):
            findings.append(
                AuditFinding(
                    owasp_id="ASI04/LLM03",
                    category="Supply Chain & Unsecured Transport",
                    severity="HIGH",
                    target=f"tool:{t_name}",
                    message=f"External tool '{t_name}' uses unencrypted HTTP endpoint ({endpoint}).",
                    remediation="Enforce HTTPS/TLS with certificate verification for all remote tool/MCP endpoints.",
                )
            )

        if "@latest" in source or (source and not version):
            findings.append(
                AuditFinding(
                    owasp_id="ASI04/LLM03",
                    category="Supply Chain",
                    severity="MEDIUM",
                    target=f"tool:{t_name}",
                    message=f"External tool '{t_name}' references an unpinned dependency ('{source}') without a fixed version/digest.",
                    remediation="Pin external MCP servers and tool packages to an immutable semantic version or SHA digest.",
                )
            )

    # 5. ASI05: Missing Human-in-the-Loop / Unbounded Autonomy
    if manifest.get("auto_approve") is True:
        findings.append(
            AuditFinding(
                owasp_id="ASI05",
                category="Missing Human-in-the-Loop",
                severity="HIGH",
                target="auto_approve",
                message="Global 'auto_approve: true' disables human oversight for agent actions.",
                remediation="Disable global auto-approval and require explicit approval for state-changing actions.",
            )
        )

    max_steps = manifest.get("max_steps")
    if max_steps is None or (isinstance(max_steps, int) and max_steps > 25):
        findings.append(
            AuditFinding(
                owasp_id="ASI05",
                category="Unbounded Autonomy",
                severity="MEDIUM",
                target="max_steps",
                message="Agent manifest lacks a safe 'max_steps' loop limit (recommended <= 25).",
                remediation="Configure a bounded 'max_steps' budget and circuit breaker to prevent runaway loops.",
            )
        )

    raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings)
    risk_score = min(100, raw_score)
    return AuditReport(
        agent_name=agent_name,
        risk_score=risk_score,
        risk_level=_compute_risk_level(risk_score),
        findings=findings,
    )


def audit_file(path: str | Path) -> AuditReport:
    """Load a JSON agent manifest file and run the OWASP Agentic AI audit."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return audit_manifest(data)


def format_markdown(report: AuditReport) -> str:
    """Format an AuditReport as a readable Markdown security report."""
    lines = [
        f"# OWASP Agentic AI Audit Report: `{report.agent_name}`",
        "",
        f"- **Risk Score**: `{report.risk_score}/100`",
        f"- **Risk Level**: `{report.risk_level}`",
        f"- **Total Findings**: `{len(report.findings)}`",
        "",
    ]
    if not report.findings:
        lines.append("No OWASP Agentic AI risks detected.")
        return "\n".join(lines)

    lines.append("## Findings")
    lines.append("")
    for idx, f in enumerate(report.findings, start=1):
        lines.append(f"### {idx}. [{f.severity}] {f.owasp_id} — {f.category} (`{f.target}`)")
        lines.append(f"- **Issue**: {f.message}")
        lines.append(f"- **Remediation**: {f.remediation}")
        lines.append("")
    return "\n".join(lines)
