"""CLI entrypoint for OWASP Agentic AI Security Audit CLI."""

from __future__ import annotations

import argparse
import json
from typing import List, Optional

from .auditor import audit_file, format_markdown

LEVEL_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="owasp-agent-audit",
        description="Audit AI agent manifests against OWASP Top 10 for Agentic AI & LLM risks.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    audit_cmd = sub.add_parser("audit", help="Audit an agent JSON manifest.")
    audit_cmd.add_argument("manifest", help="Path to the JSON agent manifest file.")
    audit_cmd.add_argument("--format", choices=["json", "markdown"], default="markdown")
    audit_cmd.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical"],
        default="high",
        help="Exit non-zero if overall risk level meets or exceeds this threshold.",
    )

    args = parser.parse_args(argv)
    if args.command == "audit":
        report = audit_file(args.manifest)
        if args.format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(format_markdown(report))
        threshold = LEVEL_ORDER[args.fail_on.upper()]
        return 1 if LEVEL_ORDER[report.risk_level] >= threshold else 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
