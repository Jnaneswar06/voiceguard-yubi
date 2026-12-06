"""Structured JSON audit reporting and aggregate metrics generation."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from voiceguard.invariants import verify_report_invariants
from voiceguard.models import ConversationAuditResult, Severity

REPORT_SCHEMA_VERSION = "1.0.0"


def build_audit_report(results: list[ConversationAuditResult]) -> dict[str, Any]:
    """Build a verified JSON-serializable audit report with aggregate metrics."""
    flagged_count = 0
    clear_count = 0
    total_violations = 0
    violations_by_policy: dict[str, int] = {}
    violations_by_severity: dict[str, int] = {sev.value: 0 for sev in Severity}

    serialized_results: list[dict[str, Any]] = []
    for result in results:
        if result.findings:
            flagged_count += 1
        else:
            clear_count += 1

        for finding in result.findings:
            total_violations += 1
            violations_by_policy[finding.policy_id] = (
                violations_by_policy.get(finding.policy_id, 0) + 1
            )
            violations_by_severity[finding.severity.value] = (
                violations_by_severity.get(finding.severity.value, 0) + 1
            )

        serialized_results.append(result.to_dict())

    report: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_conversations": len(results),
            "flagged_conversations": flagged_count,
            "clear_conversations": clear_count,
            "total_violations": total_violations,
            "violations_by_policy": dict(sorted(violations_by_policy.items())),
            "violations_by_severity": violations_by_severity,
        },
        "results": serialized_results,
    }

    verify_report_invariants(report)
    return report
