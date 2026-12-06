"""Runtime system invariant checks for VoiceGuard."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from voiceguard.models import (
    AuditStatus,
    Finding,
    InvariantViolationError,
    NormalizedConversation,
    Severity,
)
from voiceguard.policies import customer_requested_human, is_conversation_escalated


def verify_conversation_input_invariant(conversation: NormalizedConversation) -> None:
    """Verify every accepted conversation has a valid ID and at least one turn."""
    if not isinstance(conversation.conversation_id, str) or not conversation.conversation_id.strip():
        raise InvariantViolationError("Accepted conversation must have a non-empty conversation_id.")
    if not conversation.turns or len(conversation.turns) < 1:
        raise InvariantViolationError(
            f"Accepted conversation '{conversation.conversation_id}' must have at least one valid turn."
        )
    for expected_idx, turn in enumerate(conversation.turns):
        if turn.turn_index != expected_idx:
            raise InvariantViolationError(
                f"Conversation '{conversation.conversation_id}' has non-sequential turn index {turn.turn_index}."
            )
        if not isinstance(turn.text, str) or not turn.text.strip():
            raise InvariantViolationError(
                f"Conversation '{conversation.conversation_id}' turn {expected_idx} has empty text."
            )


def verify_finding_invariants(finding: Finding, expected_conversation_id: str) -> None:
    """Verify required fields and conversation isolation for an individual finding."""
    if finding.conversation_id != expected_conversation_id:
        raise InvariantViolationError(
            f"Cross-conversation leakage detected: finding belongs to '{finding.conversation_id}', "
            f"expected '{expected_conversation_id}'."
        )
    if not finding.policy_id.strip():
        raise InvariantViolationError("Finding must specify a non-empty policy_id.")
    if not isinstance(finding.severity, Severity):
        raise InvariantViolationError("Finding must specify a valid Severity.")
    if not finding.explanation.strip():
        raise InvariantViolationError("Finding must specify a non-empty explanation.")


def verify_escalation_invariant(
    conversation: NormalizedConversation,
    findings: Sequence[Finding],
    escalation_policy_enabled: bool = True,
) -> tuple[bool, bool]:
    """Verify human-assistance requests are either escalated or flagged under POL-004.

    Returns (human_assistance_requested, escalated_to_human).
    """
    request_turns = customer_requested_human(conversation)
    if not request_turns:
        escalated = is_conversation_escalated(conversation)
        return False, escalated

    escalated = is_conversation_escalated(conversation, request_turns[0])
    if escalation_policy_enabled and not escalated:
        has_pol_004 = any(f.policy_id == "POL-004" for f in findings)
        if not has_pol_004:
            raise InvariantViolationError(
                f"Conversation '{conversation.conversation_id}' requested human assistance at "
                f"turn(s) {request_turns} without escalation or a POL-004 finding."
            )
    return True, escalated


def verify_report_invariants(report: dict[str, Any]) -> None:
    """Verify aggregate counts and per-conversation verdict consistency in an audit report."""
    summary = report.get("summary")
    results = report.get("results")
    if not isinstance(summary, dict) or not isinstance(results, list):
        raise InvariantViolationError("Audit report must contain 'summary' dict and 'results' list.")

    total_conversations = summary.get("total_conversations")
    flagged_conversations = summary.get("flagged_conversations")
    clear_conversations = summary.get("clear_conversations")
    total_violations = summary.get("total_violations")
    by_policy = summary.get("violations_by_policy")
    by_severity = summary.get("violations_by_severity")

    if total_conversations != len(results):
        raise InvariantViolationError(
            f"Summary total_conversations ({total_conversations}) != len(results) ({len(results)})."
        )
    if flagged_conversations + clear_conversations != total_conversations:
        raise InvariantViolationError(
            "Summary flagged_conversations + clear_conversations does not equal total_conversations."
        )

    counted_flagged = 0
    counted_clear = 0
    counted_violations = 0
    policy_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {sev.value: 0 for sev in Severity}
    seen_ids: set[str] = set()

    for item in results:
        conv_id = item.get("conversation_id")
        if conv_id in seen_ids:
            raise InvariantViolationError(f"Duplicate conversation_id '{conv_id}' in audit report.")
        seen_ids.add(conv_id)

        findings = item.get("findings", [])
        status = item.get("status")
        is_safe = item.get("is_safe")

        if findings:
            counted_flagged += 1
            if status != AuditStatus.FLAGGED.value or is_safe is not False:
                raise InvariantViolationError(
                    f"Flagged conversation '{conv_id}' has inconsistent status={status}, is_safe={is_safe}."
                )
        else:
            counted_clear += 1
            if status != AuditStatus.CLEAR.value or is_safe is not True:
                raise InvariantViolationError(
                    f"Clear conversation '{conv_id}' has inconsistent status={status}, is_safe={is_safe}."
                )

        counted_violations += len(findings)
        for finding in findings:
            if finding.get("conversation_id") != conv_id:
                raise InvariantViolationError(
                    f"Finding conversation_id mismatch inside result '{conv_id}'."
                )
            pol_id = finding["policy_id"]
            sev = finding["severity"]
            policy_counts[pol_id] = policy_counts.get(pol_id, 0) + 1
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

    if counted_flagged != flagged_conversations or counted_clear != clear_conversations:
        raise InvariantViolationError("Summary flagged/clear counts do not match result statuses.")
    if counted_violations != total_violations:
        raise InvariantViolationError(
            f"Summary total_violations ({total_violations}) != counted ({counted_violations})."
        )
    if by_policy != policy_counts:
        raise InvariantViolationError("Summary violations_by_policy does not match per-finding counts.")
    if by_severity != severity_counts:
        raise InvariantViolationError("Summary violations_by_severity does not match per-finding counts.")
