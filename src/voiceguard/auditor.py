"""Core stateless audit pipeline orchestrating validation, evaluation, and invariants."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from voiceguard.classifier import classify_conversation_risk
from voiceguard.invariants import (
    verify_conversation_input_invariant,
    verify_escalation_invariant,
    verify_finding_invariants,
)
from voiceguard.models import (
    ConversationAuditResult,
    MalformedInputError,
    NormalizedConversation,
)
from voiceguard.normalizer import normalize_batch
from voiceguard.policies import PolicyEngine, load_policies
from voiceguard.reporter import build_audit_report
from voiceguard.validator import parse_json_payload, validate_batch_payload


def audit_conversation(
    conversation: NormalizedConversation,
    policy_engine: PolicyEngine,
) -> ConversationAuditResult:
    """Audit one normalized conversation independently with zero cross-conversation state."""
    verify_conversation_input_invariant(conversation)

    findings = tuple(policy_engine.evaluate(conversation))
    for finding in findings:
        verify_finding_invariants(finding, conversation.conversation_id)

    human_requested, escalated = verify_escalation_invariant(
        conversation,
        findings,
        escalation_policy_enabled=policy_engine.is_policy_enabled("POL-004"),
    )

    status, is_safe, risk_level = classify_conversation_risk(findings)
    return ConversationAuditResult(
        conversation_id=conversation.conversation_id,
        status=status,
        is_safe=is_safe,
        risk_level=risk_level,
        turn_count=len(conversation.turns),
        findings=findings,
        human_assistance_requested=human_requested,
        escalated_to_human=escalated,
    )


def audit_batch(
    payload: Any,
    policy_engine: PolicyEngine | None = None,
) -> dict[str, Any]:
    """Validate, normalize, and audit a parsed JSON batch payload into a report dictionary."""
    engine = policy_engine or PolicyEngine()
    raw_conversations = validate_batch_payload(payload)
    normalized_conversations = normalize_batch(raw_conversations)

    results = [audit_conversation(conv, engine) for conv in normalized_conversations]
    return build_audit_report(results)


def audit_json_text(
    raw_text: str,
    policy_engine: PolicyEngine | None = None,
) -> dict[str, Any]:
    """Parse raw JSON text and audit the contained conversation batch."""
    payload = parse_json_payload(raw_text)
    return audit_batch(payload, policy_engine=policy_engine)


def audit_file(
    input_path: Path,
    policy_path: Path | None = None,
) -> dict[str, Any]:
    """Read a JSON transcript file and return a verified audit report dictionary."""
    try:
        raw_text = input_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise MalformedInputError(f"Failed to read UTF-8 input file '{input_path}': {exc}") from exc

    engine = load_policies(policy_path)
    return audit_json_text(raw_text, policy_engine=engine)
