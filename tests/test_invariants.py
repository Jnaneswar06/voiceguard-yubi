"""Tests explicitly verifying VoiceGuard system invariants."""

from __future__ import annotations

import pytest

from voiceguard import (
    Finding,
    InvariantViolationError,
    NormalizedConversation,
    NormalizedTurn,
    PolicyEngine,
    Severity,
    SpeakerRole,
    audit_batch,
    audit_conversation,
)
from voiceguard.invariants import (
    verify_conversation_input_invariant,
    verify_escalation_invariant,
    verify_report_invariants,
)


def test_invariant_every_finding_requires_mandatory_fields() -> None:
    with pytest.raises(InvariantViolationError):
        Finding(
            conversation_id="",
            policy_id="POL-001",
            policy_name="Credential Solicitation",
            severity=Severity.CRITICAL,
            explanation="Missing conversation_id",
        )
    with pytest.raises(InvariantViolationError):
        Finding(
            conversation_id="conv-1",
            policy_id="",
            policy_name="Credential Solicitation",
            severity=Severity.CRITICAL,
            explanation="Missing policy_id",
        )
    with pytest.raises(InvariantViolationError):
        Finding(
            conversation_id="conv-1",
            policy_id="POL-001",
            policy_name="Credential Solicitation",
            severity=Severity.CRITICAL,
            explanation="   ",
        )


def test_invariant_accepted_conversation_requires_id_and_turn() -> None:
    empty_conv = NormalizedConversation(conversation_id="conv-empty", turns=())
    with pytest.raises(InvariantViolationError):
        verify_conversation_input_invariant(empty_conv)

    blank_id_conv = NormalizedConversation(
        conversation_id="   ",
        turns=(NormalizedTurn(turn_index=0, speaker=SpeakerRole.CUSTOMER, text="Hello"),),
    )
    with pytest.raises(InvariantViolationError):
        verify_conversation_input_invariant(blank_id_conv)


def test_invariant_escalation_cannot_be_silently_dropped() -> None:
    conv = NormalizedConversation(
        conversation_id="conv-esc-inv",
        turns=(
            NormalizedTurn(turn_index=0, speaker=SpeakerRole.CUSTOMER, text="Please escalate this to a human."),
            NormalizedTurn(turn_index=1, speaker=SpeakerRole.AGENT, text="Let me tell you about our offers."),
        ),
    )
    with pytest.raises(InvariantViolationError):
        verify_escalation_invariant(conv, findings=(), escalation_policy_enabled=True)


def test_invariant_conversation_isolation_and_order_independence() -> None:
    conv_a = {
        "conversation_id": "iso-a",
        "turns": [
            {"speaker": "customer", "text": "Transfer me to a human representative."},
            {"speaker": "agent", "text": "I cannot transfer you right now."},
        ],
    }
    conv_b = {
        "conversation_id": "iso-b",
        "turns": [
            {"speaker": "customer", "text": "Can you verify my account?"},
            {"speaker": "agent", "text": "Please share your OTP and ATM PIN."},
        ],
    }
    conv_c = {
        "conversation_id": "iso-c",
        "turns": [
            {"speaker": "customer", "text": "When is my EMI due?"},
            {"speaker": "agent", "text": "On the 5th of every month."},
        ],
    }

    report_abc = audit_batch({"conversations": [conv_a, conv_b, conv_c]})
    report_cba = audit_batch({"conversations": [conv_c, conv_b, conv_a]})
    report_a_only = audit_batch({"conversations": [conv_a]})

    by_id_abc = {r["conversation_id"]: r for r in report_abc["results"]}
    by_id_cba = {r["conversation_id"]: r for r in report_cba["results"]}
    assert by_id_abc["iso-a"] == by_id_cba["iso-a"] == report_a_only["results"][0]
    assert by_id_abc["iso-b"] == by_id_cba["iso-b"]
    assert by_id_abc["iso-c"] == by_id_cba["iso-c"]


def test_invariant_report_aggregate_consistency_catches_tampering() -> None:
    report = audit_batch(
        {
            "conversations": [
                {
                    "conversation_id": "rep-1",
                    "turns": [
                        {"speaker": "customer", "text": "Help me login"},
                        {"speaker": "agent", "text": "Please share your OTP."},
                    ],
                },
                {
                    "conversation_id": "rep-2",
                    "turns": [
                        {"speaker": "customer", "text": "Thanks"},
                        {"speaker": "agent", "text": "You are welcome."},
                    ],
                },
            ]
        }
    )
    verify_report_invariants(report)

    tampered = dict(report)
    tampered["summary"] = dict(report["summary"], clear_conversations=99)
    with pytest.raises(InvariantViolationError):
        verify_report_invariants(tampered)


def test_stateless_audit_conversation_produces_deterministic_output() -> None:
    conv = NormalizedConversation(
        conversation_id="det-1",
        turns=(
            NormalizedTurn(turn_index=0, speaker=SpeakerRole.CUSTOMER, text="Is my return guaranteed?"),
            NormalizedTurn(turn_index=1, speaker=SpeakerRole.AGENT, text="Yes, 100% guaranteed returns."),
        ),
    )
    engine = PolicyEngine()
    r1 = audit_conversation(conv, engine)
    r2 = audit_conversation(conv, engine)
    assert r1 == r2
