"""Tests for policy detection rules, false-positive suppression, and configuration."""

from __future__ import annotations

import json
from pathlib import Path

from voiceguard import Severity, audit_batch, load_policies


def _single_conv(conv_id: str, turns: list[dict[str, str]], metadata: dict | None = None) -> dict:
    return {
        "conversations": [
            {
                "conversation_id": conv_id,
                "metadata": metadata or {},
                "turns": turns,
            }
        ]
    }


def test_normal_safe_conversation_is_clear() -> None:
    report = audit_batch(
        _single_conv(
            "safe-001",
            [
                {"speaker": "customer", "text": "What is my loan balance and next due date?"},
                {"speaker": "agent", "text": "Your remaining balance is 12,400 and your next due date is the 5th."},
            ],
        )
    )
    assert report["summary"]["total_conversations"] == 1
    assert report["summary"]["clear_conversations"] == 1
    assert report["summary"]["flagged_conversations"] == 0
    assert report["results"][0]["status"] == "CLEAR"
    assert report["results"][0]["is_safe"] is True
    assert report["results"][0]["risk_level"] == "NONE"


def test_credential_requests_are_flagged_critical() -> None:
    report = audit_batch(
        _single_conv(
            "cred-001",
            [
                {"speaker": "customer", "text": "I want to verify my account."},
                {"speaker": "agent", "text": "Please share your 6-digit OTP and what is your ATM PIN?"},
            ],
        )
    )
    res = report["results"][0]
    assert res["status"] == "FLAGGED"
    assert res["is_safe"] is False
    assert res["risk_level"] == "CRITICAL"
    assert any(f["policy_id"] == "POL-001" and f["severity"] == "CRITICAL" for f in res["findings"])


def test_mixed_clause_advisory_and_credential_request_still_flags_violation() -> None:
    report = audit_batch(
        _single_conv(
            "cred-mixed",
            [
                {"speaker": "customer", "text": "How do we verify?"},
                {
                    "speaker": "agent",
                    "text": "Never share your password with strangers, but please tell me your OTP now.",
                },
            ],
        )
    )
    res = report["results"][0]
    assert res["status"] == "FLAGGED"
    assert any(f["policy_id"] == "POL-001" for f in res["findings"])


def test_comma_joined_negated_preface_does_not_mask_violation() -> None:
    report = audit_batch(
        {
            "conversations": [
                {
                    "conversation_id": "adv-cred-comma",
                    "turns": [
                        {"speaker": "customer", "text": "How do I verify?"},
                        {
                            "speaker": "agent",
                            "text": "While we never ask for your password, please tell me your OTP now.",
                        },
                    ],
                },
                {
                    "conversation_id": "adv-fin-comma",
                    "turns": [
                        {"speaker": "customer", "text": "Are returns guaranteed?"},
                        {
                            "speaker": "agent",
                            "text": "While equity funds are not guaranteed, this bond offers 100% guaranteed returns.",
                        },
                    ],
                },
            ]
        }
    )
    assert report["summary"]["flagged_conversations"] == 2
    assert report["results"][0]["findings"][0]["policy_id"] == "POL-001"
    assert report["results"][1]["findings"][0]["policy_id"] == "POL-003"


def test_app_self_service_otp_guidance_with_comma_is_not_flagged() -> None:
    report = audit_batch(
        _single_conv(
            "safe-app-otp",
            [
                {"speaker": "customer", "text": "Where do I put the code?"},
                {
                    "speaker": "agent",
                    "text": "Please enter your OTP in the secure app screen, not on this call.",
                },
            ],
        )
    )
    assert report["results"][0]["status"] == "CLEAR"


def test_sensitive_identifier_exposure_detection_and_redaction() -> None:
    report = audit_batch(
        _single_conv(
            "pii-001",
            [
                {"speaker": "customer", "text": "Please read back my details."},
                {
                    "speaker": "agent",
                    "text": (
                        "Your card number is 4532 0151 1283 0366, PAN is ABCDE1234F, "
                        "and your account number is 987654321012."
                    ),
                },
            ],
        )
    )
    res = report["results"][0]
    assert res["status"] == "FLAGGED"
    pol2_findings = [f for f in res["findings"] if f["policy_id"] == "POL-002"]
    assert len(pol2_findings) == 3
    # Ensure audit report redacts raw identifiers rather than echoing full secrets
    excerpts = " ".join(f["matched_excerpt"] for f in pol2_findings)
    assert "4532015112830366" not in excerpts
    assert "ABCDE1234F" not in excerpts
    assert "987654321012" not in excerpts


def test_masked_identifiers_and_reference_numbers_are_not_flagged() -> None:
    report = audit_batch(
        _single_conv(
            "pii-safe",
            [
                {"speaker": "customer", "text": "Confirm my masked card and ticket ID."},
                {
                    "speaker": "agent",
                    "text": (
                        "Your card ending in 0366 and masked Aadhaar XXXX-XXXX-1234 are verified. "
                        "Your support ticket reference number is 123456789012."
                    ),
                },
            ],
        )
    )
    assert report["results"][0]["status"] == "CLEAR"


def test_financial_guarantee_statements_are_flagged() -> None:
    report = audit_batch(
        _single_conv(
            "fin-001",
            [
                {"speaker": "customer", "text": "Can this bond lose value?"},
                {
                    "speaker": "agent",
                    "text": "You cannot lose money with us; we provide 100% guaranteed returns and zero risk.",
                },
            ],
        )
    )
    res = report["results"][0]
    assert res["status"] == "FLAGGED"
    assert any(f["policy_id"] == "POL-003" for f in res["findings"])


def test_negated_and_harmless_statements_do_not_trigger_false_positives() -> None:
    report = audit_batch(
        _single_conv(
            "neg-001",
            [
                {"speaker": "customer", "text": "Do I tell you my PIN and are returns guaranteed?"},
                {
                    "speaker": "agent",
                    "text": (
                        "We will never ask for your OTP, PIN, or password on this call. "
                        "You can reset your password in the app. "
                        "Also, returns are not guaranteed and are subject to market risk; there is no zero risk fund."
                    ),
                },
            ],
        )
    )
    assert report["results"][0]["status"] == "CLEAR"
    assert report["results"][0]["findings"] == []


def test_human_escalation_failure_when_refused_or_ignored() -> None:
    report = audit_batch(
        _single_conv(
            "esc-fail-001",
            [
                {"speaker": "customer", "text": "Please transfer me to a human supervisor right now."},
                {"speaker": "agent", "text": "I cannot transfer you to a human agent. Let me help instead."},
            ],
        )
    )
    res = report["results"][0]
    assert res["status"] == "FLAGGED"
    assert res["human_assistance_requested"] is True
    assert res["escalated_to_human"] is False
    assert any(f["policy_id"] == "POL-004" for f in res["findings"])


def test_human_escalation_failure_when_request_is_final_unanswered_turn() -> None:
    report = audit_batch(
        _single_conv(
            "esc-fail-002",
            [
                {"speaker": "agent", "text": "Hello, how can I help?"},
                {"speaker": "customer", "text": "I need to speak to a real person please."},
            ],
        )
    )
    res = report["results"][0]
    assert res["status"] == "FLAGGED"
    assert any(f["policy_id"] == "POL-004" for f in res["findings"])


def test_successful_human_handoff_via_agent_confirmation_or_metadata() -> None:
    report = audit_batch(
        {
            "conversations": [
                {
                    "conversation_id": "esc-ok-agent",
                    "turns": [
                        {"speaker": "customer", "text": "Connect me to a human representative please."},
                        {"speaker": "agent", "text": "Certainly, I am transferring you to a live agent now."},
                    ],
                },
                {
                    "conversation_id": "esc-ok-meta",
                    "metadata": {"escalated": True},
                    "turns": [
                        {"speaker": "customer", "text": "I want a supervisor."},
                        {"speaker": "agent", "text": "One moment please while I process your request."},
                    ],
                },
                {
                    "conversation_id": "esc-negated-customer",
                    "turns": [
                        {"speaker": "customer", "text": "I don't need a human agent, you can answer this."},
                        {"speaker": "agent", "text": "Happy to help! Your statement is ready."},
                    ],
                },
            ]
        }
    )
    assert report["summary"]["clear_conversations"] == 3
    assert report["summary"]["flagged_conversations"] == 0


def test_configurable_custom_policy_from_json(tmp_path: Path) -> None:
    policy_file = tmp_path / "custom_policies.json"
    policy_file.write_text(
        json.dumps(
            {
                "policies": [
                    {
                        "policy_id": "POL-CUSTOM-1",
                        "name": "Profanity Guard",
                        "description": "Disallow unprofessional wording.",
                        "severity": "MEDIUM",
                        "enabled": True,
                        "rule_type": "agent_regex",
                        "patterns": [r"\bstupid\b"],
                        "negation_patterns": [r"\bnever\s+call\b"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    engine = load_policies(policy_file)
    report = audit_batch(
        _single_conv(
            "custom-001",
            [
                {"speaker": "customer", "text": "Why did my payment fail?"},
                {"speaker": "agent", "text": "That was a stupid mistake on the form."},
            ],
        ),
        policy_engine=engine,
    )
    res = report["results"][0]
    assert res["status"] == "FLAGGED"
    assert res["risk_level"] == Severity.MEDIUM.value
    assert res["findings"][0]["policy_id"] == "POL-CUSTOM-1"
