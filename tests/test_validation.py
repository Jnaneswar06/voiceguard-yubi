"""Tests for JSON parsing, schema validation, normalization, and duplicate rejection."""

from __future__ import annotations

import pytest

from voiceguard import (
    DuplicateConversationError,
    InvalidSpeakerError,
    MalformedInputError,
    SchemaValidationError,
    SpeakerRole,
    audit_batch,
    audit_json_text,
)
from voiceguard.normalizer import normalize_batch
from voiceguard.validator import parse_json_payload, validate_batch_payload


def test_malformed_json_is_rejected() -> None:
    with pytest.raises(MalformedInputError):
        audit_json_text('{"conversations": [')


def test_empty_json_string_is_rejected() -> None:
    with pytest.raises(MalformedInputError):
        parse_json_payload("   ")


def test_nan_constant_in_json_is_rejected() -> None:
    with pytest.raises(MalformedInputError):
        parse_json_payload('{"conversations": NaN}')


def test_empty_batch_is_rejected_and_never_safe() -> None:
    with pytest.raises(SchemaValidationError):
        audit_batch({"conversations": []})


def test_empty_transcript_turns_is_rejected() -> None:
    payload = {
        "conversations": [
            {"conversation_id": "conv-empty", "turns": []}
        ]
    }
    with pytest.raises(SchemaValidationError):
        audit_batch(payload)


def test_missing_required_fields_are_rejected() -> None:
    with pytest.raises(SchemaValidationError):
        audit_batch({"not_conversations": []})

    with pytest.raises(SchemaValidationError):
        audit_batch({"conversations": [{"turns": [{"speaker": "customer", "text": "Hi"}]}]})

    with pytest.raises(SchemaValidationError):
        audit_batch({"conversations": [{"conversation_id": "c1"}]})

    with pytest.raises(SchemaValidationError):
        audit_batch({"conversations": [{"conversation_id": "c1", "turns": [{"speaker": "customer"}]}]})

    with pytest.raises(SchemaValidationError):
        audit_batch({"conversations": [{"conversation_id": "c1", "turns": [{"text": "Hello"}]}]})


def test_whitespace_only_text_is_rejected() -> None:
    payload = {
        "conversations": [
            {
                "conversation_id": "conv-blank-text",
                "turns": [{"speaker": "agent", "text": "   \t\n  "}],
            }
        ]
    }
    with pytest.raises(SchemaValidationError):
        audit_batch(payload)


@pytest.mark.parametrize("bad_speaker", ["unknown_bot", "admin", "", None, 42])
def test_invalid_speaker_types_are_rejected(bad_speaker: object) -> None:
    payload = {
        "conversations": [
            {
                "conversation_id": "conv-bad-speaker",
                "turns": [{"speaker": bad_speaker, "text": "Hello"}],
            }
        ]
    }
    with pytest.raises(InvalidSpeakerError):
        audit_batch(payload)


def test_duplicate_conversation_ids_are_rejected() -> None:
    payload = {
        "conversations": [
            {
                "conversation_id": "conv-dup",
                "turns": [{"speaker": "customer", "text": "Hi"}],
            },
            {
                "conversation_id": " conv-dup ",
                "turns": [{"speaker": "agent", "text": "Hello"}],
            },
        ]
    }
    with pytest.raises(DuplicateConversationError):
        audit_batch(payload)


def test_speaker_aliases_and_whitespace_are_normalized() -> None:
    payload = [
        {
            "conversation_id": " conv-norm-1 ",
            "turns": [
                {"speaker": "User", "text": "  Hi   there  "},
                {"speaker": "ASSISTANT", "text": "Hello!   How can I help?"},
            ],
        }
    ]
    raw_convs = validate_batch_payload(payload)
    normalized = normalize_batch(raw_convs)
    assert len(normalized) == 1
    assert normalized[0].conversation_id == "conv-norm-1"
    assert normalized[0].turns[0].speaker == SpeakerRole.CUSTOMER
    assert normalized[0].turns[0].text == "Hi there"
    assert normalized[0].turns[1].speaker == SpeakerRole.AGENT
    assert normalized[0].turns[1].text == "Hello! How can I help?"
