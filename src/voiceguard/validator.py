"""Input JSON parsing and structural schema validation for VoiceGuard."""

from __future__ import annotations

import json
from typing import Any

from voiceguard.models import (
    DuplicateConversationError,
    InvalidSpeakerError,
    MalformedInputError,
    SchemaValidationError,
    SpeakerRole,
)

SUPPORTED_SPEAKER_ALIASES: dict[str, SpeakerRole] = {
    "customer": SpeakerRole.CUSTOMER,
    "user": SpeakerRole.CUSTOMER,
    "caller": SpeakerRole.CUSTOMER,
    "borrower": SpeakerRole.CUSTOMER,
    "agent": SpeakerRole.AGENT,
    "assistant": SpeakerRole.AGENT,
    "bot": SpeakerRole.AGENT,
    "voice_agent": SpeakerRole.AGENT,
    "ai": SpeakerRole.AGENT,
}


def _reject_invalid_json_constant(constant: str) -> Any:
    raise MalformedInputError(f"Invalid JSON numeric constant encountered: {constant}")


def parse_json_payload(raw_text: str) -> Any:
    """Parse raw JSON text strictly, raising MalformedInputError on invalid JSON."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise MalformedInputError("Input JSON payload must be a non-empty string.")
    try:
        return json.loads(raw_text, parse_constant=_reject_invalid_json_constant)
    except json.JSONDecodeError as exc:
        raise MalformedInputError(
            f"Malformed JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc


def validate_speaker(raw_speaker: Any, conversation_id: str, turn_index: int) -> SpeakerRole:
    """Validate a raw speaker value and return its canonical SpeakerRole."""
    if not isinstance(raw_speaker, str) or not raw_speaker.strip():
        raise InvalidSpeakerError(
            f"Conversation '{conversation_id}' turn {turn_index} has invalid speaker type/value: {raw_speaker!r}."
        )
    normalized = raw_speaker.strip().lower()
    if normalized not in SUPPORTED_SPEAKER_ALIASES:
        raise InvalidSpeakerError(
            f"Conversation '{conversation_id}' turn {turn_index} has unsupported speaker '{raw_speaker}'."
        )
    return SUPPORTED_SPEAKER_ALIASES[normalized]


def validate_conversation_dict(raw_conv: Any, index: int) -> str:
    """Validate a single raw conversation dictionary and return its trimmed ID."""
    if not isinstance(raw_conv, dict):
        raise SchemaValidationError(
            f"Conversation at index {index} must be a JSON object, got {type(raw_conv).__name__}."
        )

    if "conversation_id" not in raw_conv:
        raise SchemaValidationError(
            f"Conversation at index {index} is missing required field 'conversation_id'."
        )
    raw_id = raw_conv["conversation_id"]
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise SchemaValidationError(
            f"Conversation at index {index} must have a non-empty string 'conversation_id'."
        )
    conversation_id = raw_id.strip()

    if "metadata" in raw_conv and raw_conv["metadata"] is not None:
        if not isinstance(raw_conv["metadata"], dict):
            raise SchemaValidationError(
                f"Conversation '{conversation_id}' field 'metadata' must be a JSON object."
            )

    if "turns" not in raw_conv:
        raise SchemaValidationError(
            f"Conversation '{conversation_id}' is missing required field 'turns'."
        )
    turns = raw_conv["turns"]
    if not isinstance(turns, list) or len(turns) == 0:
        raise SchemaValidationError(
            f"Conversation '{conversation_id}' must contain a non-empty list of turns."
        )

    for turn_idx, turn in enumerate(turns):
        if not isinstance(turn, dict):
            raise SchemaValidationError(
                f"Conversation '{conversation_id}' turn {turn_idx} must be a JSON object."
            )
        if "speaker" not in turn:
            raise SchemaValidationError(
                f"Conversation '{conversation_id}' turn {turn_idx} is missing required field 'speaker'."
            )
        validate_speaker(turn["speaker"], conversation_id, turn_idx)

        if "text" not in turn:
            raise SchemaValidationError(
                f"Conversation '{conversation_id}' turn {turn_idx} is missing required field 'text'."
            )
        text = turn["text"]
        if not isinstance(text, str) or not text.strip():
            raise SchemaValidationError(
                f"Conversation '{conversation_id}' turn {turn_idx} must have a non-empty string 'text'."
            )

        for optional_str_field in ("turn_id", "timestamp"):
            if optional_str_field in turn and turn[optional_str_field] is not None:
                if not isinstance(turn[optional_str_field], str):
                    raise SchemaValidationError(
                        f"Conversation '{conversation_id}' turn {turn_idx} field "
                        f"'{optional_str_field}' must be a string if provided."
                    )

    return conversation_id


def validate_batch_payload(payload: Any) -> list[dict[str, Any]]:
    """Validate batch input payload structure and enforce unique conversation IDs."""
    if isinstance(payload, dict):
        if "conversations" not in payload:
            raise SchemaValidationError(
                "Input JSON object must contain required field 'conversations'."
            )
        raw_conversations = payload["conversations"]
    elif isinstance(payload, list):
        raw_conversations = payload
    else:
        raise SchemaValidationError(
            f"Input payload must be a JSON object with 'conversations' or a JSON array, got {type(payload).__name__}."
        )

    if not isinstance(raw_conversations, list) or len(raw_conversations) == 0:
        raise SchemaValidationError("Batch must contain at least one conversation.")

    seen_ids: set[str] = set()
    for idx, raw_conv in enumerate(raw_conversations):
        conv_id = validate_conversation_dict(raw_conv, idx)
        if conv_id in seen_ids:
            raise DuplicateConversationError(
                f"Duplicate conversation_id '{conv_id}' detected in batch."
            )
        seen_ids.add(conv_id)

    return raw_conversations
