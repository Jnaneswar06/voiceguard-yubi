"""Transcript normalization from validated raw payloads to canonical models."""

from __future__ import annotations

from typing import Any

from voiceguard.models import NormalizedConversation, NormalizedTurn, SpeakerRole
from voiceguard.validator import validate_speaker


def normalize_text(text: str) -> str:
    """Normalize excessive whitespace while preserving punctuation and case."""
    return " ".join(text.split())


def normalize_speaker(raw_speaker: Any, conversation_id: str, turn_index: int) -> SpeakerRole:
    """Normalize a speaker field into a canonical SpeakerRole."""
    return validate_speaker(raw_speaker, conversation_id, turn_index)


def normalize_conversation(raw_conv: dict[str, Any]) -> NormalizedConversation:
    """Convert a validated conversation dictionary into an immutable NormalizedConversation."""
    conversation_id = raw_conv["conversation_id"].strip()
    raw_metadata = raw_conv.get("metadata")
    metadata = dict(raw_metadata) if isinstance(raw_metadata, dict) else {}

    normalized_turns: list[NormalizedTurn] = []
    for idx, raw_turn in enumerate(raw_conv["turns"]):
        speaker = normalize_speaker(raw_turn["speaker"], conversation_id, idx)
        text = normalize_text(raw_turn["text"])
        turn_id = raw_turn.get("turn_id")
        timestamp = raw_turn.get("timestamp")
        normalized_turns.append(
            NormalizedTurn(
                turn_index=idx,
                speaker=speaker,
                text=text,
                turn_id=turn_id.strip() if isinstance(turn_id, str) else None,
                timestamp=timestamp.strip() if isinstance(timestamp, str) else None,
            )
        )

    return NormalizedConversation(
        conversation_id=conversation_id,
        turns=tuple(normalized_turns),
        metadata=metadata,
    )


def normalize_batch(raw_conversations: list[dict[str, Any]]) -> list[NormalizedConversation]:
    """Normalize a list of validated conversation dictionaries."""
    return [normalize_conversation(conv) for conv in raw_conversations]
