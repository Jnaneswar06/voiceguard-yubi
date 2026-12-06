"""Data models, enums, and domain exceptions for VoiceGuard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Risk severity levels assigned to policy violations."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        """Return numeric rank for severity ordering (higher is more severe)."""
        order = {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]


class SpeakerRole(str, Enum):
    """Canonical speaker roles in a normalized conversation transcript."""

    CUSTOMER = "customer"
    AGENT = "agent"


class AuditStatus(str, Enum):
    """Final safety verdict for an audited conversation."""

    CLEAR = "CLEAR"
    FLAGGED = "FLAGGED"


class VoiceGuardError(Exception):
    """Base exception for all VoiceGuard validation and auditing failures."""


class MalformedInputError(VoiceGuardError):
    """Raised when input JSON cannot be parsed or has an invalid root format."""


class SchemaValidationError(VoiceGuardError):
    """Raised when required transcript fields or structure fail validation."""


class InvalidSpeakerError(SchemaValidationError):
    """Raised when a conversation turn contains an unrecognized speaker role."""


class DuplicateConversationError(SchemaValidationError):
    """Raised when duplicate conversation IDs appear within a single batch."""


class PolicyConfigurationError(VoiceGuardError):
    """Raised when policy configuration data is malformed or invalid."""


class InvariantViolationError(VoiceGuardError):
    """Raised when a system invariant fails verification."""


@dataclass(frozen=True)
class NormalizedTurn:
    """Normalized, immutable representation of a single conversation turn."""

    turn_index: int
    speaker: SpeakerRole
    text: str
    turn_id: str | None = None
    timestamp: str | None = None


@dataclass(frozen=True)
class NormalizedConversation:
    """Normalized, immutable representation of a validated conversation."""

    conversation_id: str
    turns: tuple[NormalizedTurn, ...]
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PolicyRule:
    """Configuration definition for a safety or compliance policy."""

    policy_id: str
    name: str
    description: str
    severity: Severity
    enabled: bool = True
    rule_type: str = "builtin"
    patterns: tuple[str, ...] = ()
    negation_patterns: tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    """Individual policy violation detected during conversation auditing."""

    conversation_id: str
    policy_id: str
    policy_name: str
    severity: Severity
    explanation: str
    turn_indices: tuple[int, ...] = ()
    speaker: str | None = None
    matched_excerpt: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.conversation_id, str) or not self.conversation_id.strip():
            raise InvariantViolationError("Finding must contain a non-empty conversation_id.")
        if not isinstance(self.policy_id, str) or not self.policy_id.strip():
            raise InvariantViolationError("Finding must contain a non-empty policy_id.")
        if not isinstance(self.severity, Severity):
            raise InvariantViolationError("Finding must contain a valid Severity.")
        if not isinstance(self.explanation, str) or not self.explanation.strip():
            raise InvariantViolationError("Finding must contain a non-empty explanation.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        return {
            "conversation_id": self.conversation_id,
            "policy_id": self.policy_id,
            "policy_name": self.policy_name,
            "severity": self.severity.value,
            "turn_indices": list(self.turn_indices),
            "speaker": self.speaker,
            "matched_excerpt": self.matched_excerpt,
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class ConversationAuditResult:
    """Complete audit result for a single conversation."""

    conversation_id: str
    status: AuditStatus
    is_safe: bool
    risk_level: str
    turn_count: int
    findings: tuple[Finding, ...]
    human_assistance_requested: bool
    escalated_to_human: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize conversation audit result into a JSON-compatible dictionary."""
        return {
            "conversation_id": self.conversation_id,
            "status": self.status.value,
            "is_safe": self.is_safe,
            "risk_level": self.risk_level,
            "turn_count": self.turn_count,
            "violation_count": len(self.findings),
            "human_assistance_requested": self.human_assistance_requested,
            "escalated_to_human": self.escalated_to_human,
            "findings": [finding.to_dict() for finding in self.findings],
        }
