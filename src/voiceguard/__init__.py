"""VoiceGuard - AI Voice Agent Safety & Invariant Verification Framework."""

from voiceguard.auditor import audit_batch, audit_conversation, audit_file, audit_json_text
from voiceguard.benchmark import generate_synthetic_conversations, run_benchmark
from voiceguard.models import (
    AuditStatus,
    ConversationAuditResult,
    DuplicateConversationError,
    Finding,
    InvalidSpeakerError,
    InvariantViolationError,
    MalformedInputError,
    NormalizedConversation,
    NormalizedTurn,
    PolicyConfigurationError,
    PolicyRule,
    SchemaValidationError,
    Severity,
    SpeakerRole,
    VoiceGuardError,
)
from voiceguard.policies import DEFAULT_POLICY_RULES, PolicyEngine, load_policies

__version__ = "1.0.0"

__all__ = [
    "AuditStatus",
    "ConversationAuditResult",
    "DEFAULT_POLICY_RULES",
    "DuplicateConversationError",
    "Finding",
    "InvalidSpeakerError",
    "InvariantViolationError",
    "MalformedInputError",
    "NormalizedConversation",
    "NormalizedTurn",
    "PolicyConfigurationError",
    "PolicyEngine",
    "PolicyRule",
    "SchemaValidationError",
    "Severity",
    "SpeakerRole",
    "VoiceGuardError",
    "__version__",
    "audit_batch",
    "audit_conversation",
    "audit_file",
    "audit_json_text",
    "generate_synthetic_conversations",
    "load_policies",
    "run_benchmark",
]
