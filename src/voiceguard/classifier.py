"""Risk classification and severity aggregation for VoiceGuard."""

from __future__ import annotations

from collections.abc import Sequence

from voiceguard.models import AuditStatus, Finding


def classify_conversation_risk(findings: Sequence[Finding]) -> tuple[AuditStatus, bool, str]:
    """Derive audit status, safety boolean, and highest severity risk level."""
    if not findings:
        return AuditStatus.CLEAR, True, "NONE"

    highest = max(findings, key=lambda item: item.severity.rank).severity
    return AuditStatus.FLAGGED, False, highest.value
