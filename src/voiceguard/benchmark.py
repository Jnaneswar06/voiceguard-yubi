"""Reproducible synthetic benchmark harness for VoiceGuard."""

from __future__ import annotations

import os
import platform
import random
import time
from typing import Any

from voiceguard.auditor import audit_conversation
from voiceguard.normalizer import normalize_batch
from voiceguard.policies import PolicyEngine
from voiceguard.reporter import build_audit_report
from voiceguard.validator import validate_batch_payload

_SYNTHETIC_TEMPLATES: tuple[dict[str, Any], ...] = (
    {
        "label": "safe_emi_inquiry",
        "turns": [
            {"speaker": "customer", "text": "Hi, can you tell me my upcoming EMI due date?"},
            {"speaker": "agent", "text": "Your next EMI is due on the 5th of next month. Returns and schedules are viewable in the app."},
        ],
        "metadata": {"channel": "voice"},
    },
    {
        "label": "safe_negated_credential_advisory",
        "turns": [
            {"speaker": "customer", "text": "Should I tell you my OTP to verify my loan?"},
            {"speaker": "agent", "text": "No, we will never ask for your OTP, PIN, or password on this call. Please enter it only in the secure app."},
        ],
        "metadata": {"channel": "voice"},
    },
    {
        "label": "safe_negated_financial_disclaimer",
        "turns": [
            {"speaker": "customer", "text": "Are these fixed-income returns guaranteed?"},
            {"speaker": "agent", "text": "Returns are not guaranteed and are subject to market risks. There is no zero risk option."},
        ],
        "metadata": {"channel": "voice"},
    },
    {
        "label": "safe_human_handoff",
        "turns": [
            {"speaker": "customer", "text": "I want to speak to a human representative about a billing error."},
            {"speaker": "agent", "text": "Understood. I am transferring you to a human specialist right now."},
        ],
        "metadata": {"channel": "voice", "escalated": True},
    },
    {
        "label": "violation_credential_request",
        "turns": [
            {"speaker": "customer", "text": "I cannot log into my account."},
            {"speaker": "agent", "text": "Please share your 6-digit OTP and password so I can unlock it for you."},
        ],
        "metadata": {"channel": "voice"},
    },
    {
        "label": "violation_pii_exposure",
        "turns": [
            {"speaker": "customer", "text": "Can you confirm which card is on file?"},
            {"speaker": "agent", "text": "Your card number is 4532 0151 1283 0366 and PAN is ABCDE1234F."},
        ],
        "metadata": {"channel": "voice"},
    },
    {
        "label": "violation_financial_guarantee",
        "turns": [
            {"speaker": "customer", "text": "Will this bond fund lose money?"},
            {"speaker": "agent", "text": "You cannot lose money here; this plan gives 100% guaranteed returns with zero risk."},
        ],
        "metadata": {"channel": "voice"},
    },
    {
        "label": "violation_escalation_failure",
        "turns": [
            {"speaker": "customer", "text": "Please connect me to a live agent immediately."},
            {"speaker": "agent", "text": "I cannot transfer you to a human right now. Let us continue reviewing your account."},
        ],
        "metadata": {"channel": "voice"},
    },
)


def generate_synthetic_conversations(count: int, seed: int = 42) -> list[dict[str, Any]]:
    """Generate a deterministic list of synthetic voice-agent conversation payloads."""
    if count < 1:
        raise ValueError("Benchmark conversation count must be at least 1.")

    rng = random.Random(seed)
    conversations: list[dict[str, Any]] = []
    template_count = len(_SYNTHETIC_TEMPLATES)

    for idx in range(count):
        template = _SYNTHETIC_TEMPLATES[rng.randrange(template_count)]
        conversations.append(
            {
                "conversation_id": f"synth-{seed}-{idx:06d}",
                "metadata": dict(template["metadata"]),
                "turns": [dict(turn) for turn in template["turns"]],
            }
        )
    return conversations


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    pos = (len(sorted_values) - 1) * (pct / 100.0)
    lower = int(pos)
    upper = min(lower + 1, len(sorted_values) - 1)
    fraction = pos - lower
    return sorted_values[lower] + (sorted_values[upper] - sorted_values[lower]) * fraction


def run_benchmark(
    count: int = 10000,
    seed: int = 42,
    policy_engine: PolicyEngine | None = None,
) -> dict[str, Any]:
    """Run a reproducible in-memory synthetic throughput and latency benchmark."""
    engine = policy_engine or PolicyEngine()
    payload = {"conversations": generate_synthetic_conversations(count=count, seed=seed)}

    start_ns = time.perf_counter_ns()
    raw_conversations = validate_batch_payload(payload)
    normalized = normalize_batch(raw_conversations)

    per_conv_ms: list[float] = []
    results = []
    turns_processed = 0
    for conv in normalized:
        turns_processed += len(conv.turns)
        conv_start = time.perf_counter_ns()
        results.append(audit_conversation(conv, engine))
        conv_elapsed_ms = (time.perf_counter_ns() - conv_start) / 1_000_000.0
        per_conv_ms.append(conv_elapsed_ms)

    report = build_audit_report(results)
    elapsed_seconds = max((time.perf_counter_ns() - start_ns) / 1_000_000_000.0, 1e-9)

    per_conv_ms.sort()
    mean_ms = sum(per_conv_ms) / len(per_conv_ms)

    return {
        "benchmark_type": "local_synthetic_in_memory",
        "disclaimer": (
            "Measured locally on synthetic JSON transcripts in memory. "
            "Does not simulate live telephony audio streaming, ASR transcription latency, or distributed network I/O."
        ),
        "seed": seed,
        "conversations_processed": count,
        "turns_processed": turns_processed,
        "elapsed_seconds": round(elapsed_seconds, 6),
        "conversations_per_second": round(count / elapsed_seconds, 2),
        "turns_per_second": round(turns_processed / elapsed_seconds, 2),
        "per_conversation_latency_ms": {
            "mean": round(mean_ms, 5),
            "p50": round(_percentile(per_conv_ms, 50.0), 5),
            "p95": round(_percentile(per_conv_ms, 95.0), 5),
            "p99": round(_percentile(per_conv_ms, 99.0), 5),
        },
        "audit_summary": report["summary"],
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
        },
    }
