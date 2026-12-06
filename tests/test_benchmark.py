"""Tests for synthetic workload generation and benchmarking."""

from __future__ import annotations

import json
from pathlib import Path

from voiceguard import audit_batch, generate_synthetic_conversations, run_benchmark
from voiceguard.cli import main


def test_large_synthetic_batch_audit() -> None:
    conversations = generate_synthetic_conversations(count=1500, seed=42)
    report = audit_batch({"conversations": conversations})
    summary = report["summary"]
    assert summary["total_conversations"] == 1500
    assert summary["flagged_conversations"] + summary["clear_conversations"] == 1500
    assert summary["flagged_conversations"] > 0
    assert summary["clear_conversations"] > 0


def test_benchmark_metrics_and_cli(tmp_path: Path) -> None:
    metrics = run_benchmark(count=1000, seed=7)
    assert metrics["benchmark_type"] == "local_synthetic_in_memory"
    assert metrics["conversations_processed"] == 1000
    assert metrics["elapsed_seconds"] > 0
    assert metrics["conversations_per_second"] > 0
    assert "python_version" in metrics["environment"]
    assert "platform" in metrics["environment"]

    out_path = tmp_path / "bench.json"
    exit_code = main(["benchmark", "--count", "500", "--seed", "42", "--output", str(out_path)])
    assert exit_code == 0
    parsed = json.loads(out_path.read_text(encoding="utf-8"))
    assert parsed["conversations_processed"] == 500
