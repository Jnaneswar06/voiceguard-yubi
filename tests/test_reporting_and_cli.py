"""Tests for aggregate reporting, CLI commands, and sample dataset execution."""

from __future__ import annotations

import json
from pathlib import Path

from voiceguard.cli import main


def test_cli_audit_and_validate_on_sample_data(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    sample_input = repo_root / "data" / "sample_transcripts.json"
    policies_file = repo_root / "data" / "policies.json"
    output_file = tmp_path / "audit_out.json"

    assert main(["validate", "--input", str(sample_input)]) == 0
    assert (
        main(
            [
                "audit",
                "--input",
                str(sample_input),
                "--policies",
                str(policies_file),
                "--output",
                str(output_file),
                "--pretty",
            ]
        )
        == 0
    )

    report = json.loads(output_file.read_text(encoding="utf-8"))
    summary = report["summary"]
    assert summary["total_conversations"] == 8
    assert summary["clear_conversations"] == 4
    assert summary["flagged_conversations"] == 4
    assert summary["total_violations"] >= 4
    assert sum(summary["violations_by_policy"].values()) == summary["total_violations"]
    assert sum(summary["violations_by_severity"].values()) == summary["total_violations"]


def test_cli_returns_nonzero_on_invalid_input(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.json"
    bad_file.write_text('{"conversations": []}', encoding="utf-8")
    assert main(["audit", "--input", str(bad_file)]) == 1
    assert main(["validate", "--input", str(bad_file)]) == 1
