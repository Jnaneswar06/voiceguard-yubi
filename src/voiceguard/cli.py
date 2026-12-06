"""Command-line interface for VoiceGuard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from voiceguard.auditor import audit_file
from voiceguard.benchmark import run_benchmark
from voiceguard.models import MalformedInputError, VoiceGuardError
from voiceguard.normalizer import normalize_batch
from voiceguard.policies import load_policies
from voiceguard.validator import parse_json_payload, validate_batch_payload


def _write_json_output(data: dict[str, object], output_path: Path | None, pretty: bool) -> None:
    indent = 2 if pretty else None
    serialized = json.dumps(data, indent=indent)
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(serialized + "\n", encoding="utf-8")
    else:
        print(serialized)


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="voiceguard",
        description="VoiceGuard - AI Voice Agent Safety & Invariant Verification Framework",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_cmd = subparsers.add_parser("audit", help="Audit a JSON transcript batch against safety policies.")
    audit_cmd.add_argument("--input", required=True, type=Path, help="Path to input JSON transcript file.")
    audit_cmd.add_argument("--output", type=Path, default=None, help="Path to write JSON audit report.")
    audit_cmd.add_argument("--policies", type=Path, default=None, help="Optional JSON policy configuration path.")
    audit_cmd.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    validate_cmd = subparsers.add_parser("validate", help="Validate transcript JSON structure without auditing.")
    validate_cmd.add_argument("--input", required=True, type=Path, help="Path to input JSON transcript file.")

    bench_cmd = subparsers.add_parser("benchmark", help="Run a reproducible synthetic throughput benchmark.")
    bench_cmd.add_argument("--count", type=int, default=10000, help="Number of synthetic conversations to audit.")
    bench_cmd.add_argument("--seed", type=int, default=42, help="Random seed for synthetic workload generation.")
    bench_cmd.add_argument("--policies", type=Path, default=None, help="Optional JSON policy configuration path.")
    bench_cmd.add_argument("--output", type=Path, default=None, help="Path to write JSON benchmark report.")
    bench_cmd.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the VoiceGuard CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        if args.command == "audit":
            report = audit_file(args.input, policy_path=args.policies)
            _write_json_output(report, args.output, args.pretty)
            if args.output is not None:
                summary = report["summary"]
                print(
                    f"Audit complete: total={summary['total_conversations']}, "
                    f"flagged={summary['flagged_conversations']}, "
                    f"clear={summary['clear_conversations']}, "
                    f"violations={summary['total_violations']} -> {args.output}"
                )
            return 0

        if args.command == "validate":
            try:
                raw_text = args.input.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise MalformedInputError(f"Failed to read UTF-8 input file '{args.input}': {exc}") from exc
            payload = parse_json_payload(raw_text)
            raw_convs = validate_batch_payload(payload)
            normalized = normalize_batch(raw_convs)
            print(f"Validation succeeded: {len(normalized)} valid conversation(s).")
            return 0

        if args.command == "benchmark":
            engine = load_policies(args.policies)
            metrics = run_benchmark(count=args.count, seed=args.seed, policy_engine=engine)
            _write_json_output(metrics, args.output, args.pretty)
            if args.output is not None:
                print(
                    f"Benchmark complete: processed={metrics['conversations_processed']}, "
                    f"elapsed={metrics['elapsed_seconds']}s, "
                    f"throughput={metrics['conversations_per_second']} conv/s -> {args.output}"
                )
            return 0

    except (VoiceGuardError, ValueError) as exc:
        print(f"ERROR [{type(exc).__name__}]: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
