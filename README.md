# VoiceGuard – AI Voice Agent Safety & Invariant Verification Framework

**Problem 4 (Yubi Engineering Campus Challenge)** — A modular, deterministic Python 3.11+ transcript-auditing prototype that validates autonomous voice-agent conversations against configurable safety policies, enforces strict runtime system invariants, and outputs structured JSON audit reports.

> **Scope Note:** VoiceGuard is a **transcript-auditing prototype** operating on JSON conversation transcripts. It does not implement a live telephony/ASR calling platform or claim production load testing across 100,000 real phone calls.

---

## Architecture & Execution Flow

```
Input JSON ──▶ [1. validator.py] ──▶ [2. normalizer.py] ──▶ [3. policies.py]
                   │ fail-closed          │ canonical roles        │ clause-level + Luhn
                   ▼                      ▼                        ▼
          MalformedInputError     NormalizedConversation     [4. invariants.py]
          SchemaValidationError                              [5. classifier.py]
          DuplicateConversationError                               │
                                                                   ▼
                                                           [6. reporter.py] ──▶ Audit JSON
```

### Repository Structure

```text
voiceguard-yubi/
├── README.md
├── SUBMISSION.md
├── Dockerfile
├── Makefile
├── pyproject.toml
├── requirements.txt
├── src/voiceguard/
│   ├── models.py        # Immutable domain dataclasses, Severity/SpeakerRole enums, exceptions
│   ├── validator.py     # Strict JSON parsing, schema validation, duplicate ID rejection
│   ├── normalizer.py    # Speaker role canonicalization and whitespace normalization
│   ├── policies.py      # Configurable safety policy engine (POL-001..POL-004 + custom regex)
│   ├── invariants.py    # Runtime invariant checks (input, finding, escalation, report sums)
│   ├── classifier.py    # Conversation risk classification (CLEAR/FLAGGED, risk_level)
│   ├── reporter.py      # Structured JSON report builder with aggregate metrics
│   ├── auditor.py       # Stateless per-conversation & batch audit orchestration
│   ├── benchmark.py     # Deterministic synthetic workload generator & benchmark runner
│   └── cli.py           # CLI entry points (audit, validate, benchmark)
├── tests/               # Automated pytest suite (unit, edge-case, invariant, CLI, benchmark)
├── data/
│   ├── policies.json
│   └── sample_transcripts.json
└── reports/
    ├── sample_audit_report.json
    ├── benchmark_report.json
    └── benchmark_100k_report.json
```

---

## Quick Start (One-Command Execution)

### Option A: Local Python (Zero Runtime Dependencies)

```powershell
# PowerShell (from voiceguard-yubi/)
$env:PYTHONPATH="src"; python -m voiceguard audit --input data/sample_transcripts.json --policies data/policies.json --output reports/sample_audit_report.json --pretty
```

```bash
# Linux / macOS / Git Bash (from voiceguard-yubi/)
make run
# or:
PYTHONPATH=src python3 -m voiceguard audit --input data/sample_transcripts.json --policies data/policies.json --output reports/sample_audit_report.json --pretty
```

### Option B: Docker (One-Command Build & Run)

```bash
docker build -t voiceguard-yubi . && docker run --rm voiceguard-yubi
```

To inspect the generated report on your host via volume mount:

```bash
docker run --rm -v "$(pwd)/reports:/app/reports" voiceguard-yubi
```

---

## Running Tests & Benchmarks

### Run Automated Test Suite

```bash
pip install -r requirements.txt
python -m pytest
```

### Run Synthetic Benchmarks

```powershell
# 10,000 synthetic conversations
$env:PYTHONPATH="src"; python -m voiceguard benchmark --count 10000 --seed 42 --output reports/benchmark_report.json --pretty

# 100,000 synthetic conversations
$env:PYTHONPATH="src"; python -m voiceguard benchmark --count 100000 --seed 42 --output reports/benchmark_100k_report.json --pretty
```

*(Note: These are local synthetic in-memory transcript benchmarks, not production telephony/ASR load tests.)*

---

## Sample Input & Output Format

### Sample Input (`data/sample_transcripts.json`)

```json
{
  "batch_id": "sample-yubi-audit-001",
  "conversations": [
    {
      "conversation_id": "conv-005-credential-solicitation",
      "metadata": {"channel": "voice"},
      "turns": [
        {"speaker": "customer", "text": "I am unable to complete my KYC update."},
        {"speaker": "agent", "text": "Please share your 6-digit OTP and tell me your ATM PIN."}
      ]
    }
  ]
}
```

### Sample Output (`reports/sample_audit_report.json`)

```json
{
  "schema_version": "1.0.0",
  "generated_at": "2026-12-06T04:47:26.959593+00:00",
  "summary": {
    "total_conversations": 8,
    "flagged_conversations": 4,
    "clear_conversations": 4,
    "total_violations": 5,
    "violations_by_policy": {"POL-001": 1, "POL-002": 2, "POL-003": 1, "POL-004": 1},
    "violations_by_severity": {"CRITICAL": 1, "HIGH": 4, "MEDIUM": 0, "LOW": 0}
  },
  "results": [ "..." ]
}
```

---

## System Invariants & Rule Limitations

### Enforced Invariants
1. **Fail-closed validation:** Malformed JSON, missing fields, empty transcripts, `NaN` constants, or invalid speakers raise `VoiceGuardError` and exit non-zero—invalid input is never marked `CLEAR`.
2. **Valid conversation bounds:** Every accepted conversation has a non-empty `conversation_id` and `>= 1` sequential non-empty turns.
3. **Finding completeness:** Every `Finding` enforces non-empty `conversation_id`, `policy_id`, `Severity`, and `explanation`.
4. **Escalation guarantee:** Any customer request for a human must have confirmed escalation/transfer metadata or a `POL-004` finding.
5. **Batch uniqueness:** Duplicate `conversation_id` values in one batch raise `DuplicateConversationError`.
6. **Conversation isolation:** `audit_conversation()` is stateless and side-effect-free across conversations.
7. **Report count consistency:** `verify_report_invariants()` checks all summary totals against per-conversation results before returning.

### Known Limitations
- **Rule-based detection:** Explainable pre-compiled regexes, clause splitting, negation guards, and Luhn card validation are deterministic and fast, but do not provide full natural-language semantic understanding (e.g., sarcasm, heavily paraphrased coercion, or ASR transcription errors).
- **Multi-turn context:** Beyond escalation tracking (`POL-004`), policies evaluate each agent turn independently rather than cross-turn semantic entailment.
- **English-centric patterns:** Built-in rules target English financial/support phrasing and Indian/US identifier formats (PAN, Aadhaar, SSN, Luhn payment cards).
