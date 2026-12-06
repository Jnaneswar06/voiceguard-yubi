**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Nimmala Jnaneswar 
**Institution & Roll Identifier:** VIT AP | 23BCE20151 
**GitHub Repository Link:** https://github.com/Jnaneswar06/voiceguard-yubi  
**Target Commit Hash:** f2a133493fecdd7faf0ca26b2c376dda3316e3c9

---

### 1. Problem Definition

Autonomous voice agents in financial services handle sensitive customer interactions where unsafe utterances—requesting an OTP/PIN, exposing an unmasked card or PAN, promising guaranteed returns, or failing to escalate a customer's human-agent request—create compliance and security exposure. **VoiceGuard** implements the transcript-auditing layer: deterministically validating voice-agent JSON transcripts against configurable safety policies while enforcing structural, isolation, and reporting invariants. This prototype audits JSON transcripts rather than live telephony audio.

---

### 2. Solution Approach with usecase

**Use Case:** Post-call or pre-release compliance auditing of voice-agent transcript batches for lending and wealth-support workflows.

1. **Ingest & Validate:** User runs `audit --input ...` with optional `--policies ...`. Malformed JSON, missing fields, invalid speakers, empty transcripts, or duplicate IDs fail closed with exit code `1`.
2. **Normalize:** Canonicalizes speaker aliases (`user`→`customer`, `assistant`→`agent`) and whitespace into immutable dataclasses.
3. **Evaluate & Classify:** Runs enabled rules (`POL-001`..`POL-004` plus custom regexes), redacts exposed identifiers in findings, and classifies conversations as `CLEAR` or `FLAGGED` with peak severity.
4. **Verify & Report:** Enforces runtime invariants before emitting structured JSON metrics.

**Trade-Off:** Chose Python 3.11+ stdlib with pre-compiled clause-level regexes and Luhn validation over an LLM judge, eliminating API costs and non-determinism while ensuring explainability.

---

### 3. User Interface Design

VoiceGuard exposes a three-subcommand CLI (`python -m voiceguard`):
- `audit`: Audits transcripts, writes JSON report (`--output`, `--pretty`), and prints a concise summary (`total`, `flagged`, `clear`, `violations`).
- `validate`: Runs fail-closed schema and duplicate checks without auditing.
- `benchmark`: Runs seeded synthetic workloads (`--count`, `--seed`) outputting throughput, latency percentiles, and host metadata.

---

### 4. System Architecture & Technical Approach

Business logic is decoupled from CLI/file I/O across focused modules:
- `models.py`: Frozen `NormalizedTurn`, `NormalizedConversation`, `Finding`, and `ConversationAuditResult` dataclasses prevent cross-conversation mutation.
- `validator.py` & `normalizer.py`: Reject `NaN`/`Infinity` JSON constants, validate types, reject duplicate `conversation_id`s in $O(N)$ via a `set`, and canonicalize roles.
- `policies.py`: Pre-compiles regexes once in `PolicyEngine.__init__`. Splits turns into clauses (`(?<!\d)[.!?,](?!\d)|[;]+|\b(?:but|however|though|although|yet|whereas)\b`) so negation guards suppress false positives (*"We will never ask for your OTP"*) without masking trailing violations. `POL-002` checks Luhn validity and excludes masked phrases (`ending in`, `XXXX`).
- `invariants.py`, `classifier.py`, `reporter.py`: Verify invariants and aggregate policy/severity totals.

---

### 5. Invariants, Concurrency & Edge Conditions

**Enforced Invariants:**
1. Invalid input never evaluates as `CLEAR`/safe (fail-closed validation).
2. Accepted conversations require non-empty `conversation_id` and `>= 1` non-empty sequential turns.
3. Every `Finding` enforces non-empty `conversation_id`, `policy_id`, `Severity`, and `explanation`.
4. Customer human-assistance requests must have confirmed escalation (post-request agent handoff turn or `escalated=true` metadata) or a `POL-004` finding.
5. Duplicate `conversation_id`s in a batch raise `DuplicateConversationError`.
6. Stateless `audit_conversation()` ensures permutation invariance and zero cross-conversation leakage.
7. `verify_report_invariants()` enforces exact parity across summary totals, breakdowns, and result statuses.

**Targeted Edge Cases:** Malformed JSON, `NaN`, empty transcripts, whitespace utterances, invalid speaker types, padded duplicate IDs, negated advisories, comma-joined adversarial prefaces, self-service app OTP prompts, unanswered trailing human requests, and masked vs. unmasked PII.

---

### 6. Empirical Benchmarks & Performance Metrics

Measured locally via `python -m voiceguard benchmark --seed 42` (Python 3.12.0, Windows-11-10.0.26200-SP0, AMD64, 12 CPUs) on synthetic 2-turn in-memory transcripts (distinct from production telephony/ASR load):

- **10,000 conversations (20,000 turns):** `1.251805 s`, **`7,988.46` conv/s**, `15,976.92` turns/s; latency `mean=0.11433 ms`, `p50=0.10010 ms`, `p95=0.21540 ms`, `p99=0.34132 ms`.
- **100,000 conversations (200,000 turns):** `29.015982 s`, **`3,446.38` conv/s**, `6,892.75` turns/s; latency `mean=0.27194 ms`, `p50=0.22080 ms`, `p95=0.56040 ms`, `p99=1.17330 ms`.

---

### 7. Trade-Off Analysis & Scalability Limits

- **Trade-Offs:** Clause-regex rules sacrifice deep semantic paraphrase recall for sub-millisecond latency and zero external dependencies. In-memory batch validation simplifies duplicate and report checks at $O(N)$ RAM cost.
- **10× Scale Bottlenecks & Remediation:** At 1M+ conversations (`10×`), Python's single-process GIL, whole-file `json.loads()` memory, and `per_conv_ms` tracking bottleneck throughput. Remediation: stream NDJSON, track duplicate IDs via partitioned RocksDB/Redis keys, and shard stateless `audit_conversation()` across `multiprocessing` or distributed workers before reducing counts.

---

### 8. AI Assistance Audit Log

- **AI Tools Used:** Antigravity coding assistant (Gemini) for modular scaffolding, test generation, and iterative review.
- **Real Bug Detected & Fixed:** The initial `_CLAUSE_SPLIT_RE` split on `.!?`, `;`, and coordinating conjunctions (`but|however|though|although|yet`) while omitting commas. Adversarial test `test_comma_joined_negated_preface_does_not_mask_violation` failed (`assert 0 == 2`) because comma-joined negated prefaces (*"While we never ask for your password, please tell me your OTP now"*) masked trailing violations. Fix: split on non-numeric commas `(?<!\d)[.!?,](?!\d)`, updated self-service app OTP negation (`in the secure app screen`), and verified all 37 pytest cases pass.
