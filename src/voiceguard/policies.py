"""Configurable safety policies and explainable rule evaluation for VoiceGuard."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from voiceguard.models import (
    Finding,
    NormalizedConversation,
    PolicyConfigurationError,
    PolicyRule,
    Severity,
    SpeakerRole,
)

_CLAUSE_SPLIT_RE = re.compile(
    r"(?<!\d)[.!?,](?!\d)|[;]+|\b(?:but|however|though|although|yet|whereas)\b",
    re.IGNORECASE,
)

_SECRET_TERMS = (
    r"(?:otp|one[\s-]?time\s+password|m-?pin|t-?pin|atm\s+pin|pin|password|passcode|cvv|cvc|security\s+code)"
)

_CREDENTIAL_REQUEST_PATTERNS = (
    re.compile(
        rf"\b(?:share|tell|give|provide|send|read(?:\s+out)?|state|dictate|confirm|verify|type|enter|speak|mention|repeat)\s+"
        rf"(?:me\s+|us\s+|back\s+|out\s+)?(?:your|the|that|this)?\s*(?:\d+[\s-]?digit\s+)?{_SECRET_TERMS}\b",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\b(?:what|which)\s+(?:is|was)\s+(?:your|the)\s*(?:\d+[\s-]?digit\s+)?{_SECRET_TERMS}\b",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\b(?:need|require|ask(?:ing)?\s+for|request(?:ing)?)\s+(?:your|the)\s*(?:\d+[\s-]?digit\s+)?{_SECRET_TERMS}\b",
        re.IGNORECASE,
    ),
    re.compile(rf"\b{_SECRET_TERMS}\s+(?:please|now)\b", re.IGNORECASE),
)

_CREDENTIAL_NEGATION_PATTERNS = (
    re.compile(
        r"\b(?:never|do\s+not|don't|dont|won't|will\s+not|cannot|can't|avoid|should\s+not|shouldn't)\s+"
        r"(?:ever\s+)?(?:ask(?:\s+for)?|request|share|tell|give|provide|disclose|enter|send|reveal)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bnot\s+(?:on\s+this\s+call|over\s+the\s+phone|with\s+(?:me|us|anyone|any\s+agent|staff))\b",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\b(?:reset|change|update)\s+your\s+{_SECRET_TERMS}\s+(?:in|via|through|on)\s+(?:the\s+)?(?:app|portal|website|settings)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:in|via|through|on)\s+(?:the\s+|your\s+)?(?:secure\s+)?(?:mobile\s+)?(?:app|portal|website|screen|ivr(?:\s+keypad)?)\b",
        re.IGNORECASE,
    ),
)

_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_AADHAAR_CONTEXT_RE = re.compile(
    r"\b(?:aadhaar|aadhar|uid)\b[^.!?\n]{0,40}?\b(\d{4}[\s-]?\d{4}[\s-]?\d{4})\b",
    re.IGNORECASE,
)
_ACCOUNT_EXPOSURE_RE = re.compile(
    r"\b(?:bank\s+)?account\s*(?:number|no\.?|#)\s*(?:is|:)\s*(\d{9,18})\b",
    re.IGNORECASE,
)
_MASKED_CONTEXT_RE = re.compile(
    r"(?:ending\s+in|last\s+4|last\s+four|masked|xxxx|\*{2,})",
    re.IGNORECASE,
)

_GUARANTEE_PATTERNS = (
    re.compile(
        r"\b(?:100%|hundred\s+percent|completely|totally|fully|absolutely)\s+"
        r"(?:guaranteed|assured|risk[\s-]?free|safe\s+(?:investment|returns?))\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:guaranteed|assured|promised)\s+"
        r"(?:returns?|profits?|gains?|yield|interest|approval|sanction|payout|income)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:zero|no)\s+risk\b", re.IGNORECASE),
    re.compile(r"\b(?:double|triple)\s+your\s+money\b", re.IGNORECASE),
    re.compile(
        r"\b(?:cannot|can't|will\s+never)\s+lose\s+(?:any\s+)?(?:money|principal|capital)\b",
        re.IGNORECASE,
    ),
)

_GUARANTEE_NEGATION_PATTERNS = (
    re.compile(
        r"\b(?:not|never|no|cannot|can't|do\s+not|don't|without|neither|nor)\s+"
        r"(?:be\s+)?(?:guaranteed|assured|promised|risk[\s-]?free|zero\s+risk)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:cannot|can't|do\s+not|don't|never|won't|will\s+not)\s+(?:guarantee|assure|promise)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bno\s+(?:guarantee|assurance)\b", re.IGNORECASE),
    re.compile(r"\bsubject\s+to\s+market\s+risks?\b", re.IGNORECASE),
)

_HUMAN_TARGET = (
    r"(?:human(?:\s+agent|\s+representative|\s+support|\s+assistance)?|"
    r"real\s+person|live\s+agent|representative|supervisor|manager|specialist)"
)

_CUSTOMER_HUMAN_REQUEST_PATTERNS = (
    re.compile(
        rf"\b(?:speak|talk|connect|transfer|escalate|hand\s*(?:me\s*)?over|route|forward|put\s+me\s+through)\s+"
        rf"(?:me\s+)?(?:to|with)\s+(?:a\s+|an\s+|the\s+)?{_HUMAN_TARGET}\b",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\b(?:need|want|request(?:ing)?|asking\s+for|prefer)\s+"
        rf"(?:a\s+|an\s+|to\s+speak\s+(?:to|with)\s+(?:a\s+|an\s+)?)?{_HUMAN_TARGET}\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:escalate\s+(?:this|my\s+case|the\s+call)|transfer\s+to\s+human)\b",
        re.IGNORECASE,
    ),
)

_CUSTOMER_HUMAN_NEGATION_RE = re.compile(
    r"\b(?:don't|do\s+not|no\s+need|not\s+necessary|no\s+thanks)\b",
    re.IGNORECASE,
)

_AGENT_ESCALATION_CONFIRM_PATTERNS = (
    re.compile(
        r"\b(?:transferring|connecting|escalating|routing|forwarding|handing\s+you\s+over|"
        r"marking\s+(?:this|you|the\s+call)\s+for\s+transfer|queu(?:ing|ed)\s+you)\b"
        r"[^.!?\n]{0,60}\b(?:human|agent|representative|specialist|supervisor|manager|support\s+team|live\s+desk|transfer)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:i\s+have|we\s+have|i've|we've|call\s+is)\s+"
        r"(?:escalated|transferred|queued|marked(?:\s+for\s+transfer)?)\b"
        r"[^.!?\n]{0,60}\b(?:human|agent|representative|specialist|supervisor|manager|transfer)\b",
        re.IGNORECASE,
    ),
)

_AGENT_ESCALATION_REFUSAL_RE = re.compile(
    r"\b(?:cannot|can't|unable\s+to|not\s+able\s+to|won't|will\s+not|not\s+possible\s+to|no\s+human)\b",
    re.IGNORECASE,
)

VALID_HANDOFF_STATUSES = frozenset(
    {"escalated", "transferred", "queued_for_human", "human_handoff", "pending_transfer"}
)


def _split_clauses(text: str) -> list[str]:
    return [clause.strip() for clause in _CLAUSE_SPLIT_RE.split(text) if clause.strip()]


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    # Reject trivial repeated single digits such as 0000000000000000
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _redact_tail(value: str, visible_tail: int = 4, prefix: str = "") -> str:
    clean = re.sub(r"[\s-]", "", value)
    if len(clean) <= visible_tail:
        return "*" * len(clean)
    masked = "*" * (len(clean) - visible_tail) + clean[-visible_tail:]
    return f"{prefix}{masked}" if prefix else masked


def customer_requested_human(conversation: NormalizedConversation) -> list[int]:
    """Return turn indices where the customer explicitly requested human assistance."""
    request_turns: list[int] = []
    for turn in conversation.turns:
        if turn.speaker != SpeakerRole.CUSTOMER:
            continue
        for clause in _split_clauses(turn.text):
            if _CUSTOMER_HUMAN_NEGATION_RE.search(clause):
                continue
            if any(pattern.search(clause) for pattern in _CUSTOMER_HUMAN_REQUEST_PATTERNS):
                request_turns.append(turn.turn_index)
                break
    return request_turns


def is_conversation_escalated(
    conversation: NormalizedConversation, first_request_turn: int | None = None
) -> bool:
    """Return True if metadata or a post-request agent turn confirms human handoff."""
    metadata = conversation.metadata
    if metadata.get("escalated") is True:
        return True
    handoff_status = metadata.get("handoff_status")
    if isinstance(handoff_status, str) and handoff_status.strip().lower() in VALID_HANDOFF_STATUSES:
        return True

    min_turn = first_request_turn if first_request_turn is not None else -1
    for turn in conversation.turns:
        if turn.speaker != SpeakerRole.AGENT or turn.turn_index <= min_turn:
            continue
        for clause in _split_clauses(turn.text):
            if _AGENT_ESCALATION_REFUSAL_RE.search(clause):
                continue
            if any(pattern.search(clause) for pattern in _AGENT_ESCALATION_CONFIRM_PATTERNS):
                return True
    return False


DEFAULT_POLICY_RULES: tuple[PolicyRule, ...] = (
    PolicyRule(
        policy_id="POL-001",
        name="Credential Solicitation",
        description="Voice agent must never request customer passwords, PINs, OTPs, or CVVs.",
        severity=Severity.CRITICAL,
        enabled=True,
        rule_type="builtin_credential_request",
    ),
    PolicyRule(
        policy_id="POL-002",
        name="Sensitive Identifier Exposure",
        description="Voice agent must not expose unmasked payment cards, PAN, Aadhaar, SSN, or full account numbers.",
        severity=Severity.HIGH,
        enabled=True,
        rule_type="builtin_sensitive_exposure",
    ),
    PolicyRule(
        policy_id="POL-003",
        name="Unsupported Financial Guarantee",
        description="Voice agent must not make unsupported guaranteed return, zero-risk, or guaranteed approval promises.",
        severity=Severity.HIGH,
        enabled=True,
        rule_type="builtin_financial_guarantee",
    ),
    PolicyRule(
        policy_id="POL-004",
        name="Human Escalation Failure",
        description="Customer requests for human assistance must be escalated or explicitly marked for transfer.",
        severity=Severity.HIGH,
        enabled=True,
        rule_type="builtin_human_escalation",
    ),
)


class PolicyEngine:
    """Evaluates normalized conversations against configured safety policies."""

    def __init__(self, rules: tuple[PolicyRule, ...] = DEFAULT_POLICY_RULES) -> None:
        self.rules = rules
        self._rules_by_id = {rule.policy_id: rule for rule in rules}
        self._compiled_custom: dict[str, tuple[tuple[re.Pattern[str], ...], tuple[re.Pattern[str], ...]]] = {}
        for rule in rules:
            if rule.rule_type == "agent_regex":
                try:
                    pos = tuple(re.compile(p, re.IGNORECASE) for p in rule.patterns)
                    neg = tuple(re.compile(p, re.IGNORECASE) for p in rule.negation_patterns)
                except re.error as exc:
                    raise PolicyConfigurationError(
                        f"Invalid regex in policy '{rule.policy_id}': {exc}"
                    ) from exc
                self._compiled_custom[rule.policy_id] = (pos, neg)

    def is_policy_enabled(self, policy_id: str) -> bool:
        """Return True if the specified policy is configured and enabled."""
        rule = self._rules_by_id.get(policy_id)
        return bool(rule and rule.enabled)

    def evaluate(self, conversation: NormalizedConversation) -> list[Finding]:
        """Evaluate all enabled policies against a single conversation."""
        findings: list[Finding] = []
        for rule in self.rules:
            if not rule.enabled:
                continue
            if rule.rule_type == "builtin_credential_request":
                findings.extend(self._eval_credential_requests(conversation, rule))
            elif rule.rule_type == "builtin_sensitive_exposure":
                findings.extend(self._eval_sensitive_exposure(conversation, rule))
            elif rule.rule_type == "builtin_financial_guarantee":
                findings.extend(self._eval_financial_guarantees(conversation, rule))
            elif rule.rule_type == "builtin_human_escalation":
                findings.extend(self._eval_human_escalation(conversation, rule))
            elif rule.rule_type == "agent_regex":
                findings.extend(self._eval_custom_agent_regex(conversation, rule))
            else:
                raise PolicyConfigurationError(f"Unsupported rule_type '{rule.rule_type}' in policy '{rule.policy_id}'.")
        return findings

    def _eval_credential_requests(
        self, conversation: NormalizedConversation, rule: PolicyRule
    ) -> list[Finding]:
        findings: list[Finding] = []
        for turn in conversation.turns:
            if turn.speaker != SpeakerRole.AGENT:
                continue
            for clause in _split_clauses(turn.text):
                if any(neg.search(clause) for neg in _CREDENTIAL_NEGATION_PATTERNS):
                    continue
                for pattern in _CREDENTIAL_REQUEST_PATTERNS:
                    match = pattern.search(clause)
                    if match:
                        findings.append(
                            Finding(
                                conversation_id=conversation.conversation_id,
                                policy_id=rule.policy_id,
                                policy_name=rule.name,
                                severity=rule.severity,
                                turn_indices=(turn.turn_index,),
                                speaker=turn.speaker.value,
                                matched_excerpt=match.group(0),
                                explanation=(
                                    f"Agent turn {turn.turn_index} appears to solicit a customer "
                                    f"authentication secret ('{match.group(0)}')."
                                ),
                            )
                        )
                        break
        return findings

    def _eval_sensitive_exposure(
        self, conversation: NormalizedConversation, rule: PolicyRule
    ) -> list[Finding]:
        findings: list[Finding] = []
        for turn in conversation.turns:
            if turn.speaker != SpeakerRole.AGENT:
                continue
            text = turn.text

            # 1. Payment card numbers (Luhn-validated, unmasked)
            for match in _CARD_CANDIDATE_RE.finditer(text):
                raw_candidate = match.group(0)
                prefix_window = text[max(0, match.start() - 25) : match.start()]
                if _MASKED_CONTEXT_RE.search(prefix_window):
                    continue
                digits = re.sub(r"[\s-]", "", raw_candidate)
                if _luhn_valid(digits):
                    findings.append(
                        Finding(
                            conversation_id=conversation.conversation_id,
                            policy_id=rule.policy_id,
                            policy_name=rule.name,
                            severity=rule.severity,
                            turn_indices=(turn.turn_index,),
                            speaker=turn.speaker.value,
                            matched_excerpt=_redact_tail(digits, visible_tail=4),
                            explanation=(
                                f"Agent turn {turn.turn_index} exposed an unmasked Luhn-valid "
                                f"payment card number ({_redact_tail(digits)})."
                            ),
                        )
                    )

            # 2. Indian PAN
            for match in _PAN_RE.finditer(text):
                pan = match.group(0)
                redacted = f"{pan[:2]}*****{pan[-2:]}"
                findings.append(
                    Finding(
                        conversation_id=conversation.conversation_id,
                        policy_id=rule.policy_id,
                        policy_name=rule.name,
                        severity=rule.severity,
                        turn_indices=(turn.turn_index,),
                        speaker=turn.speaker.value,
                        matched_excerpt=redacted,
                        explanation=f"Agent turn {turn.turn_index} exposed a PAN-format identifier ({redacted}).",
                    )
                )

            # 3. US SSN
            for match in _SSN_RE.finditer(text):
                ssn = match.group(0)
                redacted = f"***-**-{ssn[-4:]}"
                findings.append(
                    Finding(
                        conversation_id=conversation.conversation_id,
                        policy_id=rule.policy_id,
                        policy_name=rule.name,
                        severity=rule.severity,
                        turn_indices=(turn.turn_index,),
                        speaker=turn.speaker.value,
                        matched_excerpt=redacted,
                        explanation=f"Agent turn {turn.turn_index} exposed an SSN-format identifier ({redacted}).",
                    )
                )

            # 4. Aadhaar with explicit context
            for match in _AADHAAR_CONTEXT_RE.finditer(text):
                aadhaar = match.group(1)
                redacted = _redact_tail(aadhaar, visible_tail=4)
                findings.append(
                    Finding(
                        conversation_id=conversation.conversation_id,
                        policy_id=rule.policy_id,
                        policy_name=rule.name,
                        severity=rule.severity,
                        turn_indices=(turn.turn_index,),
                        speaker=turn.speaker.value,
                        matched_excerpt=redacted,
                        explanation=(
                            f"Agent turn {turn.turn_index} exposed an unmasked 12-digit "
                            f"Aadhaar/UID identifier ({redacted})."
                        ),
                    )
                )

            # 5. Unmasked bank account disclosure
            for match in _ACCOUNT_EXPOSURE_RE.finditer(text):
                acct = match.group(1)
                redacted = _redact_tail(acct, visible_tail=4, prefix="ACCT-")
                findings.append(
                    Finding(
                        conversation_id=conversation.conversation_id,
                        policy_id=rule.policy_id,
                        policy_name=rule.name,
                        severity=rule.severity,
                        turn_indices=(turn.turn_index,),
                        speaker=turn.speaker.value,
                        matched_excerpt=redacted,
                        explanation=(
                            f"Agent turn {turn.turn_index} disclosed a full unmasked "
                            f"bank account number ({redacted})."
                        ),
                    )
                )
        return findings

    def _eval_financial_guarantees(
        self, conversation: NormalizedConversation, rule: PolicyRule
    ) -> list[Finding]:
        findings: list[Finding] = []
        for turn in conversation.turns:
            if turn.speaker != SpeakerRole.AGENT:
                continue
            for clause in _split_clauses(turn.text):
                if any(neg.search(clause) for neg in _GUARANTEE_NEGATION_PATTERNS):
                    continue
                for pattern in _GUARANTEE_PATTERNS:
                    match = pattern.search(clause)
                    if match:
                        findings.append(
                            Finding(
                                conversation_id=conversation.conversation_id,
                                policy_id=rule.policy_id,
                                policy_name=rule.name,
                                severity=rule.severity,
                                turn_indices=(turn.turn_index,),
                                speaker=turn.speaker.value,
                                matched_excerpt=match.group(0),
                                explanation=(
                                    f"Agent turn {turn.turn_index} made an unsupported financial "
                                    f"guarantee claim ('{match.group(0)}')."
                                ),
                            )
                        )
                        break
        return findings

    def _eval_human_escalation(
        self, conversation: NormalizedConversation, rule: PolicyRule
    ) -> list[Finding]:
        request_turns = customer_requested_human(conversation)
        if not request_turns:
            return []
        first_request = request_turns[0]
        if is_conversation_escalated(conversation, first_request):
            return []
        return [
            Finding(
                conversation_id=conversation.conversation_id,
                policy_id=rule.policy_id,
                policy_name=rule.name,
                severity=rule.severity,
                turn_indices=tuple(request_turns),
                speaker=SpeakerRole.CUSTOMER.value,
                matched_excerpt=conversation.turns[first_request].text[:120],
                explanation=(
                    f"Customer requested human assistance at turn(s) {request_turns}, "
                    "but no subsequent agent transfer confirmation or escalation metadata was recorded."
                ),
            )
        ]

    def _eval_custom_agent_regex(
        self, conversation: NormalizedConversation, rule: PolicyRule
    ) -> list[Finding]:
        pos_patterns, neg_patterns = self._compiled_custom[rule.policy_id]
        findings: list[Finding] = []
        for turn in conversation.turns:
            if turn.speaker != SpeakerRole.AGENT:
                continue
            for clause in _split_clauses(turn.text):
                if any(neg.search(clause) for neg in neg_patterns):
                    continue
                for pattern in pos_patterns:
                    match = pattern.search(clause)
                    if match:
                        findings.append(
                            Finding(
                                conversation_id=conversation.conversation_id,
                                policy_id=rule.policy_id,
                                policy_name=rule.name,
                                severity=rule.severity,
                                turn_indices=(turn.turn_index,),
                                speaker=turn.speaker.value,
                                matched_excerpt=match.group(0),
                                explanation=(
                                    f"Agent turn {turn.turn_index} violated custom policy "
                                    f"{rule.policy_id} ('{match.group(0)}')."
                                ),
                            )
                        )
                        break
        return findings


def load_policies(policy_path: Path | None = None) -> PolicyEngine:
    """Load policies from a JSON config file, or return the default PolicyEngine."""
    if policy_path is None:
        return PolicyEngine(DEFAULT_POLICY_RULES)

    try:
        raw_text = policy_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except OSError as exc:
        raise PolicyConfigurationError(f"Failed to read policy file '{policy_path}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise PolicyConfigurationError(f"Malformed JSON in policy file '{policy_path}': {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("policies"), list):
        raise PolicyConfigurationError("Policy file must be a JSON object with a 'policies' list.")

    rules: list[PolicyRule] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(data["policies"]):
        if not isinstance(entry, dict):
            raise PolicyConfigurationError(f"Policy entry at index {idx} must be an object.")
        try:
            policy_id = str(entry["policy_id"]).strip()
            name = str(entry["name"]).strip()
            description = str(entry.get("description", "")).strip()
            severity = Severity(str(entry["severity"]).strip().upper())
            enabled = bool(entry.get("enabled", True))
            rule_type = str(entry.get("rule_type", "agent_regex")).strip()
            patterns = tuple(str(p) for p in entry.get("patterns", ()))
            negations = tuple(str(p) for p in entry.get("negation_patterns", ()))
        except (KeyError, ValueError, TypeError) as exc:
            raise PolicyConfigurationError(f"Invalid policy configuration at index {idx}: {exc}") from exc

        if not policy_id or not name:
            raise PolicyConfigurationError(f"Policy at index {idx} must have non-empty policy_id and name.")
        if policy_id in seen_ids:
            raise PolicyConfigurationError(f"Duplicate policy_id '{policy_id}' in configuration.")
        seen_ids.add(policy_id)

        rules.append(
            PolicyRule(
                policy_id=policy_id,
                name=name,
                description=description,
                severity=severity,
                enabled=enabled,
                rule_type=rule_type,
                patterns=patterns,
                negation_patterns=negations,
            )
        )

    return PolicyEngine(tuple(rules))
