"""Offline policy diagnostics with sealed held-out split provenance
(WP-P4-02, C10).

``derive_diagnostics`` mines FAILURE receipts from a ``tuning`` split into
deterministic, content-free ``DiagnosticRule``s and digest-only
``RegressionCandidate``s. ``validate_on_held_out`` replays those rules
read-only against an independently sealed ``held_out`` split — split
leakage (a rule sourced from the held-out split itself) is a hard error.
Rules never carry payload text: ids are sha256 prefixes, samples are
receipt digests, hits are counts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Sequence

from ...foundation.digest import sha256_canonical
from ...model.records import Receipt

SPLIT_ROLES = ("tuning", "held_out")

DIAGNOSTIC_ACTIONS = (
    "tighten_budget",
    "add_regression",
    "raise_hysteresis",
    "escalate_security_review",
    "investigate_storage",
)

_HEX_DIGEST_RE = re.compile(r"^[0-9a-f]{16,64}$")
_MAX_LABEL_CHARS = 64

# First reason codes that mark a completed/neutral operation on a
# receipt/2 — anything else (reject reasons, fallback failures, vetoes)
# is a failure signal for diagnostics. Receipt carries no outcome field;
# this vocabulary is the honest mapping onto real fields only.
_NON_FAILURE_FIRST_CODES = frozenset({
    "committed", "planner-act", "keep-now", "imported",
})

_SECURITY_TOKENS = ("security", "authority", "quarantine",
                    "disclosure", "replay", "tamper")
_STORAGE_TOKENS = ("storage", "cas", "lease", "blob", "quota")
_HYSTERESIS_TOKENS = ("hysteresis", "cooldown", "flip", "thrash")
_BUDGET_TOKENS = ("budget", "overflow", "size", "token")


def _non_empty_str(value: object, name: str, *, max_chars: int | None = None) -> None:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    if max_chars is not None and len(value) > max_chars:
        raise ValueError(f"{name} exceeds {max_chars} characters")


def _non_negative_int(value: object, name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")


def _positive_int(value: object, name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f"{name} must be an integer >= 1")


@dataclass(frozen=True)
class SplitProvenance:
    """Provenance seal for one offline dataset split. ``dataset_digest``
    is a lowercase hex digest — the split's identity is content-free."""

    split_id: str
    role: str
    dataset_digest: str
    sealed_at: str

    def __post_init__(self) -> None:
        _non_empty_str(self.split_id, "split_id",
                       max_chars=_MAX_LABEL_CHARS)
        if self.role not in SPLIT_ROLES:
            raise ValueError(f"unknown split role: {self.role!r}")
        if not isinstance(self.dataset_digest, str) \
                or not _HEX_DIGEST_RE.match(self.dataset_digest):
            raise ValueError(
                "dataset_digest must be 16-64 lowercase hex characters")
        _non_empty_str(self.sealed_at, "sealed_at",
                       max_chars=_MAX_LABEL_CHARS)


@dataclass(frozen=True)
class DiagnosticRule:
    """One mined failure pattern: deterministic id, closed reason code,
    classified action and exact hit counts — content-free by construction."""

    rule_id: str
    reason_code: str
    action: str
    threshold_hits: int
    observed_hits: int
    source_split_id: str
    source_split_digest: str

    def __post_init__(self) -> None:
        _non_empty_str(self.rule_id, "rule_id",
                       max_chars=_MAX_LABEL_CHARS)
        _non_empty_str(self.reason_code, "reason_code",
                       max_chars=_MAX_LABEL_CHARS)
        if self.action not in DIAGNOSTIC_ACTIONS:
            raise ValueError(f"unknown diagnostic action: {self.action!r}")
        _positive_int(self.threshold_hits, "threshold_hits")
        _non_negative_int(self.observed_hits, "observed_hits")
        if self.observed_hits < self.threshold_hits:
            raise ValueError("observed_hits must be >= threshold_hits")
        _non_empty_str(self.source_split_id, "source_split_id",
                       max_chars=_MAX_LABEL_CHARS)
        _non_empty_str(self.source_split_digest, "source_split_digest",
                       max_chars=_MAX_LABEL_CHARS)

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "reason_code": self.reason_code,
            "action": self.action,
            "threshold_hits": self.threshold_hits,
            "observed_hits": self.observed_hits,
            "source_split_id": self.source_split_id,
            "source_split_digest": self.source_split_digest,
        }


@dataclass(frozen=True)
class RegressionCandidate:
    """A digest-only pointer at the receipts behind one failure pattern —
    bounded sample digests, never payload text."""

    candidate_id: str
    reason_code: str
    sample_receipt_digests: tuple[str, ...]
    veto: bool

    def __post_init__(self) -> None:
        _non_empty_str(self.candidate_id, "candidate_id",
                       max_chars=_MAX_LABEL_CHARS)
        _non_empty_str(self.reason_code, "reason_code",
                       max_chars=_MAX_LABEL_CHARS)
        if not isinstance(self.sample_receipt_digests, tuple):
            raise ValueError("sample_receipt_digests must be a tuple")
        for digest in self.sample_receipt_digests:
            _non_empty_str(digest, "sample_receipt_digest",
                           max_chars=_MAX_LABEL_CHARS)
        if not isinstance(self.veto, bool):
            raise ValueError("veto must be a bool")


@dataclass(frozen=True)
class HeldOutValidationReport:
    """Read-only held-out evaluation of mined rules — counts and digests
    only, sorted per-rule hits, strictly content-free."""

    held_out_split_id: str
    held_out_digest: str
    tuning_split_ids: tuple[str, ...]
    rules_evaluated: int
    rules_triggered: int
    matched_receipts: int
    total_receipts: int
    per_rule_hits: tuple[tuple[str, int], ...]

    def __post_init__(self) -> None:
        _non_empty_str(self.held_out_split_id, "held_out_split_id",
                       max_chars=_MAX_LABEL_CHARS)
        _non_empty_str(self.held_out_digest, "held_out_digest",
                       max_chars=_MAX_LABEL_CHARS)
        if not isinstance(self.tuning_split_ids, tuple):
            raise ValueError("tuning_split_ids must be a tuple")
        for split_id in self.tuning_split_ids:
            _non_empty_str(split_id, "tuning_split_id",
                           max_chars=_MAX_LABEL_CHARS)
        for name in ("rules_evaluated", "rules_triggered",
                     "matched_receipts", "total_receipts"):
            _non_negative_int(getattr(self, name), name)
        if self.rules_triggered > self.rules_evaluated:
            raise ValueError("rules_triggered cannot exceed rules_evaluated")
        if self.matched_receipts > self.total_receipts:
            raise ValueError("matched_receipts cannot exceed total_receipts")
        if not isinstance(self.per_rule_hits, tuple):
            raise ValueError("per_rule_hits must be a tuple")
        for pair in self.per_rule_hits:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise ValueError("per_rule_hits entries must be pairs")
            _non_empty_str(pair[0], "per_rule_hit rule_id",
                           max_chars=_MAX_LABEL_CHARS)
            _non_negative_int(pair[1], "per_rule_hit count")
        if self.per_rule_hits != tuple(sorted(self.per_rule_hits)):
            raise ValueError("per_rule_hits must be sorted by rule_id")

    def to_dict(self) -> dict[str, object]:
        return {
            "held_out_split_id": self.held_out_split_id,
            "held_out_digest": self.held_out_digest,
            "tuning_split_ids": list(self.tuning_split_ids),
            "rules_evaluated": self.rules_evaluated,
            "rules_triggered": self.rules_triggered,
            "matched_receipts": self.matched_receipts,
            "total_receipts": self.total_receipts,
            "per_rule_hits": [
                {"rule_id": rule_id, "hits": hits}
                for rule_id, hits in self.per_rule_hits],
        }


def _is_failure_receipt(receipt: Receipt) -> bool:
    """Failure detector on real ``Receipt`` fields only.

    ``receipt/2`` carries no outcome field: a veto always marks failure,
    and a first ``reason_codes`` entry outside the completed-operation
    vocabulary marks a rejected/degraded outcome. Receipts with empty
    ``reason_codes`` and no veto carry no failure signal.
    """
    if receipt.veto:
        return True
    if not receipt.reason_codes:
        return False
    return receipt.reason_codes[0] not in _NON_FAILURE_FIRST_CODES


def _classify_action(reason_code: str, *, has_veto: bool) -> str:
    """Deterministic reason-code -> action classifier (ordered tokens)."""
    lower = reason_code.lower()
    if has_veto or any(token in lower for token in _SECURITY_TOKENS):
        return "escalate_security_review"
    if any(token in lower for token in _STORAGE_TOKENS):
        return "investigate_storage"
    if any(token in lower for token in _HYSTERESIS_TOKENS):
        return "raise_hysteresis"
    if any(token in lower for token in _BUDGET_TOKENS):
        return "tighten_budget"
    return "add_regression"


def _receipt_digest(receipt: Receipt) -> str:
    return sha256_canonical(receipt.to_dict())


def derive_diagnostics(
    receipts: Sequence[Receipt],
    split: SplitProvenance,
    *,
    min_hits: int = 2,
    max_samples: int = 8,
) -> tuple[tuple[DiagnosticRule, ...], tuple[RegressionCandidate, ...]]:
    """Mine failure receipts into rules (``>= min_hits``) and digest-only
    regression candidates (``>= 1`` hit). Tuning splits only — deriving
    from held-out data is a hard error."""
    if split.role != "tuning":
        raise ValueError("cannot derive diagnostic rules from a held_out split")
    _positive_int(min_hits, "min_hits")
    _positive_int(max_samples, "max_samples")

    counts: dict[str, int] = {}
    vetoed: dict[str, bool] = {}
    digests: dict[str, set[str]] = {}
    for receipt in receipts:
        if not _is_failure_receipt(receipt):
            continue
        codes = receipt.reason_codes or ("unspecified_failure",)
        digest = _receipt_digest(receipt)
        for code in codes:
            counts[code] = counts.get(code, 0) + 1
            vetoed[code] = vetoed.get(code, False) or receipt.veto
            digests.setdefault(code, set()).add(digest)

    rules: list[DiagnosticRule] = []
    candidates: list[RegressionCandidate] = []
    for code in sorted(counts):
        count = counts[code]
        has_veto = vetoed[code]
        action = _classify_action(code, has_veto=has_veto)
        samples = tuple(sorted(digests[code])[:max_samples])
        if count >= min_hits:
            rules.append(DiagnosticRule(
                rule_id=sha256_canonical({
                    "split": split.dataset_digest,
                    "reason_code": code,
                    "action": action,
                    "threshold": min_hits,
                })[:24],
                reason_code=code,
                action=action,
                threshold_hits=min_hits,
                observed_hits=count,
                source_split_id=split.split_id,
                source_split_digest=split.dataset_digest))
        candidates.append(RegressionCandidate(
            candidate_id=sha256_canonical({
                "split": split.dataset_digest,
                "reason_code": code,
                "receipt_digests": samples,
            })[:24],
            reason_code=code,
            sample_receipt_digests=samples,
            veto=has_veto))
    return tuple(rules), tuple(candidates)


def validate_on_held_out(
    rules: Sequence[DiagnosticRule],
    receipts: Sequence[Receipt],
    held_out: SplitProvenance,
) -> HeldOutValidationReport:
    """Replay mined rules read-only against a sealed held-out split.

    A rule sourced from the held-out split itself — by id or dataset
    digest — is split leakage and a hard error. Evaluation never mutates
    ``rules``; hits are exact per-rule failure-receipt counts.
    """
    if held_out.role != "held_out":
        raise ValueError("validation requires a held_out split")
    for rule in rules:
        if rule.source_split_id == held_out.split_id \
                or rule.source_split_digest == held_out.dataset_digest:
            raise ValueError(
                "split leakage: rule derived from the held_out split")

    failure_codes: list[tuple[frozenset[str], int]] = []
    for index, receipt in enumerate(receipts):
        if _is_failure_receipt(receipt):
            failure_codes.append(
                (frozenset(receipt.reason_codes
                           or ("unspecified_failure",)), index))

    rule_codes = {rule.rule_id: rule.reason_code for rule in rules}
    per_rule_hits: list[tuple[str, int]] = []
    matched: set[int] = set()
    for rule_id in sorted(rule_codes):
        code = rule_codes[rule_id]
        hits = 0
        for codes, index in failure_codes:
            if code in codes:
                hits += 1
                matched.add(index)
        per_rule_hits.append((rule_id, hits))

    triggered = sum(1 for _, hits in per_rule_hits if hits >= 1)
    tuning_ids = tuple(sorted({
        rule.source_split_id for rule in rules}))
    return HeldOutValidationReport(
        held_out_split_id=held_out.split_id,
        held_out_digest=held_out.dataset_digest,
        tuning_split_ids=tuning_ids,
        rules_evaluated=len(rules),
        rules_triggered=triggered,
        matched_receipts=len(matched),
        total_receipts=len(receipts),
        per_rule_hits=tuple(per_rule_hits))
