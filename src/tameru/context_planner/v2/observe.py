"""ADT07 observability: content-free decision records with reason codes.

Every decision/adoption record carries closed reason codes, the effective
policy id, current/target budget, event kind and source, candidate stage
counts, and estimated-vs-observed flags. A no-op keep and an unregistered
hook are both visible first-class outcomes — silence is forbidden. Records
are content-free: digests and counts only, never payload text (allowlist
enforced at construction).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import cast

from .cache import CACHE_STATES
from .select import COMPARATORS, EVENT_KINDS

# Content-free allowlist: the only value shapes permitted in a record.
# Digests are fixed-width hex; everything else is enum/int/bool/None.
_HEX_RE = re.compile(r"^[0-9a-f]{16,64}$")

KEEP_REASONS = ("keep_now", "not_trigger_step", "hysteresis", "no_forecast")
ADOPTION_STATUSES = ("applied", "rejected", "adoption_unknown", "unregistered_hook")


@dataclass(frozen=True)
class DecisionRecord:
    """One planner decision, observable and content-free."""

    correlation_id: str
    policy_id: str
    reason_code: str          # closed reason-codes/1 enum member
    event_kind: str           # optional | forced
    event_source: str
    cache_state: str
    comparator: str
    budget_current: int
    budget_target: int
    candidates_considered: int
    candidates_chosen: int
    candidates_rejected: int
    acted: bool
    estimated_saving_tokens: int | None = None
    observed_saving_tokens: int | None = None
    outcome_observed: bool = False
    adoption_status: str = "applied"

    def realised_saving(self) -> int | None:
        """ADT07-R04: only observed outcomes count as realised.

        An estimate without its observed counterpart is never upgraded.
        """
        if self.outcome_observed and self.observed_saving_tokens is not None:
            return self.observed_saving_tokens
        return None

    def divergence(self) -> int | None:
        """ADT07-R06: predicted-vs-realised divergence feeds reconciliation."""
        observed = self.realised_saving()
        if observed is not None and self.estimated_saving_tokens is not None:
            return observed - self.estimated_saving_tokens
        return None

    def to_dict(self) -> dict[str, object]:
        record: dict[str, object] = {
            "correlation_id": self.correlation_id,
            "policy_id": self.policy_id,
            "reason_code": self.reason_code,
            "event_kind": self.event_kind,
            "event_source": self.event_source,
            "cache_state": self.cache_state,
            "comparator": self.comparator,
            "budget_current": self.budget_current,
            "budget_target": self.budget_target,
            "candidates_considered": self.candidates_considered,
            "candidates_chosen": self.candidates_chosen,
            "candidates_rejected": self.candidates_rejected,
            "acted": self.acted,
            "outcome_observed": self.outcome_observed,
            "adoption_status": self.adoption_status,
        }
        if self.estimated_saving_tokens is not None:
            record["estimated_saving_tokens"] = self.estimated_saving_tokens
        if self.observed_saving_tokens is not None:
            record["observed_saving_tokens"] = self.observed_saving_tokens
        return record


# Content-free schema (ADT07-R05): the only keys a decision record may
# carry and the only value shape each may hold. Payload-bearing keys,
# free text, non-enum strings, negative counts and wrong scalar types are
# rejected. ``reason_code`` awaits the reason-codes/1 registry; until then
# it must be a closed-vocabulary token, never free text.
_DECISION_FIELDS = frozenset({
    "correlation_id", "policy_id", "reason_code", "event_kind",
    "event_source", "cache_state", "comparator", "budget_current",
    "budget_target", "candidates_considered", "candidates_chosen",
    "candidates_rejected", "acted", "outcome_observed", "adoption_status",
    "estimated_saving_tokens", "observed_saving_tokens",
})
_REQUIRED_FIELDS = _DECISION_FIELDS - {"estimated_saving_tokens", "observed_saving_tokens"}
_COUNT_FIELDS = frozenset({
    "budget_current", "budget_target", "candidates_considered",
    "candidates_chosen", "candidates_rejected",
    "estimated_saving_tokens", "observed_saving_tokens",
})
_BOOL_FIELDS = frozenset({"acted", "outcome_observed"})
_DIGEST_FIELDS = frozenset({"correlation_id"})
_ENUM_FIELDS = {
    "event_kind": frozenset(EVENT_KINDS),
    "cache_state": frozenset(CACHE_STATES),
    "comparator": frozenset(COMPARATORS),
    "adoption_status": frozenset(ADOPTION_STATUSES),
}
_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,127}$")


def assert_content_free(record: dict[str, object]) -> None:
    """ADT07-R05: schema validation of keys and values.

    Keys are allowlisted — undocumented or payload-bearing keys are
    rejected. Each documented field enforces its shape: closed enums,
    non-negative integer counts, strict booleans, fixed-width hex digests,
    or bounded identifier/reason tokens. Serialisability is part of
    content-freedom: no non-JSON shapes.
    """
    if not isinstance(record, dict):
        raise ValueError("content-free violation: record must be a dict")
    keys = set(record)
    missing = _REQUIRED_FIELDS - keys
    if missing:
        raise ValueError(f"content-free violation: missing fields {sorted(missing)}")
    extra = keys - _DECISION_FIELDS
    if extra:
        raise ValueError(
            f"content-free violation: undocumented fields {sorted(map(str, extra))}"
        )
    for key, value in record.items():
        path = f"$.{key}"
        if key in _ENUM_FIELDS:
            if not isinstance(value, str) or value not in _ENUM_FIELDS[key]:
                raise ValueError(f"content-free violation at {path}: invalid enum {value!r}")
        elif key in _BOOL_FIELDS:
            if type(value) is not bool:
                raise ValueError(f"content-free violation at {path}: expected bool")
        elif key in _COUNT_FIELDS:
            if type(value) is not int or value < 0:
                raise ValueError(f"content-free violation at {path}: expected non-negative int")
        elif key in _DIGEST_FIELDS:
            if not isinstance(value, str) or _HEX_RE.fullmatch(value) is None:
                raise ValueError(f"content-free violation at {path}: expected hex digest")
        elif key == "reason_code":
            if not isinstance(value, str) or _TOKEN_RE.fullmatch(value) is None:
                raise ValueError(f"content-free violation at {path}: expected reason-code token")
        elif key in ("policy_id", "event_source"):
            if not isinstance(value, str) or _ID_RE.fullmatch(value) is None:
                raise ValueError(f"content-free violation at {path}: expected bounded identifier")
        else:
            raise ValueError(f"content-free violation at {path}: undocumented field")
    chosen = cast(int, record["candidates_chosen"])
    rejected = cast(int, record["candidates_rejected"])
    considered = cast(int, record["candidates_considered"])
    if chosen + rejected > considered:
        raise ValueError("content-free violation: chosen+rejected exceeds considered")
    json.dumps(record)


def assert_content_free_scan(record: dict[str, object]) -> None:
    """Generic content-free scan for non-DecisionRecord shapes.

    Values must be int/bool/str/None/dict/list of the same; strings longer
    than a digest that are not closed-enum-shaped are rejected as potential
    content leakage. Serialisability is part of content-freedom: no
    non-JSON shapes. DecisionRecord dicts get the stricter schema check in
    :func:`assert_content_free`.
    """
    def scan(value: object, path: str) -> None:
        if value is None or isinstance(value, (bool, int)):
            return
        if isinstance(value, str):
            if len(value) > 64:
                raise ValueError(f"content-free violation at {path}: oversized string")
            return
        if isinstance(value, dict):
            for key, val in value.items():
                scan(val, f"{path}.{key}")
            return
        if isinstance(value, (list, tuple)):
            for i, val in enumerate(value):
                scan(val, f"{path}[{i}]")
            return
        raise ValueError(f"content-free violation at {path}: {type(value).__name__}")

    scan(record, "$")
    json.dumps(record)


def no_op_keep_record(
    *,
    correlation_id: str,
    policy_id: str,
    reason_code: str,
    event_kind: str,
    event_source: str,
    cache_state: str,
    comparator: str,
    budget_current: int,
    budget_target: int,
    candidates_considered: int,
) -> DecisionRecord:
    """ADT07-R01: a no-op keep is a first-class visible outcome."""
    return DecisionRecord(
        correlation_id=correlation_id, policy_id=policy_id,
        reason_code=reason_code, event_kind=event_kind, event_source=event_source,
        cache_state=cache_state, comparator=comparator,
        budget_current=budget_current, budget_target=budget_target,
        candidates_considered=candidates_considered,
        candidates_chosen=0, candidates_rejected=0,
        acted=False, adoption_status="applied",
    )
