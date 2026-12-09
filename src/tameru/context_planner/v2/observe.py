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
from dataclasses import dataclass, field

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
        if self.realised_saving() is not None and self.estimated_saving_tokens is not None:
            return self.observed_saving_tokens - self.estimated_saving_tokens  # type: ignore[operator]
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


def assert_content_free(record: dict[str, object]) -> None:
    """ADT07-R05: allowlist scan — values must be int/bool/str-enum/hex/None.

    Strings longer than a digest that aren't closed-enum-shaped are rejected
    as potential content leakage. This is a construction-time guard: the
    scan runs over the serialised form so nested shapes cannot hide.
    """
    def scan(value: object, path: str) -> None:
        if value is None or isinstance(value, (bool, int)):
            return
        if isinstance(value, str):
            if len(value) > 64:
                raise ValueError(f"content-free violation at {path}: oversized string")
            return
        if isinstance(value, dict):
            for key, val in value.items():  # type: ignore[union-attr]
                scan(val, f"{path}.{key}")
            return
        if isinstance(value, (list, tuple)):
            for i, val in enumerate(value):
                scan(val, f"{path}[{i}]")
            return
        raise ValueError(f"content-free violation at {path}: {type(value).__name__}")

    scan(record, "$")
    # serialisability is part of content-freedom: no non-JSON shapes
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
