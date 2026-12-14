"""Frozen dataclasses binding the canonical schemas (C06).

Every record is immutable data: frozen dataclass, integer-only hashed
fields, closed enums by construction. ``to_dict`` produces exactly the shape
the schema validates, so ``canonical_dumps(record.to_dict())`` is the
portable wire form and ``digest_bytes`` its content binding. ``from_dict``
validates against the bundled schema before constructing — an invalid record
can never exist in memory.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .authority import Authority
from .validate import ValidationFailure, load_schema, validate

_DG = "0" * 64  # placeholder shape only; real digests come from digest_bytes


def _checked(schema_name: str, data: dict[str, Any]) -> dict[str, Any]:
    validate(data, load_schema(schema_name))
    return data


@dataclass(frozen=True)
class TokenCount:
    """One token measurement with explicit provenance (receipt/2 shape)."""

    value: int
    exact: bool
    source: str  # estimate:v1 | tokenizer | provider_usage_field | host_counter

    def to_dict(self) -> dict[str, Any]:
        return {"value": self.value, "exact": self.exact, "source": self.source}


@dataclass(frozen=True)
class Checkpoint:
    """Portable handle to a materialised intent-state checkpoint."""

    checkpoint_id: str
    branch: str
    state_digest: str
    created_seq: int
    record_count: int
    parent: str | None = None
    authority_floor: Authority | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": "tameru.checkpoint/1",
            "checkpoint_id": self.checkpoint_id,
            "branch": self.branch,
            "state_digest": self.state_digest,
            "created_seq": self.created_seq,
            "record_count": self.record_count,
        }
        if self.parent is not None:
            out["parent"] = self.parent
        if self.authority_floor is not None:
            out["authority_floor"] = self.authority_floor.name.lower()
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Checkpoint":
        _checked("checkpoint/1", data)
        floor = Authority.parse(data["authority_floor"]) if "authority_floor" in data else None
        return cls(
            checkpoint_id=data["checkpoint_id"], branch=data["branch"],
            state_digest=data["state_digest"], created_seq=data["created_seq"],
            record_count=data["record_count"], parent=data.get("parent"),
            authority_floor=floor,
        )


@dataclass(frozen=True)
class DeltaOperation:
    """One closed operation inside a state delta."""

    op: str  # add|update|complete|supersede|retract|invalidate|reopen|block
    target: str
    kind: str | None = None
    payload_digest: str | None = None
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"op": self.op, "target": self.target}
        if self.kind is not None:
            out["kind"] = self.kind
        if self.payload_digest is not None:
            out["payload_digest"] = self.payload_digest
        if self.evidence:
            out["evidence"] = list(self.evidence)
        return out


@dataclass(frozen=True)
class StateDelta:
    """One validated sparse patch against canonical state (state-delta/1)."""

    delta_id: str
    branch: str
    base_seq: int
    authority: Authority
    operations: tuple[DeltaOperation, ...]

    def __post_init__(self) -> None:
        if not self.operations:
            raise ValidationFailure("min_items_violation at operations")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "tameru.state-delta/1",
            "delta_id": self.delta_id,
            "branch": self.branch,
            "base_seq": self.base_seq,
            "authority": self.authority.name.lower(),
            "operations": [op.to_dict() for op in self.operations],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "StateDelta":
        _checked("state-delta/1", data)
        ops = tuple(
            DeltaOperation(op=o["op"], target=o["target"], kind=o.get("kind"),
                           payload_digest=o.get("payload_digest"),
                           evidence=tuple(o.get("evidence", ())))
            for o in data["operations"]
        )
        return cls(delta_id=data["delta_id"], branch=data["branch"],
                   base_seq=data["base_seq"], authority=Authority.parse(data["authority"]),
                   operations=ops)


@dataclass(frozen=True)
class Receipt:
    """Exact-token accounting receipt (receipt/2). Zero raw content."""

    receipt_id: str
    correlation_id: str
    input_digest: str
    output_digest: str
    tokens_before: TokenCount
    tokens_after: TokenCount
    selected: tuple[str, ...] = ()
    considered: tuple[str, ...] = ()
    realised: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    risk_summary: str | None = None
    veto: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": "tameru.receipt/2",
            "receipt_id": self.receipt_id,
            "correlation_id": self.correlation_id,
            "input_digest": self.input_digest,
            "output_digest": self.output_digest,
            "tokens_before": self.tokens_before.to_dict(),
            "tokens_after": self.tokens_after.to_dict(),
            "additional_llm_calls": 0,
            "selected": list(self.selected),
            "considered": list(self.considered),
            "realised": list(self.realised),
            "reason_codes": list(self.reason_codes),
            "veto": self.veto,
        }
        if self.risk_summary is not None:
            out["risk_summary"] = self.risk_summary
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Receipt":
        _checked("receipt/2", data)
        tb, ta = data["tokens_before"], data["tokens_after"]
        return cls(
            receipt_id=data["receipt_id"], correlation_id=data["correlation_id"],
            input_digest=data["input_digest"], output_digest=data["output_digest"],
            tokens_before=TokenCount(tb["value"], tb["exact"], tb["source"]),
            tokens_after=TokenCount(ta["value"], ta["exact"], ta["source"]),
            selected=tuple(data.get("selected", ())), considered=tuple(data.get("considered", ())),
            realised=tuple(data.get("realised", ())), reason_codes=tuple(data.get("reason_codes", ())),
            risk_summary=data.get("risk_summary"), veto=data.get("veto", False),
        )


@dataclass(frozen=True)
class AuthContext:
    """Scoped authorisation context (auth-context/1) — StoragePort first param."""

    principal: str
    rights: frozenset[str]
    branch: str
    epoch: int
    tenant: str | None = None
    expires_seq: int | None = None

    def to_dict(self) -> dict[str, Any]:
        scope: dict[str, Any] = {"branch": self.branch}
        if self.tenant is not None:
            scope["tenant"] = self.tenant
        out: dict[str, Any] = {
            "schema": "tameru.auth-context/1",
            "principal": self.principal,
            "rights": sorted(self.rights),
            "scope": scope,
            "epoch": self.epoch,
        }
        if self.expires_seq is not None:
            out["expires_seq"] = self.expires_seq
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuthContext":
        _checked("auth-context/1", data)
        return cls(
            principal=data["principal"], rights=frozenset(data["rights"]),
            branch=data["scope"]["branch"], epoch=data["epoch"],
            tenant=data["scope"].get("tenant"), expires_seq=data.get("expires_seq"),
        )

    def permits(self, right: str) -> bool:
        return right in self.rights
