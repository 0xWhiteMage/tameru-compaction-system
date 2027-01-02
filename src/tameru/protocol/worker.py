"""Protocol workers: ``WorkerV3`` (strict v3) and ``WorkerV4`` (session v4).

``WorkerV3`` is the minimal honest v3 dispatcher the mixed-version matrix
needs: ``compress``/``plan``/``stats`` through the frozen ``schema.py``
validators, ``unknown_kind`` for everything else — including ``capabilities``
and every v4 op, which is exactly what a real pre-v4 worker answers.

``WorkerV4`` wraps a ``ContextSession`` and delegates every v1/v2/v3-shaped
request to ``WorkerV3`` byte-for-byte, so a v3 client sees identical replies
whether it talks to ``WorkerV3`` or ``WorkerV4``. v4 adds negotiated
capabilities, session ops (ingest/step/restore/export/import/state/receipts),
end-to-end ``delta_id`` idempotency, opaque restore handles and raw-JSON
frames that preserve lone surrogates.

Auth discipline: the worker holds a host-minted ``AuthContext`` and a
host-minted ``TrustedIngestMeta`` — wire content can never assert its own
authority. A wire ``auth_context`` field is rejected fail-closed unless the
worker was built with ``trust_wire_auth=True`` (trusted-host-forwarding
mode), in which case it must validate against ``auth-context/1``.

Every error reply is ``{"id", "ok": False, "error": <fixed code>}`` — request
text and field names never appear in ``error``.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
from dataclasses import replace
from typing import Any, Mapping

from ..core.pipeline import cache_stats, compress_context
from ..core.tokenizer import DEFAULT_TOKENIZER, TokenizerPort
from ..foundation.canonical_json import canonical_bytes
from ..foundation.digest import sha256_canonical
from ..intent.state import IntentState
from ..model.authority import Authority
from ..model.records import AuthContext
from ..model.validate import ValidationFailure
from ..plan import plan as run_plan
from ..projection import Projection
from ..projection.render import _message_doc
from ..runtime.fitter import FitPolicy, FitSession, Shown, ToolResult
from ..runtime.handoff import (
    EffectReceipt,
    HandoffPolicy,
    PendingEffect,
    export_handoff_bundle,
    import_handoff_bundle,
)
from ..runtime.session import (
    ContextSession,
    IngestEvent,
    SessionDecision,
    TrustedIngestMeta,
)
from ..storage.port import Rejected
from ..trust.quarantine import LabelledLine
from .schema import (
    ProtocolError,
    plan_to_dict,
    request_was_sanitized,
    result_to_dict,
    validate_plan_request,
    validate_request,
    validate_stats_request,
)
from .v4 import (
    PROTOCOL_V4_VERSION,
    V4_COMPRESS_EXTRA_FIELDS,
    V4_OPS,
    _MAX_FRAME_BYTES,
    _MAX_IMPORT_RECORDS,
    _MAX_IMPORT_REFS,
    capabilities_response,
    decode_raw_json_frame,
    encode_raw_json_frame,
    validate_v4_request,
)

_V4_ONLY_OPS = V4_OPS - {"compress", "plan", "stats"}
_HANDLE_PREFIX = "v4h1"

# Wire ingest roles → the authority that role's text may claim at most.
# The role is a ceiling, never a grant: anything outside this closed map
# — including ``user_pin`` — screens at OBSERVATION.
_INGEST_ROLE_AUTHORITIES = {
    "system": Authority.SYSTEM,
    "developer": Authority.DEVELOPER,
    "user": Authority.USER,
    "assistant": Authority.ASSISTANT,
    "tool": Authority.TOOL,
    "function": Authority.TOOL,
}
_MAX_PROJECTION_MESSAGES = 1024
_MAX_PROJECTION_TEXT_CHARS = 1_048_576
# ``ensure_ascii`` expands one char to a 12-byte surrogate pair, so the
# char cap alone cannot keep the reply inside the frame codec — bound the
# accumulated wire bytes too, with headroom for the reply envelope.
_MAX_PROJECTION_WIRE_BYTES = _MAX_FRAME_BYTES - 16 * 1024
_STEP_RESULT_META = "tameru.step_result"


def _error(req_id: Any, code: str) -> dict[str, Any]:
    return {"id": req_id, "ok": False, "error": code}


def _b64url_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise ProtocolError("invalid_opaque_handle") from exc


class WorkerV3:
    """Strict v3 dispatcher: ``compress``/``plan``/``stats``, nothing else."""

    def handle_request(self, request: Mapping[str, Any]) -> dict[str, Any]:
        req_id = request.get("id") if isinstance(request, Mapping) else None
        try:
            if not isinstance(request, Mapping):
                raise ProtocolError("bad_request")
            op = request.get("op", "compress")
            if op == "compress":
                return self._compress(request, req_id)
            if op == "plan":
                plan_input = validate_plan_request(request)
                return {
                    "id": req_id, "ok": True,
                    **plan_to_dict(run_plan(plan_input)),
                }
            if op == "stats":
                validate_stats_request(request)
                return {"id": req_id, "ok": True, "stats": cache_stats()}
            raise ProtocolError("unknown_kind")
        except ProtocolError as exc:
            return _error(req_id, exc.code)
        except Exception:
            return _error(req_id, "internal_error")

    def _compress(
        self, request: Mapping[str, Any], req_id: Any
    ) -> dict[str, Any]:
        kwargs = validate_request(request)
        if kwargs.pop("derive_selector_query", False):
            # No structured transcript parts exist on this wire, so the
            # accepted query string is the selector — the engine's own
            # fallback when ``selector_query`` is unset.
            kwargs.setdefault("selector_query", kwargs["query"])
        result = compress_context(**kwargs)
        preset = request.get("preset")
        return {
            "id": req_id,
            "ok": True,
            **result_to_dict(
                result,
                sanitized=request_was_sanitized(request),
                preset=preset if isinstance(preset, str) else None,
            ),
        }


def _record_dict(record: Any) -> dict[str, Any]:
    return {
        "record_id": record.record_id,
        "kind": record.kind,
        "status": record.status,
        "authority": record.authority,
        "payload_digest": record.payload_digest,
        "valid_from_revision": record.valid_from_revision,
        "valid_to_revision": record.valid_to_revision,
        "pinned": record.pinned,
        "evidence": list(record.evidence),
        "provenance": record.provenance,
    }


def _state_dict(state: IntentState) -> dict[str, Any]:
    return {
        "branch": state.branch,
        "revision": state.revision,
        "lineage": list(state.lineage),
        "parents": [[branch, revision] for branch, revision in state.parents],
        "needs_clarification": state.needs_clarification,
        "revoked_permissions": sorted(state.revoked_permissions),
        "gc_roots": list(state.gc_roots),
        "applied_delta_ids": sorted(state.applied_delta_ids),
        "records": [_record_dict(r) for r in state.records],
        "conflicts": [
            {
                "conflict_id": c.conflict_id,
                "record_id": c.record_id,
                "reason": c.reason,
                "lineages": list(c.lineages),
            }
            for c in state.conflicts
        ],
    }


def _shown_dict(shown: Shown) -> dict[str, Any]:
    return {
        "level": shown.level,
        "text": shown.text,
        "tokens": shown.tokens,
        "superseded": shown.superseded,
    }


def measure_payload(
    params: Mapping[str, Any],
    *,
    tokenizer: TokenizerPort = DEFAULT_TOKENIZER,
) -> dict[str, Any]:
    """Stateless token measurement for ``measure`` requests."""
    items: list[dict[str, Any]] = []
    total_tokens = 0
    total_chars = 0
    exact = True
    provenance = ""
    if params.get("text") is not None:
        text = params["text"]
        tc = tokenizer.count(text)
        total_tokens += tc.value
        total_chars += len(text)
        exact = exact and tc.exact
        provenance = tc.source
        items.append({"kind": "text", "tokens": tc.value, "chars": len(text)})
    if params.get("texts") is not None:
        for i, text in enumerate(params["texts"]):
            tc = tokenizer.count(text)
            total_tokens += tc.value
            total_chars += len(text)
            exact = exact and tc.exact
            provenance = tc.source
            items.append({
                "kind": "text", "index": i,
                "tokens": tc.value, "chars": len(text),
            })
    if params.get("messages") is not None:
        for i, msg in enumerate(params["messages"]):
            text = msg["text"]
            tc = tokenizer.count(text)
            total_tokens += tc.value
            total_chars += len(text)
            exact = exact and tc.exact
            provenance = tc.source
            items.append({
                "kind": "message", "index": i, "role": msg["role"],
                "tokens": tc.value, "chars": len(text),
            })
    if not provenance:
        probe = tokenizer.count("")
        exact = probe.exact
        provenance = probe.source
    budget = params.get("budget_tokens")
    budget_val = budget if isinstance(budget, int) else 0
    return {
        "tokenizer": provenance,
        "exact": exact,
        "budget_tokens": budget_val,
        "input": {
            "item_count": len(items),
            "total_tokens": total_tokens,
            "total_chars": total_chars,
            "items": items,
        },
        "total_tokens": total_tokens,
        "remaining_tokens": max(0, budget_val - total_tokens) if budget_val > 0 else 0,
        "utilization": (
            round(total_tokens / budget_val, 6) if budget_val > 0 else 0.0
        ),
    }


def _line_dict(line: LabelledLine) -> dict[str, Any]:
    return {
        "text": line.text,
        "authority": line.authority,
        "instruction_imitating": line.instruction_imitating,
        "forged_label": line.forged_label,
        "quarantined": line.quarantined,
    }


def _message_wire_size(message: Any) -> tuple[dict[str, Any], int, int]:
    """``(doc, text_chars, wire_bytes)`` for one message — the single
    wire-size source ``_projection_dict`` and the step-fit predicate
    share, so they can never disagree about what fits."""
    doc = _message_doc(message)
    size = sum(len(p["text"] or "") for p in doc["parts"])
    doc_bytes = len(json.dumps(
        doc, ensure_ascii=True, separators=(",", ":")))
    return doc, size, doc_bytes


def _projection_required(projection: Projection) -> frozenset[int]:
    """Message indices a step reply may never drop: the transient
    ``tameru.step_result`` plus every NON-history message — the stable
    prefix (system/tools/pins/snapshot notes) and the sparse-notes tail —
    located through ``layout_map`` boundaries. Only history-window
    messages are droppable; silently cutting authoritative state would
    let a step "succeed" while withholding protected instructions."""
    required = {
        i for i, message in enumerate(projection.messages)
        if any(part.meta(_STEP_RESULT_META) == "1"
               for part in message.parts)}
    for section in projection.layout_map:
        if section.name != "history_window":
            required.update(
                range(section.start_message, section.end_message))
    return frozenset(required)


def _projection_transient_fits(projection: Projection) -> bool:
    """The required-message budget ``_projection_dict`` enforces on a
    step reply, as a predicate the session can run BEFORE it pins the
    original or caches the projection — a step whose result cannot be
    served must not consume storage quota. Only the required set (the
    transient step result plus every non-history message) counts
    against the caps; older history may always be truncated."""
    required = _projection_required(projection)
    count = chars = wire_bytes = 0
    for i, message in enumerate(projection.messages):
        if i not in required:
            continue
        _doc, size, doc_bytes = _message_wire_size(message)
        count += 1
        chars += size
        wire_bytes += doc_bytes
    return (count <= _MAX_PROJECTION_MESSAGES
            and chars <= _MAX_PROJECTION_TEXT_CHARS
            and wire_bytes <= _MAX_PROJECTION_WIRE_BYTES)


def _decision_reply(
    req_id: Any, decision: SessionDecision, *, for_step: bool = False
) -> dict[str, Any]:
    if decision.reject_reason == "projection_too_large":
        # the session refused before pinning/caching: same closed error
        # the post-hoc ``_projection_dict`` check used to produce, minus
        # the storage side effects.
        return _error(req_id, "projection_too_large")
    reply: dict[str, Any] = {
        "id": req_id,
        "ok": True,
        "committed": decision.committed,
        "acted": decision.acted,
        "revision": decision.revision,
        "state_digest": decision.receipt.output_digest,
        "receipt_id": decision.receipt.receipt_id,
        "reject_reason": decision.reject_reason,
        "degraded": decision.degraded,
        "unsealed": decision.unsealed,
        "security_reject": decision.security_reject,
    }
    if decision.projection is not None:
        # a step's rendered result (e.g. lossy-compressed input) exists only
        # on the decision — without this the compacted text never reaches
        # the wire. ``_projection_dict`` budgets that transient result
        # ahead of older history and returns ``None`` when even it cannot
        # fit; the reply then fails open instead of handing back a
        # success that contains only history. ``for_step`` extends the
        # protected set to every non-history message so a step can never
        # silently drop pins or state notes to fit the wire.
        projected = _projection_dict(
            decision.projection, for_step=for_step)
        if projected is None:
            return _error(req_id, "projection_too_large")
        reply["projection"] = projected
    return reply


def _v4_marked(request: Mapping[str, Any]) -> bool:
    return request.get("protocol") == PROTOCOL_V4_VERSION or any(
        key in request for key in V4_COMPRESS_EXTRA_FIELDS
    )


def _projection_dict(
    projection: Projection, *, for_step: bool = False
) -> dict[str, Any] | None:
    """Bounded wire form of the committed projection.

    Messages serialize through the renderer's canonical ``_message_doc``
    (opaque parts contribute digests, never blobs). The reply is capped at
    ``_MAX_PROJECTION_MESSAGES`` messages, ``_MAX_PROJECTION_TEXT_CHARS``
    of part text and ``_MAX_PROJECTION_WIRE_BYTES`` of ASCII-escaped wire
    bytes; ``truncated`` marks an incomplete in-order selection while
    ``digest`` still names the FULL projection, so a caller can never
    mistake a cut context for the whole one.

    Required messages — the transient step result, and on a step reply
    (``for_step``) every non-history message too — are budgeted FIRST,
    independently of older history: they are the payload the reply
    exists to carry and the protected state it must not silently drop.
    When even they exceed a cap the function returns ``None`` and the
    caller fails open rather than report success on a history-only
    reply. Ordinary projections keep the historic transient-only rule so
    an oversized committed message still reports ``truncated`` instead
    of erroring after the commit already landed.
    """
    if for_step:
        required = _projection_required(projection)
    else:
        required = frozenset(
            i for i, message in enumerate(projection.messages)
            if any(part.meta(_STEP_RESULT_META) == "1"
                   for part in message.parts))
    entries: list[tuple[dict[str, Any], int, int, bool]] = []
    req_count = req_chars = req_bytes = 0
    for i, message in enumerate(projection.messages):
        doc, size, doc_bytes = _message_wire_size(message)
        keep = i in required
        entries.append((doc, size, doc_bytes, keep))
        if keep:
            req_count += 1
            req_chars += size
            req_bytes += doc_bytes
    if (req_count > _MAX_PROJECTION_MESSAGES
            or req_chars > _MAX_PROJECTION_TEXT_CHARS
            or req_bytes > _MAX_PROJECTION_WIRE_BYTES):
        return None
    messages: list[dict[str, Any]] = []
    count = req_count
    chars = req_chars
    wire_bytes = req_bytes
    truncated = False
    for doc, size, doc_bytes, keep in entries:
        if keep or (
                count < _MAX_PROJECTION_MESSAGES
                and chars + size <= _MAX_PROJECTION_TEXT_CHARS
                and wire_bytes + doc_bytes <= _MAX_PROJECTION_WIRE_BYTES):
            messages.append(doc)
            if not keep:
                count += 1
                chars += size
                wire_bytes += doc_bytes
        else:
            truncated = True
    return {
        "messages": messages,
        "truncated": truncated,
        "digest": projection.digest,
        "checkpoint_id": projection.checkpoint_id,
        "branch": projection.branch,
        "consolidated_revision": projection.consolidated_revision,
        "omitted": len(projection.omitted),
    }


class WorkerV4:
    """v4 worker: ``WorkerV3`` parity plus the session ops.

    ``session`` is the host-built ``ContextSession``; ``auth_context`` is the
    host credential every op runs under unless a trusted-mode wire
    ``auth_context`` overrides it per request. ``trusted_meta`` declares the
    authority wire content is screened under — it defaults to
    ``OBSERVATION`` (the untrusted ceiling) so a worker can never launder
    client text into a higher authority by omission.
    """

    def __init__(
        self,
        session: ContextSession,
        auth_context: AuthContext,
        *,
        trusted_meta: TrustedIngestMeta | None = None,
        trust_wire_auth: bool = False,
        handle_key: bytes | None = None,
    ) -> None:
        self._session = session
        self._auth = auth_context
        self._v3 = WorkerV3()
        self._fitter: FitSession | None = None
        self._trusted_meta = trusted_meta or TrustedIngestMeta(
            source_authority=Authority.OBSERVATION,
            branch=session.state().branch,
        )
        self._trust_wire_auth = trust_wire_auth
        if handle_key is not None and (
            not isinstance(handle_key, (bytes, bytearray, memoryview))
            or not handle_key
        ):
            raise ValueError("handle_key must be non-empty bytes")
        self._handle_key = (
            handle_key if handle_key is not None else secrets.token_bytes(32)
        )
        scope = session.scope
        self._scope_tag = sha256_canonical({
            "tenant": scope.tenant,
            "branch": scope.branch,
            "session": scope.session,
        })

    # ---------------------------------------------------------- dispatch

    def handle_request(self, request: Mapping[str, Any]) -> dict[str, Any]:
        req_id = request.get("id") if isinstance(request, Mapping) else None
        try:
            if not isinstance(request, Mapping):
                return self._v3.handle_request(request)
            op = request.get("op", "compress")
            if isinstance(op, str) and (
                op in _V4_ONLY_OPS
                or (op == "compress" and _v4_marked(request))
                or (op == "stats"
                    and request.get("protocol") == PROTOCOL_V4_VERSION)
            ):
                return self._handle_v4(request, req_id)
            return self._v3.handle_request(request)
        except ProtocolError as exc:
            return _error(req_id, exc.code)
        except Exception:
            return _error(req_id, "internal_error")

    def _handle_v4(
        self,
        request: Mapping[str, Any],
        req_id: Any,
        *,
        replay_step: bool = False,
    ) -> dict[str, Any]:
        validated = validate_v4_request(request)
        op = validated["op"]
        params = validated["params"]
        auth = self._request_auth(params)
        if op == "capabilities":
            return {"id": req_id, "ok": True, **capabilities_response()}
        if op == "compress":
            return self._v4_compress(req_id, request, params)
        if op == "ingest":
            return self._v4_ingest(req_id, params, auth)
        if op == "step":
            decision = self._session.step(
                event_kind=params["event_kind"],
                cache_state=params["cache_state"],
                auth_context=auth,
                lossy_compress=params["lossy_compress"],
                original_input=params["original_input"],
                query=params["query"],
                projection_fits=(None if replay_step
                                 else _projection_transient_fits),
            )
            if replay_step:
                # Durable-log replay: re-pin evidence and receipt without
                # re-serializing a projection the reply cap would now
                # refuse — and never mint a handle for replayed content.
                return _decision_reply(
                    req_id, replace(decision, projection=None),
                    for_step=True)
            reply = _decision_reply(req_id, decision, for_step=True)
            if (reply.get("ok") is True
                    and decision.reject_reason is None
                    and decision.blob_ref is not None):
                # a served lossy step pinned its screened original — hand
                # back an opaque restore handle, never the raw ref
                reply["handle"] = self._mint_handle(decision.blob_ref)
            return reply
        if op == "restore":
            return self._v4_restore(req_id, params, auth)
        if op == "recall":
            return self._v4_recall(req_id, params, auth)
        if op == "search":
            return self._v4_search(req_id, params, auth)
        if op == "fit":
            return self._v4_fit(req_id, params, auth)
        if op == "fit_admit":
            return self._v4_fit_admit(req_id, params, auth)
        if op == "export_manifest":
            result = self._session.export_manifest(auth)
            if isinstance(result, Rejected):
                return _error(req_id, result.reason)
            # one size contract: never hand back a successful export the
            # import validator would reject — oversized bundles fail here.
            if (len(result["records"]) > _MAX_IMPORT_RECORDS
                    or len(result["refs"]) > _MAX_IMPORT_REFS):
                return _error(req_id, "manifest_too_large")
            return {"id": req_id, "ok": True, "bundle": result}
        if op == "import_manifest":
            decision = self._session.import_manifest(
                auth, params["bundle"])
            return _decision_reply(req_id, decision)
        if op == "export_handoff":
            return self._v4_export_handoff(req_id, params, auth)
        if op == "import_handoff":
            return self._v4_import_handoff(req_id, params, auth)
        if op == "session_state":
            err = self._session.check_read_auth(auth, "read")
            if err is not None:
                return _error(req_id, err.reason or "unauthorised")
            state = self._session.state()
            return {
                "id": req_id,
                "ok": True,
                "state": _state_dict(state),
                "scope": {
                    "tenant": self._session.scope.tenant,
                    "branch": self._session.scope.branch,
                    "session": self._session.scope.session,
                },
            }
        if op == "receipts":
            err = self._session.check_read_auth(auth, "journal")
            if err is not None:
                return _error(req_id, err.reason or "unauthorised")
            return {
                "id": req_id,
                "ok": True,
                "receipts": [r.to_dict() for r in self._session.receipts()],
            }
        if op == "projection":
            err = self._session.check_read_auth(auth, "read")
            if err is not None:
                return _error(req_id, err.reason or "unauthorised")
            projected = _projection_dict(
                self._session.render_committed())
            if projected is None:
                return _error(req_id, "projection_too_large")
            return {"id": req_id, "ok": True, "projection": projected}
        if op == "measure":
            return self._v4_measure(req_id, params, auth)
        if op == "stats":
            return self._v4_stats(req_id, auth)
        # plan/v3 stats are unreachable here (routing keeps them on v3) but
        # validate_v4_request supports them — stay consistent if reached.
        return self._v3.handle_request(request)

    # ------------------------------------------------------------ helpers

    def _request_auth(self, params: Mapping[str, Any]) -> AuthContext:
        raw = params.get("auth_context")
        if raw is None:
            return self._auth
        if not self._trust_wire_auth:
            raise ProtocolError("invalid_auth_context")
        try:
            return AuthContext.from_dict(dict(raw))
        except (ValidationFailure, KeyError, TypeError, ValueError):
            raise ProtocolError("invalid_auth_context") from None

    def _v4_compress(
        self,
        req_id: Any,
        request: Mapping[str, Any],
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        kwargs = dict(params["compress_kwargs"])
        if kwargs.pop("derive_selector_query", False):
            kwargs.setdefault("selector_query", kwargs["query"])
        result = compress_context(**kwargs)
        reply: dict[str, Any] = {
            "id": req_id,
            "ok": True,
            **result_to_dict(
                result,
                sanitized=request_was_sanitized(request),
                preset=params.get("preset"),
            ),
        }
        if params.get("delta_id") is not None:
            reply["delta_id"] = params["delta_id"]
        if params.get("correlation_id") is not None:
            reply["correlation_id"] = params["correlation_id"]
        return reply

    def _v4_ingest(
        self, req_id: Any, params: Mapping[str, Any], auth: AuthContext
    ) -> dict[str, Any]:
        event = IngestEvent(
            event_id=params["event_id"],
            role=params["role"],
            text=params["text"],
            kind=params["kind"],
            record_id=params["record_id"],
            op=params["op_kind"],
            pinned=params["pinned"],
            evidence_refs=tuple(params["evidence_refs"]),
        )
        # The wire role is a ceiling, never a grant: the effective source
        # authority is the WEAKER of the host-minted ceiling and the
        # role's own level — a role can only lower what the operator
        # allowed, so a ``tool``-roled payload can never pose as a user
        # instruction under a user-level ceiling.
        role_authority = _INGEST_ROLE_AUTHORITIES.get(
            event.role, Authority.OBSERVATION)
        effective = max(
            self._trusted_meta.source_authority, role_authority)
        meta = (self._trusted_meta
                if effective == self._trusted_meta.source_authority
                else replace(self._trusted_meta,
                             source_authority=effective))
        decision = self._session.ingest(
            event, meta, auth_context=auth
        )
        reply = _decision_reply(req_id, decision)
        if decision.committed:
            if decision.blob_ref is not None:
                reply["handle"] = self._mint_handle(decision.blob_ref)
            # a committed decision that changed nothing is a dedup replay
            # — the base no-op fix returns no blob_ref on replay, so the
            # flag keys off ``acted``, not handle presence
            reply["idempotent_replay"] = not decision.acted
        return reply

    def _v4_restore(
        self, req_id: Any, params: Mapping[str, Any], auth: AuthContext
    ) -> dict[str, Any]:
        handle = params.get("handle")
        if handle is not None:
            ref_id = self._resolve_handle(handle)
        else:
            ref_id = params["ref_id"]
        result = self._session.restore(
            ref_id, params["start"], params["end"], auth_context=auth
        )
        if isinstance(result, Rejected):
            return _error(req_id, result.reason)
        data, lines = result
        return {
            "id": req_id,
            "ok": True,
            "data_b64": base64.b64encode(data).decode("ascii"),
            "lines": [_line_dict(line) for line in lines],
        }

    def _v4_recall(
        self, req_id: Any, params: Mapping[str, Any], auth: AuthContext
    ) -> dict[str, Any]:
        outcome = self._session.recall(
            params["query"],
            limit=params["limit"],
            max_bytes=params["max_bytes"],
            exclude_refs=frozenset(params["exclude_refs"]),
            auth_context=auth,
        )
        if isinstance(outcome, Rejected):
            return _error(req_id, outcome.reason)
        return {
            "id": req_id,
            "ok": True,
            "hits": [
                {
                    "ref_id": hit.ref_id,
                    "handle": self._mint_handle(hit.ref_id),
                    "start": hit.start,
                    "end": hit.end,
                    "score": hit.score,
                    "lines": [_line_dict(line) for line in hit.lines],
                }
                for hit in outcome.hits
            ],
            "scanned_refs": outcome.scanned_refs,
            "skipped_refs": outcome.skipped_refs,
            "truncated": outcome.truncated,
            "unmatched_terms": list(outcome.unmatched_terms),
        }

    def _v4_search(
        self, req_id: Any, params: Mapping[str, Any], auth: AuthContext
    ) -> dict[str, Any]:
        handle = params.get("handle")
        if handle is not None:
            ref_id = self._resolve_handle(handle)
        else:
            ref_id = params["ref_id"]
        try:
            outcome = self._session.search_original(
                ref_id,
                params["pattern"],
                regex=params["regex"],
                case_sensitive=params["case_sensitive"],
                start_line=params["start_line"],
                end_line=params["end_line"],
                context_lines=params["context_lines"],
                limit=params["limit"],
                max_bytes=params["max_bytes"],
                block_dead=True,
                auth_context=auth,
            )
        except ValueError:
            raise ProtocolError("invalid_request") from None
        if isinstance(outcome, Rejected):
            return _error(req_id, outcome.detail or outcome.reason)
        return {
            "id": req_id,
            "ok": True,
            "ref_id": outcome.ref_id,
            "handle": self._mint_handle(outcome.ref_id),
            "total_matches": outcome.total_matches,
            "line_count": outcome.line_count,
            "truncated": outcome.truncated,
            "hits": [
                {
                    "line_number": hit.line_number,
                    "start": hit.start,
                    "end": hit.end,
                    "matched": hit.matched,
                    "line": _line_dict(hit.line),
                }
                for hit in outcome.hits
            ],
        }

    def _get_fitter(self, policy: FitPolicy | None) -> FitSession:
        if self._fitter is None:
            self._fitter = FitSession(
                policy if policy is not None else FitPolicy())
        elif policy is not None and policy != self._fitter.policy:
            self._fitter = FitSession(policy)
        return self._fitter

    def _v4_fit(
        self, req_id: Any, params: Mapping[str, Any], auth: AuthContext
    ) -> dict[str, Any]:
        err = self._session.check_read_auth(auth, "read")
        if err is not None:
            return _error(req_id, err.reason or "unauthorised")
        fitter = self._get_fitter(params["policy"])
        notes = params["notes"]
        for tool in notes.get("read_back", ()):
            fitter.note_read_back(tool)
        if notes.get("host_compaction"):
            fitter.note_host_compaction()
        usage = notes.get("usage")
        if usage is not None:
            fitter.note_usage(usage["estimated"], usage["actual"])
        parts: list[int | ToolResult] = [
            item if isinstance(item, int) else ToolResult(**item)
            for item in params["parts"]
        ]
        fit_res = fitter.fit(parts, params["window"], cold=params["cold"])
        return {
            "id": req_id,
            "ok": True,
            "reason": fit_res.reason,
            "before": fit_res.before,
            "after": fit_res.after,
            "target": fit_res.target,
            "changes": {k: _shown_dict(v) for k, v in fit_res.changes.items()},
            "shown": {k: _shown_dict(v) for k, v in fitter.shown.items()},
            "refused": dict(fit_res.refused),
        }

    def _v4_fit_admit(
        self, req_id: Any, params: Mapping[str, Any], auth: AuthContext
    ) -> dict[str, Any]:
        err = self._session.check_read_auth(auth, "read")
        if err is not None:
            return _error(req_id, err.reason or "unauthorised")
        fitter = self._get_fitter(params["policy"])
        shown = fitter.admit(ToolResult(**params["result"]))
        return {
            "id": req_id,
            "ok": True,
            "admitted": shown is not None,
            "shown": _shown_dict(shown) if shown is not None else None,
        }

    def _v4_export_handoff(
        self, req_id: Any, params: Mapping[str, Any], auth: AuthContext
    ) -> dict[str, Any]:
        effects = tuple(PendingEffect(**e) for e in params["pending_effects"])
        result = export_handoff_bundle(
            self._session,
            auth,
            pending_effects=effects,
            workspace_refs=tuple(params["workspace_refs"]),
        )
        if isinstance(result, Rejected):
            return _error(req_id, result.reason)
        if (len(result["records"]) > _MAX_IMPORT_RECORDS
                or len(result["refs"]) > _MAX_IMPORT_REFS):
            return _error(req_id, "manifest_too_large")
        return {"id": req_id, "ok": True, "bundle": result}

    def _v4_import_handoff(
        self, req_id: Any, params: Mapping[str, Any], auth: AuthContext
    ) -> dict[str, Any]:
        receipts = tuple(
            EffectReceipt(**r) for r in params["effect_receipts"])
        policy = (
            HandoffPolicy(**params["policy"])
            if params["policy"] is not None else None
        )
        hd = import_handoff_bundle(
            self._session,
            auth,
            params["bundle"],
            host_capabilities=frozenset(params["host_capabilities"]),
            required_capabilities=frozenset(params["required_capabilities"]),
            effect_receipts=receipts,
            policy=policy,
            turns_since_last_handoff=params["turns_since_last_handoff"],
        )
        sd = hd.session_decision
        return {
            "id": req_id,
            "ok": True,
            "accepted": hd.accepted,
            "reason": hd.reason,
            "blocked_effects": list(hd.blocked_effects),
            "needs_clarification": hd.needs_clarification,
            "merged_lineage": list(hd.merged_lineage),
            "resolved_effects": [[eid, st] for eid, st in hd.resolved_effects],
            "committed": bool(sd is not None and sd.committed),
            "revision": (
                sd.revision if sd is not None
                else self._session.state().revision
            ),
            "state_digest": sd.receipt.output_digest if sd is not None else None,
            "receipt_id": sd.receipt.receipt_id if sd is not None else None,
        }

    def _v4_measure(
        self, req_id: Any, params: Mapping[str, Any], auth: AuthContext
    ) -> dict[str, Any]:
        err = self._session.check_read_auth(auth, "read")
        if err is not None:
            return _error(req_id, err.reason or "unauthorised")
        state = self._session.state()
        projection = self._session.render_committed()
        tokenizer = DEFAULT_TOKENIZER
        proj_tokens = 0
        proj_chars = 0
        for message in projection.messages:
            doc = _message_doc(message)
            for part in doc["parts"]:
                text = part.get("text") or ""
                if text:
                    proj_tokens += tokenizer.count(text).value
                    proj_chars += len(text)
        records_by_kind: dict[str, int] = {}
        active_count = 0
        pinned_count = 0
        for rec in state.records:
            if rec.current:
                active_count += 1
                records_by_kind[rec.kind] = records_by_kind.get(rec.kind, 0) + 1
                if rec.pinned:
                    pinned_count += 1
        budget = (
            params["budget_tokens"]
            if params.get("budget_tokens") is not None
            else self._session.policy.budget_tokens
        )
        measured = measure_payload(
            {**params, "budget_tokens": budget}, tokenizer=tokenizer)
        total_tokens = proj_tokens + measured["input"]["total_tokens"]
        return {
            "id": req_id,
            "ok": True,
            "tokenizer": measured["tokenizer"],
            "exact": measured["exact"],
            "budget_tokens": budget,
            "session": {
                "branch": state.branch,
                "revision": state.revision,
                "record_count": len(state.records),
                "active_records": active_count,
                "pinned_records": pinned_count,
                "records_by_kind": dict(sorted(records_by_kind.items())),
                "projection_messages": len(projection.messages),
                "projection_tokens": proj_tokens,
                "projection_chars": proj_chars,
                "omitted_count": projection.omitted,
                "receipt_count": len(self._session.receipts()),
            },
            "input": measured["input"],
            "total_tokens": total_tokens,
            "remaining_tokens": max(0, budget - total_tokens) if budget > 0 else 0,
            "utilization": (
                round(total_tokens / budget, 6) if budget > 0 else 0.0
            ),
        }

    def _v4_stats(self, req_id: Any, auth: AuthContext) -> dict[str, Any]:
        err = self._session.check_read_auth(auth, "read")
        if err is not None:
            return _error(req_id, err.reason or "unauthorised")
        state = self._session.state()
        policy = self._session.policy
        receipts = self._session.receipts()
        reply: dict[str, Any] = {
            "id": req_id,
            "ok": True,
            "scope": {
                "tenant": self._session.scope.tenant,
                "branch": self._session.scope.branch,
                "session": self._session.scope.session,
            },
            "branch": state.branch,
            "revision": state.revision,
            "record_count": len(state.records),
            "active_records": sum(1 for r in state.records if r.current),
            "pinned_records": sum(
                1 for r in state.records if r.current and r.pinned),
            "conflict_count": len(state.conflicts),
            "needs_clarification": state.needs_clarification,
            "receipt_count": len(receipts),
            "policy": {
                "strategy": policy.strategy,
                "budget_tokens": policy.budget_tokens,
                "pin_count": policy.pin_count,
                "policy_epoch": policy.policy_epoch,
            },
            "cache": cache_stats(),
        }
        if self._session.check_read_auth(auth, "journal") is None:
            reply["receipts"] = [r.to_dict() for r in receipts]
        else:
            reply["receipts_redacted"] = True
        return reply

    # ------------------------------------------------------- opaque handles

    def _mint_handle(self, ref_id: str) -> str:
        payload = canonical_bytes({
            "v": 1, "ref": ref_id, "scope": self._scope_tag,
        })
        sig = hmac.new(self._handle_key, payload, hashlib.sha256).digest()
        return (
            f"{_HANDLE_PREFIX}."
            + base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
            + "."
            + base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        )

    def _resolve_handle(self, handle: str) -> str:
        parts = handle.split(".")
        if len(parts) != 3 or parts[0] != _HANDLE_PREFIX:
            raise ProtocolError("invalid_opaque_handle")
        payload = _b64url_decode(parts[1])
        sig = _b64url_decode(parts[2])
        expected = hmac.new(self._handle_key, payload, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected):
            raise ProtocolError("invalid_opaque_handle")
        try:
            obj = json.loads(payload)
        except (ValueError, RecursionError):
            raise ProtocolError("invalid_opaque_handle") from None
        ref = obj.get("ref") if isinstance(obj, dict) else None
        if (
            not isinstance(obj, dict)
            or obj.get("v") != 1
            or obj.get("scope") != self._scope_tag
            or not isinstance(ref, str)
            or not ref
        ):
            raise ProtocolError("invalid_opaque_handle")
        return ref

    # ---------------------------------------------------------- raw frames

    def handle_raw_frame(self, raw: bytes) -> bytes:
        """One NDJSON frame in, one NDJSON frame out.

        The codec is ``ensure_ascii`` end to end: ``\\ud800``-style escapes
        survive the round trip byte-exact instead of decaying to U+FFFD.
        """
        try:
            request = decode_raw_json_frame(raw)
        except ProtocolError as exc:
            reply: dict[str, Any] = {"id": None, "ok": False, "error": exc.code}
        else:
            reply = self.handle_request(request)
        frame = encode_raw_json_frame(reply)
        if len(frame) > _MAX_FRAME_BYTES:
            # a successful reply must never exceed the frame the decoder
            # enforces — fail closed with an honest error instead. The id
            # echo is bounded too: an unvalidated request id must not make
            # the error frame itself undecodable.
            rid = reply.get("id")
            reply = _error(
                rid if isinstance(rid, str) and len(rid) <= 1024 else None,
                "reply_too_large")
            frame = encode_raw_json_frame(reply)
        return frame
