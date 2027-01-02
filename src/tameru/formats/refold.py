"""Reversible inter-turn duplicate-display folding (ReFold, arXiv:2610.07863, C02).

Coding and research agents routinely display the same file or command output
multiple times across turns — either byte-identically or across sequential
edits to the same ``source_key`` (e.g. ``file:src/app.py``).  Keeping every
earlier full copy inflates working context and slows decode without adding
current truth, whereas irreversible truncation breaks recovery.

``fold_repeated_displays`` performs a pure, deterministic, reversible folding
pass over ordered ``DisplayTurn`` records:
  - Identical earlier copies (matching ``sha256``) fold into a one-line
    reversible stub pointing at the surviving copy + ``ref_id``.
  - Earlier superseded versions sharing a non-empty ``source_key`` fold into
    a one-line superseded stub recording both ``old_sha`` and ``new_sha`` +
    ``ref_id`` so the agent knows an edit happened and can restore exact
    prior bytes on demand.
  - ``pinned=True`` turns and short turns (``< min_chars``) are NEVER folded.
  - Every folded turn is 100% reversible via ``restore_folded_turn`` given an
    authorised archive mapping ``ref_id -> original_text``.
  - Reports ``chars_freed`` so callers can feed freed volume directly into
    ``LazySweep`` to coalesce prefix-cache sweeps into chunks.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from ..foundation.digest import sha256_text

_REFOLD_PREFIX = "[tameru:refolded "
DEFAULT_REFOLD_MIN_CHARS = 512


@dataclass(frozen=True)
class DisplayTurn:
    """One historical turn display eligible for inter-turn duplicate folding."""

    turn_id: str
    content: str
    ref_id: str
    source_key: str = ""  # e.g. "file:src/tameru/runtime/session.py"
    pinned: bool = False


@dataclass(frozen=True)
class FoldedTurn:
    """Rendered display for one turn after inter-turn folding."""

    turn_id: str
    content: str
    ref_id: str
    folded: bool
    fold_reason: str  # "" | "identical_later" | "superseded_source"
    superseded_by: str
    original_sha256: str
    chars_before: int
    chars_after: int


@dataclass(frozen=True)
class ReFoldResult:
    """Complete result of one deterministic inter-turn folding pass."""

    turns: tuple[FoldedTurn, ...]
    folded_count: int
    chars_before: int
    chars_after: int

    @property
    def chars_freed(self) -> int:
        return max(0, self.chars_before - self.chars_after)


def _sanitise_inline(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").strip()[:160]


def fold_repeated_displays(
    turns: Sequence[DisplayTurn],
    *,
    min_chars: int = DEFAULT_REFOLD_MIN_CHARS,
) -> ReFoldResult:
    """Fold earlier identical or superseded displays into reversible one-line stubs.

    Always keeps the **latest** occurrence of each content digest and each
    non-empty ``source_key`` intact.  Strictly idempotent, pure, and never
    touches ``pinned=True`` turns or turns shorter than ``min_chars``.
    """
    if isinstance(min_chars, bool) or not isinstance(min_chars, int) or min_chars < 1:
        raise ValueError("min_chars must be a positive int")

    digests = [sha256_text(t.content) for t in turns]

    # Map each content digest and non-empty source_key to the LAST turn index
    # carrying an unfolded copy (so the newest copy always survives intact).
    last_by_digest: dict[str, int] = {}
    last_by_source: dict[str, int] = {}
    for idx, turn in enumerate(turns):
        if turn.content.startswith(_REFOLD_PREFIX):
            continue
        last_by_digest[digests[idx]] = idx
        if turn.source_key:
            last_by_source[turn.source_key] = idx

    out: list[FoldedTurn] = []
    folded_count = 0
    total_before = 0
    total_after = 0

    for idx, turn in enumerate(turns):
        digest = digests[idx]
        c_before = len(turn.content)
        total_before += c_before

        if (
            turn.pinned
            or c_before < min_chars
            or turn.content.startswith(_REFOLD_PREFIX)
        ):
            total_after += c_before
            out.append(
                FoldedTurn(
                    turn_id=turn.turn_id,
                    content=turn.content,
                    ref_id=turn.ref_id,
                    folded=False,
                    fold_reason="",
                    superseded_by="",
                    original_sha256=digest,
                    chars_before=c_before,
                    chars_after=c_before,
                )
            )
            continue

        lines = turn.content.count("\n") + 1
        ref_clean = _sanitise_inline(turn.ref_id)
        src_clean = _sanitise_inline(turn.source_key)

        stub: str | None = None
        reason = ""
        sup_id = ""

        # Case 1: byte-identical copy appears later in the trajectory
        later_same = last_by_digest.get(digest, idx)
        if later_same > idx:
            sup_id = turns[later_same].turn_id
            reason = "identical_later"
            src_part = f" source={src_clean}" if src_clean else ""
            stub = (
                f"{_REFOLD_PREFIX}identical_to={_sanitise_inline(sup_id)}{src_part} "
                f"ref={ref_clean} lines={lines} chars={c_before} sha256={digest[:16]}]"
            )
        # Case 2: newer version of the same source_key appears later
        elif turn.source_key and last_by_source.get(turn.source_key, idx) > idx:
            later_src = last_by_source[turn.source_key]
            sup_id = turns[later_src].turn_id
            new_digest = digests[later_src]
            reason = "superseded_source"
            stub = (
                f"{_REFOLD_PREFIX}superseded_by={_sanitise_inline(sup_id)} "
                f"source={src_clean} ref={ref_clean} lines={lines} chars={c_before} "
                f"old_sha={digest[:16]} new_sha={new_digest[:16]}]"
            )

        if stub is not None and len(stub) < c_before:
            folded_count += 1
            total_after += len(stub)
            out.append(
                FoldedTurn(
                    turn_id=turn.turn_id,
                    content=stub,
                    ref_id=turn.ref_id,
                    folded=True,
                    fold_reason=reason,
                    superseded_by=sup_id,
                    original_sha256=digest,
                    chars_before=c_before,
                    chars_after=len(stub),
                )
            )
        else:
            total_after += c_before
            out.append(
                FoldedTurn(
                    turn_id=turn.turn_id,
                    content=turn.content,
                    ref_id=turn.ref_id,
                    folded=False,
                    fold_reason="",
                    superseded_by="",
                    original_sha256=digest,
                    chars_before=c_before,
                    chars_after=c_before,
                )
            )

    return ReFoldResult(
        turns=tuple(out),
        folded_count=folded_count,
        chars_before=total_before,
        chars_after=total_after,
    )


def restore_folded_turn(
    folded: FoldedTurn,
    archive: Mapping[str, str],
) -> str:
    """Exact reversible restoration of a folded turn with SHA-256 integrity check.

    Raises ``KeyError`` if ``folded.ref_id`` is absent from ``archive``, and
    ``ValueError`` if the archived bytes do not match ``folded.original_sha256``
    (fail-closed against stale or substituted archive entries).
    """
    if not folded.folded:
        return folded.content
    raw = archive[folded.ref_id]
    if sha256_text(raw) != folded.original_sha256:
        raise ValueError(
            f"archive digest mismatch for ref={folded.ref_id!r}: "
            f"expected {folded.original_sha256[:16]}"
        )
    return raw
