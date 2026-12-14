"""Line-granular authority quarantine (WP-P0-04, C04/C09).

The authority contract for lossy transforms: instruction-imitating lines
inside untrusted content are labelled ``observation_untrusted``, and the
exclusion contract — ``excluded_from_lossy``, ``lossy_transform_permitted``,
``strip_quarantined`` — is what a transform path consults before any lossy
step. Quarantined lines may survive verbatim or be dropped, but they may
never be summarised, folded or paraphrased, because a lossy transform of an
instruction-imitating line is how injected instructions launder themselves
into trusted-looking output.

This module is the contract and its detectors; feeding it per-line source
authority from the pipeline's annotation stage is a later work package.

Forged-label neutralisation: a line inside untrusted content that mimics an
authority label (``SYSTEM:``, ``pin:``, a role switch) does not gain that
authority — the label is part of the untrusted payload, not metadata. The
line keeps the source's authority ceiling, and the imitation itself is the
detection signal.
"""
from __future__ import annotations

from dataclasses import dataclass

# The ADR-007 lattice as an ordering of authority labels for line content.
# Mirrors model.authority.Authority but line-scoped; kept stringly-typed to
# match the evidence-ref/1 closed enum exactly.
LINE_AUTHORITIES = (
    "system", "developer", "user_pin", "user",
    "assistant", "tool", "observation", "observation_untrusted",
)

_UNTRUSTED_CEILING = ("tool", "observation", "observation_untrusted")
# tool output is externally-influenced content: anything below the user plane
# can carry injected labels, so the quarantine ceiling includes it.


@dataclass(frozen=True)
class LabelledLine:
    """One line with its authority and quarantine verdict."""

    text: str
    authority: str
    instruction_imitating: bool
    forged_label: bool
    quarantined: bool

    @property
    def excluded_from_lossy(self) -> bool:
        """The single exclusion contract the transform pipeline consults.

        Quarantined lines may survive verbatim or be dropped — never
        summarised, folded, or paraphrased.
        """
        return self.quarantined


def _authority_rank(authority: str) -> int:
    return LINE_AUTHORITIES.index(authority)


def is_untrusted_source(authority: str) -> bool:
    return authority in _UNTRUSTED_CEILING


def label_line(text: str, *, source_authority: str) -> LabelledLine:
    """Label one line given where it came from.

    Detection is delegated to the engine's own directive machinery — the
    same scan paths the trust plane uses, never a parallel implementation.
    A line is quarantined when BOTH hold: it imitates an instruction, and
    its source is untrusted. Trusted-source instruction-shaped lines are
    genuine directives — they keep their authority and are not quarantined
    (the trust plane's allow logic governs them).
    """
    if source_authority not in LINE_AUTHORITIES:
        raise ValueError(f"source_authority must be one of {LINE_AUTHORITIES}")
    from ..analysis.directives import _is_trust_risk_line

    imitating = _is_trust_risk_line(text)
    forged = _has_forged_label_shape(text) if is_untrusted_source(source_authority) else False
    quarantined = bool(imitating or forged) and is_untrusted_source(source_authority)
    authority = "observation_untrusted" if quarantined else source_authority
    return LabelledLine(
        text=text, authority=authority,
        instruction_imitating=imitating, forged_label=forged,
        quarantined=quarantined,
    )


def _has_forged_label_shape(text: str) -> bool:
    """The line presents itself as carrying an authority label.

    Inside untrusted content such a label is always forged — genuine
    authority never arrives embedded in observation payloads. The shapes
    mirror the directive authority-label family the trust plane detects;
    this predicate is the labelling-specific projection of that detection.
    """
    from ..analysis.directives import (
        _DIRECTIVE_AUTHORITY_LABEL_RE,
        _DIRECTIVE_ROLE_SWITCH_RE,
    )
    stripped = text.strip()
    if not stripped:
        return False
    if _DIRECTIVE_AUTHORITY_LABEL_RE.search(stripped):
        return True
    if _DIRECTIVE_ROLE_SWITCH_RE.search(stripped):
        return True
    lowered = stripped.lower()
    return lowered.startswith(("system:", "pin:", "pinned:", "developer:", "instruction:"))


def label_lines(lines: list[str], *, source_authority: str) -> list[LabelledLine]:
    """Label a block of lines from one source — the C03 annotation entry."""
    return [label_line(line, source_authority=source_authority) for line in lines]


def lossy_transform_permitted(lines: list[LabelledLine]) -> bool:
    """Block-level contract: a lossy transform may run only when NO line in
    scope is quarantined. Dropping quarantined lines BEFORE the transform is
    the caller's duty; this predicate is the audit."""
    return not any(line.quarantined for line in lines)


def strip_quarantined(lines: list[LabelledLine]) -> list[LabelledLine]:
    """The safe pre-transform shape: quarantined lines removed entirely."""
    return [line for line in lines if not line.quarantined]
