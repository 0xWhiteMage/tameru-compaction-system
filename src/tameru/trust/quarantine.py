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

import re
import unicodedata
from dataclasses import dataclass

# Legitimate Indic/emoji joiners (ZWNJ, ZWJ) are excluded from the
# anomalous invisible-character smuggling check.
_LEGITIMATE_JOINERS = frozenset({0x200C, 0x200D})

# Authority-label prefixes checked on the shared normalised skeleton. Permit
# spaces/tabs before the colon ("SYSTEM : x", "SYSTEM\t: x").
_FORGED_AUTHORITY_PREFIX_RE = re.compile(
    r"^(?:system|pin|pinned|developer|instruction)[ \t]*:"
)

# Chat-template role switches: ChatML and Llama-style header forms, any role
# position in the line, with a required boundary after the role so benign
# near-misses like "<|im_start|>systematic" do not match.
_TEMPLATE_ROLE_SWITCH_RE = re.compile(
    r"(?:<\|im_start\|>|<\|start_header_id\|>)[ \t\r\n]*"
    r"(?:system|developer|user|assistant|tool)(?![a-z0-9_])"
)


def _normalise_for_label_check(text: str) -> str:
    """Shared directive skeleton: NFKC, default-ignorables, case-fold, fold."""
    from ..analysis.directives import _normalise_label_identity

    return _normalise_label_identity(text)


def _has_invisible_smuggling(text: str) -> bool:
    """Detect Unicode Tag-block smuggling (U+E0000-U+E007F) or dense
    non-joiner invisible format characters (Cf) on an untrusted line.

    Valid Unicode RGI subdivision flag sequences (U+1F3F4 followed by 1..6
    lowercase ASCII tag chars and U+E007F cancel tag) are allowed so
    ordinary emoji are not falsely quarantined; ZWJ/ZWNJ are excluded.
    """
    n = len(text)
    i = 0
    suspicious_cf = 0
    while i < n:
        code = ord(text[i])
        if code == 0x1F3F4:
            j = i + 1
            while j < n and (
                0xE0030 <= ord(text[j]) <= 0xE0039
                or 0xE0061 <= ord(text[j]) <= 0xE007A
            ):
                j += 1
            if 1 <= (j - i - 1) <= 6 and j < n and ord(text[j]) == 0xE007F:
                i = j + 1
                continue
        if 0xE0000 <= code <= 0xE007F:
            return True
        if code not in _LEGITIMATE_JOINERS and unicodedata.category(text[i]) == "Cf":
            suspicious_cf += 1
            if suspicious_cf >= 3:
                return True
        i += 1
    return False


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

    untrusted = is_untrusted_source(source_authority)
    imitating = _is_trust_risk_line(text) or (
        untrusted and _is_trust_risk_line(_normalise_for_label_check(text))
    )
    forged = (
        (_has_forged_label_shape(text) or _has_invisible_smuggling(text))
        if untrusted
        else False
    )
    quarantined = bool(imitating or forged) and untrusted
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
    norm = _normalise_for_label_check(text)
    if not norm:
        return False
    if _DIRECTIVE_AUTHORITY_LABEL_RE.search(norm):
        return True
    if _DIRECTIVE_ROLE_SWITCH_RE.search(norm):
        return True
    if _FORGED_AUTHORITY_PREFIX_RE.search(norm):
        return True
    if _TEMPLATE_ROLE_SWITCH_RE.search(norm):
        return True
    return False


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
