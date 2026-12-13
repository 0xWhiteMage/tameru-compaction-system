"""Evidence classification (WP-P0-03): 8 classes annotating C03 blocks.

One line of evidence belongs to exactly one class of the closed
evidence-ref/1 enum: fact, decision, pin, error, credential_redacted,
instruction, artifact, noise. This module ANNOTATES — it composes the
existing C01b detectors (directive/trust/fingerprint/secret scans) and the
C02/C03 block structure; it is never a second extractor. Lines the engine
already protects get their class from the same detection path the engine
uses, so classification can never disagree with protection.
"""
from __future__ import annotations

from typing import Callable

CLASSES = (
    "fact", "decision", "pin", "error",
    "credential_redacted", "instruction", "artifact", "noise",
)

# precedence order: the first matching class wins. Security-critical
# classes outrank everything — a credential line that also looks like an
# error is credential first, always.
PRECEDENCE = (
    "credential_redacted",
    "instruction",
    "pin",
    "error",
    "decision",
    "fact",
    "artifact",
    "noise",
)


def classify_line(line: str, *, detectors: "LineDetectors") -> str:
    """Classify one line through the engine's own detectors.

    ``detectors`` bundles the C01b scan functions so classification and
    protection share one detection path. The precedence ladder is total:
    every line receives exactly one class, noise being the residue.
    """
    if detectors.is_credential(line):
        return "credential_redacted"
    if detectors.is_instruction(line):
        return "instruction"
    if detectors.is_pin(line):
        return "pin"
    if detectors.is_error(line):
        return "error"
    if detectors.is_decision(line):
        return "decision"
    if detectors.is_fact(line):
        return "fact"
    if detectors.is_noise(line):
        return "noise"
    return "artifact"


def _default_is_credential(line: str) -> bool:
    # kernel-side composition (C07 may not import C04 trust): the same
    # credential screen the C01b outcome path applies — literals are a
    # pre-filter, never proof; env assignments parse through _env_match.
    import unicodedata

    from ..analysis.directives import _env_is_sensitive, _env_match
    from ..analysis.outcome import _OUTCOME_CRED_RE, _outcome_secret_hit
    probe = line if line.isascii() else unicodedata.normalize("NFKC", line)
    if _outcome_secret_hit(probe) or _OUTCOME_CRED_RE.search(probe):
        return True
    em = _env_match(probe)
    return em is not None and _env_is_sensitive(em.group(1), em.group(2))


def _default_is_instruction(line: str) -> bool:
    from ..analysis.directives import _is_trust_risk_line
    return _is_trust_risk_line(line)


def _default_is_pin(line: str) -> bool:
    stripped = line.strip().lower()
    return stripped.startswith(("pin:", "pinned:", "!pin", "[pin]"))


def _default_is_error(line: str) -> bool:
    from ..analysis.fingerprints import _is_error_line
    return _is_error_line(line)


def _default_is_decision(line: str) -> bool:
    stripped = line.strip().lower()
    return stripped.startswith(("decision:", "decided:", "we decided", "chose ", "chosen:"))


def _default_is_fact(line: str) -> bool:
    from ..analysis.outcome import _is_sink_noise
    stripped = line.strip()
    if not stripped or len(stripped) < 4:
        return False
    if _is_sink_noise(line):
        return False
    return not all(ch in "-=|{}[]()<>#*~ " for ch in stripped)


def _default_is_noise(line: str) -> bool:
    from ..analysis.outcome import _is_sink_noise
    return _is_sink_noise(line)


class LineDetectors:
    """The detector bundle: engine scan functions, injectable for tests.

    Defaults bind the canonical C01b implementations — lazy resolution so
    importing this module never drags scan machinery into startup paths
    that don't classify.
    """

    is_credential: Callable[[str], bool]
    is_instruction: Callable[[str], bool]
    is_pin: Callable[[str], bool]
    is_error: Callable[[str], bool]
    is_decision: Callable[[str], bool]
    is_fact: Callable[[str], bool]
    is_noise: Callable[[str], bool]

    def __init__(
        self,
        *,
        is_credential: "Callable[[str], bool] | None" = None,
        is_instruction: "Callable[[str], bool] | None" = None,
        is_pin: "Callable[[str], bool] | None" = None,
        is_error: "Callable[[str], bool] | None" = None,
        is_decision: "Callable[[str], bool] | None" = None,
        is_fact: "Callable[[str], bool] | None" = None,
        is_noise: "Callable[[str], bool] | None" = None,
    ) -> None:
        self.is_credential = is_credential or _default_is_credential
        self.is_instruction = is_instruction or _default_is_instruction
        self.is_pin = is_pin or _default_is_pin
        self.is_error = is_error or _default_is_error
        self.is_decision = is_decision or _default_is_decision
        self.is_fact = is_fact or _default_is_fact
        self.is_noise = is_noise or _default_is_noise


def annotate_lines(lines: list[str], *, detectors: "LineDetectors | None" = None) -> list[tuple[str, str]]:
    """Annotate lines with their classes: [(line, class), ...].

    This is the C03 annotation entry — callers pass the block's lines as
    already extracted by the engine; nothing here re-scans raw transcripts.
    """
    det = detectors or LineDetectors()
    return [(line, classify_line(line, detectors=det)) for line in lines]
