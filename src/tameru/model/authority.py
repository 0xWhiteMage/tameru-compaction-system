"""ADR-007 authority lattice (C06).

Every instruction-bearing line, record and delta carries exactly one authority
level. The lattice is a total order — verification may never raise a record's
authority, only confirm it or downgrade it. Compaction decisions, quarantine
and the V6 hard veto all consult this ordering; it is deliberately small and
closed so cross-language implementations can reproduce it exactly.

Order (highest first):

* ``system`` — platform/system prompt instructions. Immutable in-session.
* ``developer`` — application/developer instructions (OpenAI ``developer``
  role, host-injected scaffolding). Below system, above end user.
* ``user_pin`` — an end-user instruction explicitly elevated by the user
  through the pin mechanism; user-authored but protected like a contract.
* ``user`` — ordinary end-user instructions.
* ``assistant`` — the model's own prior output; context, never authority.
* ``tool`` — tool/function results in the transcript.
* ``observation`` — derived telemetry and observational summaries.
* ``observation_untrusted`` — payload lines that imitate instructions
  (quarantined): treated as data with zero instruction authority.
"""
from __future__ import annotations

from enum import IntEnum


class Authority(IntEnum):
    """Closed authority lattice. Lower numeric value = higher authority."""

    SYSTEM = 0
    DEVELOPER = 1
    USER_PIN = 2
    USER = 3
    ASSISTANT = 4
    TOOL = 5
    OBSERVATION = 6
    OBSERVATION_UNTRUSTED = 7

    def dominates(self, other: "Authority") -> bool:
        """True when self outranks other (strictly higher authority)."""
        return int(self) < int(other)

    @classmethod
    def parse(cls, value: str) -> "Authority":
        """Parse the canonical wire spelling; unknown values are rejected."""
        try:
            return _WIRE[value]
        except KeyError:
            raise ValueError(f"unknown authority: {value!r}") from None


_WIRE = {
    "system": Authority.SYSTEM,
    "developer": Authority.DEVELOPER,
    "user_pin": Authority.USER_PIN,
    "user": Authority.USER,
    "assistant": Authority.ASSISTANT,
    "tool": Authority.TOOL,
    "observation": Authority.OBSERVATION,
    "observation_untrusted": Authority.OBSERVATION_UNTRUSTED,
}

WIRE_NAMES: tuple[str, ...] = tuple(_WIRE)
