"""Registry of engine-owned mutable state.

The engine keeps bounded memoisation state in module-level caches. Tests and
long-lived hosts need one deterministic way to reset all of it: the registry
records every cache owner, what kind of state it is and how to clear it, so a
single sweep restores a byte-identical cold start. Registration is eager at
module import time — importing the owner module is enough for its state to be
covered by the sweep.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

KINDS = ("lru_cache", "content_cache", "contextvar", "plain")


@dataclass(frozen=True)
class StateEntry:
    """One registered piece of mutable engine state."""

    name: str
    owner_module: str
    kind: str
    clear: Callable[[], None]
    sweep: bool = True


_REGISTRY: dict[str, StateEntry] = {}


def register(name: str, owner_module: str, kind: str, clear: Callable[[], None], *, sweep: bool = True) -> StateEntry:
    """Register one piece of state. Duplicate names are a programming error."""
    if kind not in KINDS:
        raise ValueError(f"unknown state kind {kind!r}: expected one of {KINDS}")
    entry = StateEntry(name=name, owner_module=owner_module, kind=kind, clear=clear, sweep=sweep)
    existing = _REGISTRY.get(name)
    if existing is not None:
        # Re-applying one decorator (a parametrized test, a re-import) registers
        # the same state again: identical entries are idempotent. A conflicting
        # duplicate — same name, different owner or kind — is a programming
        # error because the cache keys would collide.
        if existing.owner_module == owner_module and existing.kind == kind and existing.sweep == sweep:
            return existing
        raise ValueError(f"conflicting state registration {name!r}")
    _REGISTRY[name] = entry
    return entry


def entries() -> list[StateEntry]:
    """Every registered entry, in deterministic name order."""
    return [_REGISTRY[name] for name in sorted(_REGISTRY)]


def clear_all() -> int:
    """Clear every registered piece of state; returns how many were cleared."""
    for entry in entries():
        entry.clear()
    return len(_REGISTRY)
