"""Evidence closure (WP-P0-03): bounded, cycle-safe, never silently truncated.

The closure of a reference set follows the depends-on edges between
evidence objects: every reference's evidence may itself carry references,
and the closure is the transitive reach. Two disciplines are load-bearing:

* cycle-safe: a dependency cycle yields each node once — the walk is a
  breadth-first reach over a finite set with a visited guard, so cycles
  terminate by construction;
* bounded and LOUD: exceeding the bound raises Overflow — the caller must
  never receive a partial closure believing it is complete.
"""
from __future__ import annotations

from collections import deque
from typing import Callable, Iterable

from .references import EvidenceRef

DEFAULT_BOUND = 10_000


class Overflow(RuntimeError):
    """The closure exceeded its bound. Never catch-and-continue silently:
    a partial closure is a correctness hazard, not a degradation."""

    def __init__(self, bound: int, visited: int) -> None:
        super().__init__(f"evidence closure exceeded bound {bound} after {visited} nodes")
        self.bound = bound
        self.visited = visited


def closure(
    seeds: Iterable[EvidenceRef],
    neighbours: Callable[[EvidenceRef], Iterable[EvidenceRef]],
    *,
    bound: int = DEFAULT_BOUND,
) -> frozenset[EvidenceRef]:
    """Breadth-first transitive closure over the neighbour relation.

    ``neighbours`` abstracts how one reference points at further evidence —
    the store/projection layer supplies it; the walk itself is pure. Nodes
    are deduplicated by identity of the immutable ref, so cycles terminate.
    """
    if bound <= 0:
        raise ValueError("bound must be positive")
    seen: set[EvidenceRef] = set()
    queue: deque[EvidenceRef] = deque()

    def offer(refs: Iterable[EvidenceRef]) -> None:
        for ref in refs:
            if ref in seen:
                continue
            seen.add(ref)
            queue.append(ref)
            if len(seen) > bound:
                raise Overflow(bound, len(seen))

    offer(seeds)
    while queue:
        offer(neighbours(queue.popleft()))
    return frozenset(seen)
