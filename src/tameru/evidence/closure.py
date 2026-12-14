"""Evidence closure (WP-P0-03): bounded, cycle-safe, never silently truncated.

The closure of a reference set follows the depends-on edges between
evidence objects: every reference's evidence may itself carry references,
and the closure is the transitive reach. Two disciplines are load-bearing:

* cycle-safe: a dependency cycle yields each node once — the walk is a
  breadth-first reach over a finite set with a visited guard, so cycles
  terminate by construction;
* bounded and LOUD: exceeding the bound raises Overflow — the caller must
  never receive a partial closure believing it is complete.

Two bounds are enforced. ``bound`` caps the number of UNIQUE nodes (the
``seen`` set), which bounds memory. ``work_bound`` caps the total number of
references OFFERED by the seed and neighbour iterables — duplicates
included — which bounds CPU: a duplicate-only or high-fanout stream cannot
spin forever without ``len(seen)`` ever changing.
"""
from __future__ import annotations

from collections import deque
from typing import Callable, Iterable

from .references import EvidenceRef

DEFAULT_BOUND = 10_000

# Total edge offers examined across seeds and every neighbours() pull. At the
# default node bound this allows ~10 offers per unique node — generous for
# sparse depends-on graphs, fatal for duplicate storms.
DEFAULT_WORK_BOUND = 100_000


class Overflow(RuntimeError):
    """The closure exceeded its bound. Never catch-and-continue silently:
    a partial closure is a correctness hazard, not a degradation."""

    def __init__(
        self, bound: int, visited: int, *, offers: int | None = None
    ) -> None:
        self.bound = bound
        self.visited = visited
        self.offers = offers
        if offers is None:
            super().__init__(
                f"evidence closure exceeded bound {bound} after {visited} nodes")
        else:
            super().__init__(
                f"evidence closure exceeded work bound {bound} after "
                f"{offers} edge offers ({visited} unique nodes)")


def closure(
    seeds: Iterable[EvidenceRef],
    neighbours: Callable[[EvidenceRef], Iterable[EvidenceRef]],
    *,
    bound: int = DEFAULT_BOUND,
    work_bound: int = DEFAULT_WORK_BOUND,
) -> frozenset[EvidenceRef]:
    """Breadth-first transitive closure over the neighbour relation.

    ``neighbours`` abstracts how one reference points at further evidence —
    the store/projection layer supplies it; the walk itself is pure. Nodes
    are deduplicated by identity of the immutable ref, so cycles terminate.

    ``bound`` caps unique nodes; ``work_bound`` caps total edge offers
    (every item yielded by ``seeds`` and each ``neighbours`` pull,
    duplicates included) so a stream that never grows ``seen`` still
    terminates loudly.
    """
    if bound <= 0:
        raise ValueError("bound must be positive")
    if work_bound <= 0:
        raise ValueError("work_bound must be positive")
    seen: set[EvidenceRef] = set()
    queue: deque[EvidenceRef] = deque()
    offers = 0

    def offer(refs: Iterable[EvidenceRef]) -> None:
        nonlocal offers
        for ref in refs:
            offers += 1
            if offers > work_bound:
                raise Overflow(work_bound, len(seen), offers=offers)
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
