"""Projection renderer (C11): stable-prefix layout + earliest-change diff."""
from __future__ import annotations

from .diff import EarliestChange as EarliestChange
from .diff import diff as diff
from .render import (
    EvidenceSnippet as EvidenceSnippet,
    EvidenceView as EvidenceView,
    LayoutSection as LayoutSection,
    PinnedItem as PinnedItem,
    PrefixInputs as PrefixInputs,
    Projection as Projection,
    RenderTarget as RenderTarget,
    StateNote as StateNote,
    render as render,
)
