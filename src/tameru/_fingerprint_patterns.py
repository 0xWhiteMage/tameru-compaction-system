"""Shared immutable patterns for private fingerprint normalizers.

Drained in S1b: the canonical homes are ``analysis.mask`` (volatile-field
masking) and ``foundation.text``; this module re-exports the exact surface.
"""
import re  # noqa: F401  (surface-compat: the pre-drain module exposed it)
from .analysis.mask import _HEXRUN_RE as _HEXRUN_RE, _UUID_RE as _UUID_RE
from .foundation.text import _DIGITS_RE as _DIGITS_RE  # single source of truth (S1.6)
