"""Compatibility shim: the compiled-regex cache moved to tameru.foundation.regex_cache.

The incidental module attributes (``functools``, ``re``, ``annotations``) are
part of the importable surface the strangler contract freezes; the shim keeps
them until the compat layer is retired at S1.9.
"""

from __future__ import annotations

import functools as functools  # noqa: F401 — surface re-export
import re as re  # noqa: F401 — surface re-export

from .foundation.regex_cache import cached_compile as cached_compile
