"""Compatibility shim: the content cache moved to tameru.foundation.content_cache.

Incidental module attributes are part of the importable surface the strangler
contract freezes; the shim keeps them until the compat layer is retired at S1.9.
"""

from __future__ import annotations

import functools as functools  # noqa: F401 — surface re-export
import hashlib as hashlib  # noqa: F401 — surface re-export
import os as os  # noqa: F401 — surface re-export
import sys as sys  # noqa: F401 — surface re-export
import threading as threading  # noqa: F401 — surface re-export
from collections import OrderedDict as OrderedDict  # noqa: F401 — surface re-export
from typing import Any as Any  # noqa: F401 — surface re-export

from .foundation.content_cache import (
    CACHE as CACHE,
    ContentCache as ContentCache,
    _DEFAULT_MAX_BYTES as _DEFAULT_MAX_BYTES,
    _MAX_ANALYSIS_COUNTS as _MAX_ANALYSIS_COUNTS,
    _MISS as _MISS,
    _engine_version as _engine_version,
    _env_max_bytes as _env_max_bytes,
    _weight_is_interning_free as _weight_is_interning_free,
    content_key as content_key,
    content_memo as content_memo,
    stable_weight_of as stable_weight_of,
    weight_of as weight_of,
)
