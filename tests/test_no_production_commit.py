"""WP-P0-07b CI guard: tameru.api exposes no production commit symbol yet.

The production commit path arrives only with WP-P1-05/P1-07. This test is
the regression tripwire: if `tameru.api` appears before then carrying a
commit-capable symbol, the guard fails loudly.
"""
from __future__ import annotations

import importlib

import pytest


def test_no_production_commit_symbol():
    try:
        api = importlib.import_module("tameru.api")
    except ImportError:
        return  # no api module at all — the strongest form of the guarantee
    forbidden = [n for n in dir(api) if "commit" in n.lower()]
    assert not forbidden, f"tameru.api exposes commit symbols prematurely: {forbidden}"


def test_verification_package_exports_no_unverified_commit_path():
    import tameru.verification as v
    # to_commit exists but is verification-gated by construction (raises on
    # reject); nothing else in the package may bypass it
    publics = [n for n in dir(v) if not n.startswith("_")]
    assert "commit" not in [p.lower() for p in publics]  # no bare 'commit' constructor
