"""Test-only content-addressed sink (WP-P0-07a support).

A minimal in-memory store keyed by digest, used to prove commit-request
binding properties: same content, same key; no mutation after write.
Replaced by SimulatedDurableStore in WP-P1-02a — do not extend.
"""
from __future__ import annotations

import hashlib


class CasSink:
    def __init__(self) -> None:
        self._store: dict[str, bytes] = {}

    def put(self, content: bytes) -> str:
        key = hashlib.sha256(content).hexdigest()
        if key in self._store and self._store[key] != content:
            raise AssertionError("sha256 collision — test environment broken")
        self._store.setdefault(key, content)
        return key

    def get(self, key: str) -> bytes:
        return self._store[key]

    def has(self, key: str) -> bool:
        return key in self._store

    def __len__(self) -> int:
        return len(self._store)
