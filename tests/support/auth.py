"""Test-only ``AuthContext`` minting for storage conformance vectors.

Never exported by ``tameru.api`` — vectors obtain contexts here exactly as
an engine harness would mint them from trusted host metadata.
"""
from __future__ import annotations

from tameru.model.records import AuthContext


def mint_auth(
    principal: str,
    rights: list[str] | tuple[str, ...] | set[str] | frozenset[str],
    branch: str = "main",
    tenant: str | None = None,
    epoch: int = 1,
) -> AuthContext:
    return AuthContext(
        principal=principal,
        rights=frozenset(rights),
        branch=branch,
        epoch=epoch,
        tenant=tenant,
    )
