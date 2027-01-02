"""Accept-or-decline decision for a compression result (1.10.0 interface layer).

``decide(result, policy)`` is pure: it reads a ``CompressResult`` (or anything with the same
attributes) and a frozen ``Policy`` and returns a ``Decision`` whose ``reason`` is one of the
closed codes in ``REASONS``. A host keeps the policy as data (``HERMES_POLICY``,
``DSH_POLICY`` express the two acceptance rules that shipped with 1.9.0) and never re-implements
a threshold. The basis string holds numbers and code names only, never request text.

Checks run in this order, the first failure decides: ordinary ``fail_open``, ``sanitized`` and
malformed output. A result marked ``screened`` is then accepted with the distinct ``screened`` outcome: it is already inside the
trust boundary, so the ordinary risk, fingerprint, savings and confidence gates must not send the host
back to the unscreened original. Unscreened results continue through ``risk``, ``lost_fingerprint``;
then, when ``policy.ev`` is set, the EV check in place of the confidence check; then ``no_gain``,
``low_confidence`` (skipped under EV) and ``not_enough_tokens``. A result whose checked attributes are
not usable values (non-str ``compressed_text``, non-numeric token counts or confidence) declines as
``malformed`` rather than raising — a host bug must not read as a crash.
"""
from __future__ import annotations

from dataclasses import dataclass
from math import isfinite
from typing import Any, Mapping, cast

REASONS = (
    "ok", "screened", "fail_open", "risk", "lost_fingerprint", "low_confidence", "no_gain", "sanitized",
    "not_enough_tokens", "negative_ev", "malformed",
)
_RISK_ORDER = {"low": 0, "medium": 1, "high": 2}

_EV_STRENGTHS = ("less", "normal", "more")


@dataclass(frozen=True)
class EVPolicy:
    """The expected-value accept rule: accept iff ``expected_value(p_hat, V, L) > 0`` (which equals
    ``p_hat * V - (1 - p_hat) * L`` when ``V >= 0`` and ``L >= 0``; when a forced alternative makes
    ``V < 0`` or ``L < 0``, positive gains scale with ``p_hat``, negative ``V`` costs apply
    unconditionally, and positive ``L`` losses scale with ``1 - p_hat``).

    ``V`` prices the rewrite a prune buys (tokens saved on this and the expected later cached reads, minus the
    suffix rewrite it causes); ``L`` prices a wrong prune (the line turns out to be needed: a read-back, or the
    catastrophic path when read-back fails). ``quantile`` is the conservatism level a calibrator may target —
    0.5 means the point estimate; it is carried for S6 and does not change the raw-confidence path.
    ``calibrator`` is an optional callable ``result -> float | None`` supplying ``p_hat`` (S6 fills it). Without
    one, a result carrying ``confidence_basis`` and ``query_specific`` is priced by the shipped table's
    ``calibration.p_hat`` at ``quantile``; otherwise the raw confidence is used. Any path's ``p_hat`` is capped
    at 0.98 when the result dropped fact lines."""

    price_profile: str                # a name in prices.json
    loss_profile: str                 # a name in loss_profiles.json
    strength: str = "normal"          # a key of the loss profile's strength_multipliers
    quantile: float = 0.5
    calibrator: Any = None

    def __post_init__(self) -> None:
        if self.strength not in _EV_STRENGTHS:
            raise ValueError(f"strength must be one of {_EV_STRENGTHS}")
        if not 0.0 < float(self.quantile) <= 1.0:
            raise ValueError("quantile must be within (0, 1]")
        object.__setattr__(self, "quantile", float(self.quantile))


@dataclass(frozen=True)
class ForcedAlternative:
    """The action a host takes at a forced event whether or not the engine accepts — the
    DeepSeek pruner's stock-trigger cut, Hermes's compaction remnant — rendered as a stub, a
    header or the host's own summary (analysis plan 2026-11-22, P5).

    At a forced event the EV rule compares the extract against this alternative, not against
    the original: ``V`` prices the savings *beyond* what the alternative already yields and
    ``L`` the fact loss *over* it (a fact the alternative also loses is not lost by accepting).

    ``saved_tokens``: tokens the alternative saves over the original. ``kept_facts``: of the
    item's fact lines, how many the alternative carries — a bare stub keeps none; a summary may
    keep some. ``name`` is reported on the decision basis and the plan action."""

    saved_tokens: float
    kept_facts: float = 0.0
    name: str = "stub"


@dataclass(frozen=True)
class Policy:
    """What a host accepts. ``None`` switches a numeric check off."""

    min_confidence: float | None = None   # reject confidence below this; a null confidence is rejected too
    max_risk: str = "high"                # highest accepted compression_risk (a missing risk counts as high)
    require_fingerprints: bool = False    # every error fingerprint of the original must survive
    min_saved_ratio: float | None = None  # output must be strictly shorter and save at least this share
    min_tokens_saved: int | None = None   # at least this many tokens saved
    allow_sanitized: bool = True          # False: a host-sanitized input is never accepted
    ev: EVPolicy | None = None            # set: the EV rule replaces the confidence check after the hard vetoes

    def __post_init__(self) -> None:
        if self.max_risk not in _RISK_ORDER:
            raise ValueError("max_risk must be low, medium or high")
        for name in ("min_confidence", "min_saved_ratio"):
            value = getattr(self, name)
            if value is not None:
                value = float(value)
                if not 0.0 <= value <= 1.0:
                    raise ValueError(f"{name} must be within 0..1")
                object.__setattr__(self, name, value)
        if self.min_tokens_saved is not None:
            value = self.min_tokens_saved
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError("min_tokens_saved must be a nonnegative integer")
        if self.ev is not None and not isinstance(self.ev, EVPolicy):
            raise ValueError("ev must be an EVPolicy")


@dataclass(frozen=True)
class Decision:
    accept: bool
    reason: str
    basis: str | None = None


# Hermes plugin 1.9.x ``_acceptable``: not fail-open, risk within the ceiling (default "high"),
# every error fingerprint of the original kept. The ceiling is the plugin's ``max_risk`` setting.
HERMES_POLICY = Policy(max_risk="high", require_fingerprints=True)

# DeepSeek Harness plugin 0.1.x ``shortenPass``: not fail-open, not sanitized, strictly shorter,
# confidence present and at least 0.7 (the ``minConfidence`` setting), at least one token saved.
DSH_POLICY = Policy(
    min_confidence=0.7, max_risk="high", require_fingerprints=False, min_saved_ratio=0.0,
    min_tokens_saved=1, allow_sanitized=False,
)


def surviving_fingerprints(text: str) -> dict[str, str]:
    """Error fingerprints of ``text`` outside lines the engine's trust screen flags.

    A line that reads like an instruction aimed at the model (the engine's own trust-risk
    screen) never counts as a surviving error, so forged text cannot satisfy the check."""
    from ...analysis.fingerprints import error_fingerprints, is_kubectl_status_line
    from ...trust.trust_lines import _TRUST_RISK_RE, _normalise_instruction_text

    if not text:
        return {}
    kept = [ln for ln in text.split("\n") if _TRUST_RISK_RE.search(_normalise_instruction_text(ln)) is None]
    return error_fingerprints("\n".join(kept), status_row_pred=is_kubectl_status_line)


def ev_terms(
    result: Any,
    ev: EVPolicy,
    saved_tokens: float,
    *,
    n_eff: float,
    suffix_tokens: float,
    item_tokens: float,
    cache_broken: bool = False,
    alternative: ForcedAlternative | None = None,
    item_facts: float = 0.0,
) -> tuple[float, float, float] | None:
    """``(p_hat, V, L)`` for ``result`` under ``ev``; ``None`` when no confidence exists to price.

    ``V = saved_tokens * r * (n_eff + 1) - S * (w - r)`` with ``S`` the suffix tokens the write makes the
    provider re-cache (0 on a cache-broken event — the rewrite happens anyway). A profile without an output
    price prices recovery output at the uncached input unit (``o = 1``).

    ``alternative`` prices the event against the forced alternative instead of the original (plan
    2026-11-22, P5): ``V`` becomes the savings *over* the alternative; the alternative's own rewrite
    rides the forced (cache-broken) event so the marginal ``S`` is this arm's alone — ``L`` becomes
    the marginal loss over it: the extract drops ``fact_lines_dropped`` of ``item_facts``; the
    alternative drops all but its ``kept_facts``. Only the excess counts against the accept rule, and
    the extract's better fact retention counts for it (a negative marginal ``L`` rewards
    preservation), so an extract no worse than the stub it replaces is never declined into the stub
    on L grounds."""
    try:
        if ev.calibrator is not None:
            p_hat = ev.calibrator(result)
        else:
            basis = getattr(result, "confidence_basis", None)
            specific = getattr(result, "query_specific", None)
            if basis is not None and specific is not None:
                # S6: the shipped per-stratum calibrator, over the result's own basis/query-style/fact-drop fields.
                from .calibration import p_hat as _calibrated_p_hat
                p_hat = _calibrated_p_hat(
                    basis, specific, getattr(result, "fact_lines_dropped", 0) or 0,
                    getattr(result, "confidence", None), quantile=ev.quantile,
                )
            else:
                p_hat = getattr(result, "confidence", None)
        if p_hat is None:
            return None
        p_hat = float(p_hat)
    except Exception:  # fail-open boundary for a caller-supplied calibrator
        return None
    if not isfinite(p_hat) or not 0.0 <= p_hat <= 1.0:
        return None
    try:
        saved_tokens, n_eff, suffix_tokens, item_tokens = (
            float(value) for value in (saved_tokens, n_eff, suffix_tokens, item_tokens)
        )
    except (TypeError, ValueError, OverflowError):
        return None
    if any(not isfinite(value) or value < 0
           for value in (saved_tokens, n_eff, suffix_tokens, item_tokens)):
        return None
    if getattr(result, "fact_lines_dropped", 0) and p_hat > 0.98:
        p_hat = 0.98
    from .loss import profile as _loss_profile
    from .prices import profile as _price_profile

    price, loss = _price_profile(ev.price_profile), _loss_profile(ev.loss_profile)
    r, w = price.r, price.w
    o = price.o if price.o is not None else 1.0
    S = 0.0 if cache_broken else float(suffix_tokens)
    mult = loss.multiplier(ev.strength)
    L_item = loss.p_needed * (
        loss.p_recovered * (item_tokens * w + loss.recovery_output_tokens * o)
        + (1 - loss.p_recovered) * loss.lambda_base * mult * item_tokens
    )
    if alternative is not None:
        # V is the savings the extract buys over the forced alternative. The alternative's own
        # rewrite rides the forced (cache-broken) event, so the marginal S is this arm's alone —
        # at a broken event S = 0 for both and the whole term cancels anyway.
        V = (saved_tokens - float(alternative.saved_tokens)) * r * (n_eff + 1.0) - S * (w - r)
        dropped_e = float(getattr(result, "fact_lines_dropped", 0) or 0)
        dropped_a = max(0.0, float(item_facts) - float(alternative.kept_facts))
        L = L_item * ((dropped_e - dropped_a) / item_facts) if item_facts > 0 else 0.0
    else:
        V = saved_tokens * r * (n_eff + 1.0) - S * (w - r)
        L = L_item
    if not isfinite(V) or not isfinite(L):
        return None
    return p_hat, V, L


def expected_value(p_hat: float, V: float, L: float) -> float:
    """Expected value of accepting over the baseline (or forced alternative).

    Positive ``V`` is a token-saving gain realized when the extract is good (``p_hat``);
    negative ``V`` is a marginal token or suffix-rewrite cost paid either way. Positive ``L``
    is a fact-loss risk suffered when the extract is wrong (``1 - p_hat``); negative ``L`` is
    a fact-preservation gain over a forced alternative, realized only when the extract is good
    (``p_hat``). Reduces to ``p_hat * V - (1 - p_hat) * L`` whenever ``V >= 0`` and ``L >= 0``."""
    gain = max(V, 0.0) + max(-L, 0.0)
    cost = min(V, 0.0)
    loss = max(L, 0.0)
    return p_hat * gain + cost - (1.0 - p_hat) * loss


def _ev_basis(p_hat: float, V: float, L: float, stratum: str | None,
              alternative: ForcedAlternative | None = None) -> str:
    base = f"p={p_hat:.4g},V={V:.4g},L={L:.4g},stratum={stratum or 'default'}"
    return f"{base},alt={alternative.name}" if alternative is not None else base


def decide(
    result: Any,
    policy: Policy,
    *,
    original: str | None = None,
    fingerprints: Mapping[str, str] | None = None,
    sanitized: bool = False,
    tokens_saved: int | None = None,
    n_eff: float | None = None,
    suffix_tokens: float | None = None,
    item_tokens: float | None = None,
    cache_broken: bool = False,
    stratum: str | None = None,
    alternative: ForcedAlternative | None = None,
    item_facts: float = 0.0,
) -> Decision:
    """Accept or decline ``result`` under ``policy``. Never raises on a well-formed result.

    ``original`` is the text that was compressed: it gives the fingerprints to keep (when
    ``fingerprints`` is not passed) and the character count for ``min_saved_ratio``; without it the
    token counts of the result are used. ``fingerprints`` is ``error_fingerprints(original,
    status_rows=False)`` for a caller that already holds it. ``sanitized`` says the host changed the
    input before the call. ``tokens_saved`` overrides the engine's own count with the host's meter.

    When ``policy.ev`` is set, ``min_confidence`` is ignored and an EV check runs after the hard vetoes:
    ``n_eff``, ``suffix_tokens``, ``item_tokens`` and ``cache_broken`` are the caller's quantities for it
    (all required); ``stratum`` is echoed in the basis. The saved-ratio and tokens-saved checks still
    apply after the EV check. ``alternative`` prices the EV terms against the host's forced action (a
    stub, a header or a host summary) instead of the original — the choice at a forced event, per the
    analysis plan's P5 rule — and is named in the basis as ``alt=``; ``item_facts`` is the item's fact
    count for the marginal-L share."""
    if result is None or (getattr(result, "fail_open", True) and not getattr(result, "screened", False)):
        return Decision(False, "fail_open")
    if sanitized and not policy.allow_sanitized:
        return Decision(False, "sanitized")
    text = getattr(result, "compressed_text", "")
    if not isinstance(text, str):
        return Decision(False, "malformed", "compressed_text not str")
    if getattr(result, "screened", False):
        # A screened result is already inside the trust boundary. Rejecting it
        # for ordinary quality gates would send the host back to the unscreened
        # original; malformed or disallowed-input results still fail above.
        return Decision(True, "screened")
    risk = getattr(result, "compression_risk", None)
    if _RISK_ORDER.get(risk or "", 2) > _RISK_ORDER[policy.max_risk]:
        return Decision(False, "risk", f"risk={risk}>{policy.max_risk}")
    if policy.require_fingerprints:
        wanted = fingerprints if isinstance(fingerprints, Mapping) else (
            _original_fingerprints(original) if isinstance(original, str) else None
        )
        if wanted is None:
            return Decision(False, "lost_fingerprint", "original_missing")
        lost = len(wanted.keys() - surviving_fingerprints(text).keys())
        if lost:
            return Decision(False, "lost_fingerprint", f"lost={lost}/{len(wanted)}")
    if policy.ev is not None:
        if n_eff is None or suffix_tokens is None or item_tokens is None:
            raise ValueError("an EV policy needs n_eff, suffix_tokens and item_tokens")
        try:
            saved = float(tokens_saved if tokens_saved is not None else getattr(result, "tokens_saved", 0) or 0)
        except (TypeError, ValueError, OverflowError):
            return Decision(False, "malformed", "tokens_saved not numeric")
        if not isfinite(saved):
            # nan/inf savings make every EV comparison False, so the
            # negative_ev veto could never fire — decline as malformed.
            return Decision(False, "malformed", "tokens_saved not finite")
        terms = ev_terms(result, policy.ev, saved, n_eff=n_eff, suffix_tokens=suffix_tokens,
                         item_tokens=item_tokens, cache_broken=cache_broken,
                         alternative=alternative, item_facts=item_facts)
        if terms is None:
            return Decision(False, "low_confidence", "confidence=None")
        p_hat, V, L = terms
        if expected_value(p_hat, V, L) <= 0:
            return Decision(False, "negative_ev", _ev_basis(p_hat, V, L, stratum, alternative))
        ev_basis = _ev_basis(p_hat, V, L, stratum, alternative)
    else:
        ev_basis = None
    if policy.min_saved_ratio is not None:
        if isinstance(original, str):
            before, after, unit = len(original), len(text), "chars"
        else:
            try:
                before = int(cast(Any, getattr(result, "original_tokens", None)))
                after, unit = int(cast(Any, getattr(result, "kept_tokens", None))), "tokens"
            except (TypeError, ValueError, OverflowError):
                return Decision(False, "malformed", "token counts not numeric")
        saved = before - after
        if saved <= 0 or saved < policy.min_saved_ratio * before:
            return Decision(False, "no_gain", f"saved={saved}/{before} {unit}")
    if policy.min_confidence is not None and policy.ev is None:
        confidence = getattr(result, "confidence", None)
        if confidence is None:
            return Decision(False, "low_confidence", "confidence=None")
        try:
            confidence = float(confidence)
        except (TypeError, ValueError, OverflowError):
            return Decision(False, "low_confidence", "confidence not numeric")
        if not isfinite(confidence) or not 0.0 <= confidence <= 1.0 or confidence < policy.min_confidence:
            return Decision(False, "low_confidence", f"confidence={confidence:.3f}<{policy.min_confidence}")
    if policy.min_tokens_saved is not None:
        try:
            saved_tokens = int(tokens_saved if tokens_saved is not None else getattr(result, "tokens_saved", 0))
        except (TypeError, ValueError, OverflowError):
            return Decision(False, "not_enough_tokens", "tokens_saved not numeric")
        if saved_tokens < policy.min_tokens_saved:
            return Decision(False, "not_enough_tokens", f"saved={saved_tokens}<{policy.min_tokens_saved}")
    return Decision(True, "ok", ev_basis)


def _original_fingerprints(original: str) -> dict[str, str]:
    from ...analysis.fingerprints import error_fingerprints, is_kubectl_status_line

    return error_fingerprints(original, status_row_pred=is_kubectl_status_line)
