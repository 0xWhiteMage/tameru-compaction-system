"""Fit a session's tool results to its window: try a method, check it, try the next one, and learn from regret.

Deterministic, no model calls. The host lists its request in order (token counts for everything it owns, a
``ToolResult`` for each result) and gets back what to show instead; it stays the only one that changes the chat.

Three checks decide whether a method did its job:

* per result: an extract or brief must be smaller and keep every distinct error, or the next method is tried;
* per pass: the request must reach its target, or older results step down to a shorter form, and the whole change must
  free enough to be worth rewriting the prompt cache, or nothing changes;
* afterwards: a model that asks again for something shortened was served badly, so that tool is cut less from then on.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Literal, Sequence, Union

from ..context_planner.v1.decide import HERMES_POLICY, decide, surviving_fingerprints
from ..core.pipeline import brief_context, compress_context, error_fingerprints
from ..core.tokenizer import EstimateV2Tokenizer, TokenizerPort

Level = Literal["extract", "brief", "pointer"]
LEVELS: tuple[Level, ...] = ("extract", "brief", "pointer")   # least loss first


@dataclass(frozen=True)
class FitPolicy:
    """Shares are of the window. Chosen once on the Hermes plugin's six development replay shapes, then frozen."""

    activation: float = 0.30     # leave everything alone below this
    target: float = 0.12         # a pass aims here, so passes (and cache rewrites) stay few
    retain: float = 0.06         # ...but never below what cannot be cut plus this much for the newest shortened results
    urgent: float = 0.80         # above this, fitting matters more than the cache or earlier regret
    regrowth: float = 0.20       # growth since the last pass before another is considered
    payback: float = 0.35        # tokens freed per token rewritten; four computed rules did not beat this share
    quiet: int = 1               # answers a result stays whole for after the one that read it
    min_chars: int = 1000
    brief_share: float = 0.10    # of one result, between 1,200 and 6,000 characters
    min_saving: float = 0.10     # of one result
    calm: int = 12               # answers without regret that forgive one strike
    density_weighted: bool = False  # opt-in: shed repetitive results first and scale per-result budgets by density
    telegraphic_headers: bool = False  # opt-in: compact [tameru:level what NL Mc recall/restore ref] headers (~43-45% fewer tokens)
    admit_ratio: float | None = None    # opt-in (0, 1): compress incoming results once at admission before appending
    admit_max_chars: int | None = None  # opt-in: brief incoming results still longer than this cap at admission

    def __post_init__(self) -> None:
        if not 0.0 < self.target < self.activation < self.urgent <= 1.0:
            raise ValueError("need 0 < target < activation < urgent <= 1")
        if self.quiet < 1 or self.calm < 1 or self.min_chars < 1:
            raise ValueError("quiet, calm and min_chars must be positive")
        if not (0.0 <= self.payback and 0.0 <= self.regrowth <= 1.0 and 0.0 <= self.min_saving < 1.0):
            raise ValueError("payback, regrowth and min_saving are out of range")
        if self.admit_ratio is not None and (
            isinstance(self.admit_ratio, bool) or not (0.0 < self.admit_ratio < 1.0)
        ):
            raise ValueError("admit_ratio must be in (0, 1)")
        if self.admit_max_chars is not None and (
            isinstance(self.admit_max_chars, bool)
            or not isinstance(self.admit_max_chars, int)
            or self.admit_max_chars < 1
        ):
            raise ValueError("admit_max_chars must be a positive int")


@dataclass(frozen=True)
class ToolResult:
    key: str                     # unique in the session (the call id)
    text: str                    # the exact original
    ref: str                     # where the host can get the original back
    tool: str = ""
    label: str = ""              # one line for the model: "read_file src/app.py"
    call: str = ""               # identity of tool plus arguments; equal means the same thing was asked again
    query: str = ""              # what the user wants
    age: int = 0                 # model answers since this arrived; 0 = not read yet


@dataclass(frozen=True)
class Shown:
    level: Level
    text: str
    tokens: int
    superseded: bool = False


@dataclass(frozen=True)
class Fit:
    """``changes`` is what differs from the last pass; ``FitSession.shown`` is the whole current view."""

    reason: str                  # room | waiting | fitted | short_of_target | not_worth_it | nothing_to_shorten
    before: int
    after: int
    target: int
    changes: dict[str, Shown] = field(default_factory=dict)
    refused: dict[str, int] = field(default_factory=dict)      # "level:why" -> how often, over the session


Part = Union[int, ToolResult]
RECOVER = "use context.recall with a question or context.restore ref_id={ref}"     # how this host gets text back
_DEFAULT_FIT_TOKENIZER = EstimateV2Tokenizer()
_OUTLINE_RE = re.compile(
    r"^\s*(?:\d+[|\t:]\s*)?(#{1,4} \S.*|(?:async )?def \w+|class \w+|(?:pub )?(?:fn|struct|enum|impl|trait) \w+"
    r"|(?:export )?(?:default )?(?:function|interface|const) \w+|\[[\w.\" -]+\]\s*$)")
_NUM_MASK_RE = re.compile(r"\d+")
_DENSITY_LINE_CAP = 2000
_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
    r"|\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b"
)
_DURATION_RE = re.compile(r"\b\d+(?:\.\d+)?(?:ms|us|ns|s)\b")
_LINE_PREFIX_RE = re.compile(r"^\s*\d+[|\t:]\s*")
_REGRET_LINE_CAP = 2000
_REGRET_MIN_LINES = 3
_REGRET_MIN_CHARS = 120
_REGRET_JACCARD = 0.75
_REGRET_CONTAINMENT = 0.80


def _normalize_regret_line(line: str) -> str:
    stripped = _LINE_PREFIX_RE.sub("", line)
    stripped = _TIMESTAMP_RE.sub("<ts>", stripped)
    stripped = _DURATION_RE.sub("<dur>", stripped)
    return " ".join(stripped.split())


def _extract_regret_lines(text: str) -> tuple[frozenset[str], int]:
    lines: set[str] = set()
    chars = 0
    count = 0
    for raw in text.splitlines():
        norm = _normalize_regret_line(raw)
        if norm:
            lines.add(norm)
            chars += len(norm)
            count += 1
            if count >= _REGRET_LINE_CAP:
                break
    return frozenset(lines), chars


def _ref_mentioned(ref: str, text: str) -> bool:
    if len(ref) < 4 or not text or ref not in text:
        return False
    return re.search(rf"(?<![A-Za-z0-9_-]){re.escape(ref)}(?![A-Za-z0-9_-])", text) is not None


def result_density(text: str, *, error_count: int = 0) -> float:
    """Bounded deterministic information-density estimate in ``[0.05, 1.0]``.

    Uses digit-masked line template uniqueness (so repetitive logs with
    incrementing counters do not tie with structurally diverse output) plus a
    bounded boost for distinct errors.
    """
    non_empty: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            non_empty.append(stripped)
            if len(non_empty) >= _DENSITY_LINE_CAP:
                break
    if not non_empty:
        return 0.05
    n = len(non_empty)
    template_ratio = len({_NUM_MASK_RE.sub("#", ln) for ln in non_empty}) / n
    error_boost = min(0.35, 0.12 * max(0, error_count))
    return min(1.0, max(0.05, template_ratio + error_boost))


def _clip(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _outline(text: str, limit: int = 400) -> str:
    """Headings and definitions, so the model can tell what a removed result held and ask for it by name."""
    names: dict[str, None] = {}
    for line in text.splitlines():
        match = _OUTLINE_RE.match(line[:200])
        if match:
            names[_clip(match.group(1), 60)] = None
    out = ""
    for name in names:
        if len(out) + len(name) + 2 > limit:
            return out + ", …"
        out += (", " if out else "") + name
    return out


class FitSession:
    """One session's view and what it has learnt. Holds text only for results still in the request."""

    def __init__(self, policy: FitPolicy = FitPolicy(), *, tokenizer: TokenizerPort = _DEFAULT_FIT_TOKENIZER,
                 recover: str = RECOVER) -> None:
        self.policy = policy
        self._tokenizer = tokenizer
        self._recover = recover
        self.shown: dict[str, Shown] = {}
        self.refused: dict[str, int] = {}
        self._tried: dict[tuple[str, Level], Shown | None] = {}
        self._sizes: dict[str, int] = {}
        self._seen: set[str] = set()
        self._strikes: dict[str, int] = {}
        self._densities: dict[str, float] = {}
        self._regret_lines: dict[str, tuple[frozenset[str], int]] = {}
        self._calm = 0
        self._settled: int | None = None
        self._activation = policy.activation
        self._scale = 1.0

    # -- what happened since ------------------------------------------------------------------------------------

    def note_read_back(self, tool: str) -> None:
        """The model asked for something this session had shortened."""
        self._strikes[tool] = min(len(LEVELS), self._strikes.get(tool, 0) + 1)
        self._calm = 0

    def note_host_compaction(self) -> None:
        """The host had to summarise anyway: start earlier next time, within bounds."""
        self._activation = max(self.policy.target + 0.05, self._activation * 0.9)
        self._settled = None

    def note_usage(self, estimated: int, actual: int) -> None:
        """The provider's count for a request this session estimated; later estimates are scaled by it."""
        if estimated > 0 and actual > 0:
            self._scale = min(4.0, max(0.5, actual / estimated))

    def forget(self, key: str) -> None:
        """Drop all cached per-key state so a replaced or closed result cannot serve stale views."""
        had_state = (
            self.shown.pop(key, None) is not None
            or key in self._seen
            or key in self._sizes
        )
        self._tried = {at: made for at, made in self._tried.items() if at[0] != key}
        self._sizes.pop(key, None)
        self._seen.discard(key)
        self._densities.pop(key, None)
        self._regret_lines.pop(key, None)
        if had_state:
            self._settled = None

    def admit(self, row: ToolResult) -> Shown | None:
        """Opt-in admission-time reduction: shrink a new result once before appending.

        Avoids rewriting an already-cached prefix while keeping the original
        ``row.text`` authoritative if later overflow triggers :meth:`fit`.
        Returns ``None`` when disabled, below ``min_chars``, fail-open, or when
        the reduction fails to preserve errors or clear ``min_saving``.
        """
        if self.policy.admit_ratio is None and self.policy.admit_max_chars is None:
            return None
        if row.key in self.shown:
            return self.shown[row.key]
        if len(row.text) < self.policy.min_chars:
            return None
        orig_tokens = self._sizes.get(row.key)
        if orig_tokens is None:
            orig_tokens = self._count(row.text)
        errors = error_fingerprints(row.text, status_rows=False)
        body: str | None = None
        level: Level = "extract"
        if self.policy.admit_ratio is not None:
            res = compress_context(
                row.text,
                row.query,
                mode="fixed",
                budget_ratio=self.policy.admit_ratio,
                ccr=False,
                citations=False,
                anchor_errors=True,
            )
            if not res.fail_open and errors.keys() <= surviving_fingerprints(res.compressed_text).keys():
                body = res.compressed_text
        if self.policy.admit_max_chars is not None:
            cur_len = len(body) if body is not None else len(row.text)
            if cur_len > self.policy.admit_max_chars:
                brief = brief_context(row.text, budget_chars=self.policy.admit_max_chars, query=row.query)
                if (
                    len(brief) < cur_len
                    and errors.keys() <= surviving_fingerprints(brief).keys()
                ):
                    body = brief
                    level = "brief"
        if body is None:
            return None
        text = self._head(row, level) + body
        made = Shown(level, text, self._count(text))
        if made.tokens > orig_tokens * (1 - self.policy.min_saving):
            return None
        self._sizes[row.key] = orig_tokens
        self.shown[row.key] = made
        self._tried[(row.key, level)] = made
        return made

    # -- the pass -----------------------------------------------------------------------------------------------

    def fit(self, parts: Sequence[Part], window: int, *, cold: bool = False) -> Fit:
        """``cold``: the provider's cache is known to be gone, so a rewrite costs nothing extra."""
        if isinstance(window, bool) or not isinstance(window, int) or window <= 0:
            raise ValueError("window must be a positive int")
        rows = [part for part in parts if isinstance(part, ToolResult)]
        if len({row.key for row in rows}) != len(rows):
            raise ValueError("tool result keys must be unique")
        self._learn(rows)
        capacity = window / self._scale
        before = self._total(parts, self.shown)
        fixed = sum(part if isinstance(part, int) else 0 if self._open(part, 0) else self._row_tokens(part, self.shown)
                    for part in parts)
        target = int(min(capacity, max(capacity * self.policy.target, fixed + capacity * self.policy.retain)))
        urgent = before >= capacity * self.policy.urgent
        if before < capacity * self._activation:
            return self._result("room", before, before, target)
        if self._settled is not None and not urgent and before - self._settled < capacity * self.policy.regrowth:
            return self._result("waiting", before, before, target)

        view, after = dict(self.shown), before
        newest = {row.call: row.key for row in rows if row.call}
        open_rows = [row for row in rows if self._open(row, 0 if urgent else self.policy.quiet)]
        if self.policy.density_weighted:
            open_rows.sort(key=lambda row: (self._strikes.get(row.tool, 0), self._density(row)))
        else:
            open_rows.sort(key=lambda row: self._strikes.get(row.tool, 0))     # stable: oldest first within a strike count
        passes: list[tuple[Level, bool]] = [(level, False) for level in LEVELS]
        if urgent:
            passes.append(("pointer", True))
        worth = False
        for level, ignore_strikes in passes:
            for row in open_rows:
                if after <= target:
                    worth = after < before and (cold or urgent or before - after >= self.policy.payback * self._rewritten(parts, view))
                    if worth:
                        break
                replaced = bool(row.call) and newest[row.call] != row.key
                if not replaced and row.key in view and LEVELS.index(level) <= LEVELS.index(view[row.key].level):
                    continue
                if not replaced and not ignore_strikes and LEVELS.index(level) >= len(LEVELS) - self._strikes.get(row.tool, 0):
                    continue
                made = self._show(row, "pointer" if replaced else level)
                now = self._row_tokens(row, view)
                if made is not None and made.tokens < now:
                    view[row.key] = replace(made, superseded=replaced)
                    after -= now - made.tokens
            worth = after < before and (cold or urgent or before - after >= self.policy.payback * self._rewritten(parts, view))
            if after <= target and worth:
                break
        if not worth:
            if open_rows:
                self._settled = before
            return self._result("not_worth_it" if after < before else "nothing_to_shorten", before, before, target)
        changes = {key: made for key, made in view.items() if self.shown.get(key) != made}
        self.shown, self._settled = view, after
        return self._result("fitted" if after <= target else "short_of_target", before, after, target, changes)

    # -- helpers -----------------------------------------------------------------------------------------------

    def _result(self, reason: str, before: int, after: int, target: int, changes: dict[str, Shown] | None = None) -> Fit:
        return Fit(reason, before, after, target, changes or {}, dict(self.refused))

    def _learn(self, rows: Sequence[ToolResult]) -> None:
        present = {row.key for row in rows}
        # Only a read-back of shortened content is regret; a re-run that says something new (tests after a fix) is progress.
        # Compare against rows seen in prior fit() calls so pre-populated admit() entries still register regret.
        known = [row for row in rows
                 if row.key in self._seen and row.key in self.shown and not self.shown[row.key].superseded]
        incoming = [row for row in rows if row.key not in self._seen]
        asked_again: set[str] = set()
        if known and incoming:
            for new in incoming:
                for prior in known:
                    if self._is_read_back(prior, new):
                        tool = prior.tool or new.tool
                        if tool:
                            asked_again.add(tool)
        for tool in sorted(asked_again):
            self.note_read_back(tool)
        if not asked_again:
            self._calm += 1
            if self._calm >= self.policy.calm:
                self._calm = 0
                self._strikes = {tool: n - 1 for tool, n in self._strikes.items() if n > 1}
        self.shown = {key: made for key, made in self.shown.items() if key in present}
        self._tried = {at: made for at, made in self._tried.items() if at[0] in present}
        self._sizes = {row.key: self._sizes[row.key] if row.key in self._sizes else self._count(row.text) for row in rows}
        self._seen = present
        self._densities = {key: val for key, val in self._densities.items() if key in present}
        self._regret_lines = {key: val for key, val in self._regret_lines.items() if key in present}

    def _norm_lines(self, row: ToolResult) -> tuple[frozenset[str], int]:
        cached = self._regret_lines.get(row.key)
        if cached is None:
            cached = _extract_regret_lines(row.text)
            self._regret_lines[row.key] = cached
        return cached

    def _is_read_back(self, prior: ToolResult, new: ToolResult) -> bool:
        if prior.call and new.call == prior.call and new.text == prior.text:
            return True
        if _ref_mentioned(prior.ref, new.call) or _ref_mentioned(prior.ref, new.label):
            return True
        new_lines, new_chars = self._norm_lines(new)
        if new_chars < _REGRET_MIN_CHARS:
            return False
        prior_lines, _ = self._norm_lines(prior)
        if not prior_lines:
            return False
        if len(new_lines) < _REGRET_MIN_LINES:
            new_norm = _normalize_regret_line(new.text)
            if new_norm and new_norm in _normalize_regret_line(prior.text):
                shown = self.shown.get(prior.key)
                if shown is None or new_norm not in _normalize_regret_line(shown.text):
                    return True
            return False
        overlap = len(prior_lines & new_lines)
        if overlap == 0:
            return False
        union = len(prior_lines | new_lines)
        if overlap / union >= _REGRET_JACCARD:
            return True
        if overlap / len(new_lines) >= _REGRET_CONTAINMENT:
            shown = self.shown.get(prior.key)
            if shown is None:
                return True
            shown_lines, _ = _extract_regret_lines(shown.text)
            if (prior_lines & new_lines) - shown_lines:
                return True
        return False

    def _open(self, row: ToolResult, quiet: int) -> bool:
        return row.age > quiet and len(row.text) >= self.policy.min_chars

    def _count(self, text: str) -> int:
        return self._tokenizer.count(text).value

    def _density(self, row: ToolResult) -> float:
        if row.key not in self._densities:
            errs = error_fingerprints(row.text, status_rows=False)
            self._densities[row.key] = result_density(row.text, error_count=len(errs))
        return self._densities[row.key]

    def _row_tokens(self, row: ToolResult, view: dict[str, Shown]) -> int:
        made = view.get(row.key)
        return made.tokens if made is not None else self._sizes[row.key]

    def _total(self, parts: Sequence[Part], view: dict[str, Shown]) -> int:
        return sum(part if isinstance(part, int) else self._row_tokens(part, view) for part in parts)

    def _rewritten(self, parts: Sequence[Part], view: dict[str, Shown]) -> int:
        """Tokens a cache would have served but for this change: from the first changed result to the last read one."""
        total, changed = 0, False
        last_read = max((i for i, part in enumerate(parts) if isinstance(part, ToolResult) and part.age > 0), default=-1)
        for part in parts[: last_read + 1]:
            changed = changed or (isinstance(part, ToolResult) and view.get(part.key) != self.shown.get(part.key))
            if changed:
                total += part if isinstance(part, int) else self._row_tokens(part, view)
        return total

    def _show(self, row: ToolResult, level: Level) -> Shown | None:
        at = (row.key, level)
        if at not in self._tried:
            text, why = self._make(row, level)
            made = None
            if text is not None:
                made = Shown(level, text, self._count(text))
                if made.tokens > self._sizes[row.key] * (1 - self.policy.min_saving):
                    made, why = None, "no_gain"
            if made is None:
                self.refused[f"{level}:{why}"] = self.refused.get(f"{level}:{why}", 0) + 1
            self._tried[at] = made
        return self._tried[at]

    def _make(self, row: ToolResult, level: Level) -> tuple[str | None, str]:
        errors = error_fingerprints(row.text, status_rows=False)
        if level == "extract":
            # Keep extract adaptive even under density_weighted: inflating
            # fixed ratios for dense rows leaves them oversized after pass 1
            # and escalates them into brief/pointer ahead of repetitive rows.
            result = compress_context(row.text, row.query, ccr=False, citations=False, anchor_errors=True)
            verdict = decide(result, HERMES_POLICY, fingerprints=errors)
            return (self._head(row, level) + result.compressed_text, "") if verdict.accept else (None, verdict.reason)
        if level == "brief":
            if self.policy.density_weighted:
                density = self._density(row)
                share = self.policy.brief_share * (0.5 + density)
                budget = min(6000, max(600, int(len(row.text) * share)))
            else:
                budget = min(6000, max(1200, int(len(row.text) * self.policy.brief_share)))
            for size in (budget, budget * 3 // 2, budget * 9 // 4):
                body = brief_context(row.text, budget_chars=size, query=row.query)
                if errors.keys() <= surviving_fingerprints(body).keys():
                    return self._head(row, level) + body, ""
            return None, "lost_fingerprint"
        shown: list[str] = []
        for line in errors.values():
            if shown and sum(map(len, shown)) > 1500:
                break
            shown.append(_clip(line, 200))
        rest = len(errors) - len(shown)
        outline = _outline(row.text)
        last = next((line for line in reversed(row.text.splitlines()) if line.strip()), "")
        lines = [f"Contained: {outline}"] if outline else []
        lines += [f"Errors in it ({len(errors)}):", *shown] if shown else []
        lines += [f"Last line: {_clip(last, 200)}"]      # where commands and test runs put their result
        lines += [f"… and {rest} more distinct errors"] if rest > 0 else []
        return self._head(row, level) + "\n".join(lines), ""

    def _head(self, row: ToolResult, level: Level) -> str:
        what = _clip(row.label or row.tool or "tool result", 160)
        lines = row.text.count("\n") + 1
        if self.policy.telegraphic_headers:
            hint = f"recall/restore {row.ref}" if self._recover == RECOVER else self._recover.format(ref=row.ref)
            return f"[tameru:{level} {what} {lines}L {len(row.text)}c {hint}]\n"
        kept = "not shown" if level == "pointer" else "shortened"
        return (f"[tameru:{level} {what}: {lines} lines, {len(row.text)} characters, {kept}. Before relying on what is "
                f"missing, {self._recover.format(ref=row.ref)}]\n")
