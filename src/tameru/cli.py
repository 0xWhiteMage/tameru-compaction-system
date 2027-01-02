"""Command-line parsing for the local extractive compressor."""

from __future__ import annotations

import argparse
import os
from collections.abc import Iterable
from pathlib import Path


def _pos_int(value: str) -> int:
    """Positive int for argparse — out-of-range flags get an ``error:``
    line, not a traceback from ``IndustrialLimits.__post_init__``."""
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from None
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def _nonneg_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from None
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return parsed


def _budget_ratio(value: str) -> float:
    """Engine domain: (0, 1]."""
    try:
        parsed = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}") from None
    if not 0 < parsed <= 1:
        raise argparse.ArgumentTypeError("must be in (0, 1]")
    return parsed


def _min_savings_ratio(value: str) -> float:
    """Engine domain: [0, 1)."""
    try:
        parsed = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}") from None
    if not 0 <= parsed < 1:
        raise argparse.ArgumentTypeError("must be in [0, 1)")
    return parsed


def _parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Local query-aware extractive compressor")
    p.add_argument("context_file", help="Path to context text (or - for stdin)")
    p.add_argument("query")
    p.add_argument(
        "--mode",
        default="adaptive",
        choices=["adaptive", "fixed", "compiler", "precision"],
    )
    p.add_argument("--budget-ratio", type=_budget_ratio, default=None)
    p.add_argument("--max-input-chars", type=_pos_int)
    p.add_argument("--max-lines", type=_pos_int)
    p.add_argument("--max-records", type=_pos_int)
    p.add_argument("--max-record-chars", type=_pos_int)
    p.add_argument("--max-fields", type=_pos_int)
    p.add_argument("--max-profile-chars", type=_pos_int)
    p.add_argument("--max-bidi-controls", type=_pos_int)
    p.add_argument("--max-bidi-overrides", type=_pos_int)
    p.add_argument("--max-query-chars", type=_pos_int)
    p.add_argument("--max-blocks", type=_pos_int)
    p.add_argument("--max-receipt-ids", type=_pos_int)
    p.add_argument("--ccr", action="store_true", default=None,
                   help="Enable CCR reversible store (on by default)")
    p.add_argument("--no-ccr", dest="ccr", action="store_false",
                   help="Disable CCR (reversibility off)")
    p.add_argument("--cache-prefix", action="store_true")
    p.add_argument("--citations", action="store_true", default=None,
                   help="Emit ARC-style citations for dropped blocks (on by default)")
    p.add_argument("--no-citations", dest="citations", action="store_false",
                   help="Disable citations")
    p.add_argument("--decision-cache", default=None,
                   help="JSON file path for freeze-on-first-sight decision cache")
    p.add_argument("--strategy", default="extract", choices=["clear", "extract", "summarise", "auto"],
                   help="Compression strategy: clear (drop tool payloads), extract (default, query-aware), summarise (falls back to extract), auto (extract first, escalate to summarise only if extraction fails open)")
    p.add_argument("--pin-recent", type=_nonneg_int, default=0,
                   help="Unconditionally keep the first block and the newest N blocks")
    p.add_argument("--min-savings-ratio", type=_min_savings_ratio, default=0.10,
                   help="Fail open when achieved savings fall below this ratio (0 disables)")
    p.add_argument("--degraded-view", action="store_true",
                   help="On input size-limit breach, score a bounded head+tail view per block instead of failing open")
    p.add_argument("--derive-query", action="store_true",
                   help="On empty/generic query, infer a conservative objective from the document's recurring rare terms instead of failing open")
    p.add_argument("--stats", action="store_true")
    args = p.parse_args(list(argv) if argv is not None else None)
    if args.context_file != "-":
        path = Path(args.context_file)
        # ``is_file()`` is S_ISREG-only: it rejects the readable streams a
        # shell hands over — process substitution (/dev/fd/N), named
        # pipes, char devices. A directory still errors on read, so keep
        # the explicit guard.
        if path.is_dir() or not os.access(path, os.R_OK):
            p.error(f"argument context_file: cannot read '{args.context_file}'")
    if args.decision_cache and Path(args.decision_cache).is_dir():
        p.error(
            f"argument --decision-cache: '{args.decision_cache}' is a "
            "directory; pass a JSON file path"
        )

    from .foundation.limits import IndustrialLimits

    values = vars(args)
    for name, default in IndustrialLimits().to_dict().items():
        if name in values and values[name] is None:
            values[name] = default
    return args


def _cli_read(stream) -> str:
    """Read a text ``stream`` to completion. Text mode keeps the
    stream's configured encoding (``PYTHONIOENCODING`` on stdin) and
    its newline conversion, so a CRLF file is measured the way the
    preflight measures it. The ``max_input_chars`` limit is the
    engine's call — it may pass oversized input through degraded — so
    the read never truncates it first."""
    return stream.read()


def _run_cli(args) -> int:
    import json
    import sys as _sys

    # the pipeline is imported lazily so argument-parse failures exit before
    # the engine loads (test_cli_exits_before_loading_engine_or_limits).
    from .core.legacy_ccr import _write_private_atomic
    from .core.pipeline import compress_context
    from .foundation.limits import IndustrialLimits
    # Redirected stdout is a byte stream a UTF-8 consumer reads: force UTF-8
    # there so a legacy-codepage pipe (PYTHONIOENCODING) cannot leak bytes a
    # UTF-8 reader cannot decode — the extract's own ``[…]`` omission
    # markers are cp1252-representable, so honoring a caller-chosen codepage
    # would emit invalid UTF-8 on ordinary output. An interactive terminal
    # keeps its own code page — forcing UTF-8 would garble text it could
    # display — and ``_cli_stdout_safe`` below escapes only what the
    # terminal cannot encode.
    try:
        if not _sys.stdout.isatty():
            _sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    except (AttributeError, OSError, ValueError):
        pass
    if args.context_file == "-":
        try:
            ctx = _cli_read(_sys.stdin)
        except (OSError, UnicodeError) as exc:
            print(f"tameru-compress: error: cannot read stdin: {exc}",
                  file=_sys.stderr)
            return 2
    else:
        try:
            with open(args.context_file, "r", encoding="utf-8-sig") as fh:
                ctx = _cli_read(fh)
        except (OSError, UnicodeError) as exc:
            print(f"tameru-compress: error: cannot read "
                  f"'{args.context_file}': {exc}", file=_sys.stderr)
            return 2
    # Resolve ccr/citations defaults (None = use library default True)
    ccr_val = True if args.ccr is None else args.ccr
    citations_val = True if args.citations is None else args.citations
    limits = IndustrialLimits(
        max_input_chars=args.max_input_chars,
        max_lines=args.max_lines,
        max_records=args.max_records,
        max_record_chars=args.max_record_chars,
        max_fields=args.max_fields,
        max_profile_chars=args.max_profile_chars,
        max_bidi_controls=args.max_bidi_controls,
        max_bidi_overrides=args.max_bidi_overrides,
        max_query_chars=args.max_query_chars,
        max_blocks=args.max_blocks,
        max_receipt_ids=args.max_receipt_ids,
    )
    # Load decision cache if provided. A symlinked path is refused
    # outright — the cache is never read through or replaced over a
    # link pointing somewhere else. Reads are capped at 16 MiB so a
    # giant file cannot OOM the CLI; oversized or unreadable input
    # degrades to an empty cache.
    decision_cache = None
    dc_path = Path(args.decision_cache) if args.decision_cache else None
    if dc_path is not None and dc_path.is_dir():
        print(
            f"tameru-compress: error: cannot use decision cache "
            f"'{args.decision_cache}': path is a directory; pass a JSON file path",
            file=_sys.stderr,
        )
        return 2
    dc_refused = dc_path is not None and dc_path.is_symlink()
    max_dcache = 16 * 1024 * 1024
    if dc_path is not None:
        if dc_refused:
            print(f"tameru-compress: warning: ignoring symlinked decision "
                  f"cache '{args.decision_cache}'", file=_sys.stderr)
            decision_cache = {}
        elif dc_path.is_file():
            try:
                if dc_path.lstat().st_size > max_dcache:
                    decision_cache = {}
                else:
                    with dc_path.open("rb") as fh:
                        raw = fh.read(max_dcache + 1)
                    decision_cache = (
                        {} if len(raw) > max_dcache
                        else json.loads(raw.decode("utf-8-sig")))
            except (OSError, ValueError, RecursionError):
                decision_cache = {}
            if not isinstance(decision_cache, dict):
                decision_cache = {}
        else:
            decision_cache = {}
    out = compress_context(
        ctx,
        args.query,
        mode=args.mode,
        budget_ratio=args.budget_ratio,
        ccr=ccr_val,
        cache_prefix=args.cache_prefix,
        citations=citations_val,
        decision_cache=decision_cache,
        strategy=args.strategy,
        pin_recent=args.pin_recent,
        min_savings_ratio=args.min_savings_ratio,
        degraded_view=args.degraded_view,
        derive_query=args.derive_query,
        limits=limits,
    )
    # Persist decision cache before printing output so a cache write error
    # never leaves compressed output on stdout before exiting non-zero.
    if dc_path is not None and decision_cache is not None and not dc_refused:
        try:
            _write_private_atomic(
                dc_path,
                json.dumps(decision_cache, ensure_ascii=True),
            )
        except OSError as exc:
            print(f"tameru-compress: error: cannot write decision cache "
                  f"'{args.decision_cache}': {exc}", file=_sys.stderr)
            return 2
    if args.stats:
        stats = out.to_dict()
        stats.pop("compressed_text", None)
        print(json.dumps(stats, indent=2))
        print("---")

    def _cli_stdout_safe(text: str) -> str:
        """``text`` made safe for a legacy-codepage stdout.

        Plain-text lines keep the characters the configured encoding can
        represent — escaping them would hand callers literal ``\\u00e9``
        noise — and only unencodable characters become JSON ``\\uXXXX``
        escapes (surrogate pairs for astral code points). A line that is
        itself structured JSON keeps the all-ASCII ``\\uXXXX`` treatment for
        every non-ASCII character: ``\\uXXXX`` inside JSON string values
        round-trips through any transport encoding, while a raw codepage byte
        would break UTF-8-assuming JSON consumers."""
        import json as _json
        import sys as _sys

        encoding = getattr(_sys.stdout, "encoding", None) or "utf-8"
        try:
            text.encode(encoding)
            return text
        except UnicodeEncodeError:
            pass

        def _escape(s: str, *, keep_representable: bool) -> str:
            parts: list = []
            for ch in s:
                cp = ord(ch)
                if cp < 0x80:
                    parts.append(ch)
                    continue
                if keep_representable:
                    try:
                        ch.encode(encoding)
                    except UnicodeEncodeError:
                        pass
                    else:
                        parts.append(ch)
                        continue
                if cp > 0xFFFF:
                    cp -= 0x10000
                    parts.append(
                        "\\u%04x\\u%04x" % (0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF))
                    )
                else:
                    parts.append("\\u%04x" % cp)
            return "".join(parts)

        # A complete JSON document — pretty-printed or single-line, object,
        # array or string root — keeps the all-ASCII ``\uXXXX`` treatment
        # for every non-ASCII character: valid JSON holds non-ASCII only
        # inside string literals, where the escape round-trips through any
        # transport encoding, while a raw codepage byte would break
        # UTF-8-assuming JSON consumers.
        if text.lstrip()[:1] in "{[\"":
            try:
                _json.loads(text)
            except (ValueError, RecursionError):
                pass
            else:
                return _escape(text, keep_representable=False)

        def _is_json_line(s: str) -> bool:
            s = s.strip()
            if not s or s[0] not in "{[\"":
                return False
            try:
                _json.loads(s)
            except (ValueError, RecursionError):
                return False
            return True

        # JSON records in mixed output are single-line; split only on real
        # line feeds — ``splitlines`` also breaks on U+2028/U+2029 and
        # other boundaries that can sit inside a JSON string.
        lines = text.split("\n")
        return "".join(
            _escape(part, keep_representable=not _is_json_line(part))
            + ("\n" if i < len(lines) - 1 else "")
            for i, part in enumerate(lines)
        )

    try:
        print(out.compressed_text)
    except UnicodeEncodeError:
        # stdout's encoding cannot represent the result (a legacy
        # codepage host): re-emit with JSON-aware ``\uXXXX`` escapes for
        # the unencodable characters instead of crashing with no output.
        print(_cli_stdout_safe(out.compressed_text))
    return 0


def main(argv: Iterable[str] | None = None) -> int:
    args = _parse_args(argv)
    return _run_cli(args)
