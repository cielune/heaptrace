"""Command line: heaptrace analyze <log> [options]."""
from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from .analysis import analyze
from .export import MAX_EVENTS
from .html import write_html
from .invariants import DEFAULT_ALIGN
from .parser import LogFormatError, parse_file
from .report import DEFAULT_LIMIT, EXIT_ERROR, exit_code, render_report


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"integer expected, got {text!r}") from None
    if value < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1, got {value}")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="heaptrace analyze",
        description="Replays a heaptrace log, detects allocator anomalies "
        "and computes memory usage metrics.",
        epilog="Exit code: 0 no anomaly or leak, 1 anomaly or leak, 2 usage error "
        "or unreadable log.",
    )
    parser.add_argument("log", help="log file produced by 'heaptrace run'")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="stop (exit code 2) at the first malformed line instead of skipping it",
    )
    parser.add_argument(
        "--align",
        type=_positive_int,
        default=DEFAULT_ALIGN,
        metavar="N",
        help=f"expected alignment of returned addresses, in bytes (default: {DEFAULT_ALIGN})",
    )
    parser.add_argument(
        "--html",
        metavar="FILE",
        help="write the visualization page (standalone HTML, usable offline) to FILE",
    )
    parser.add_argument(
        "--limit",
        type=_positive_int,
        default=DEFAULT_LIMIT,
        metavar="N",
        help=f"maximum number of anomalies, leaks and warnings displayed (default: {DEFAULT_LIMIT})",
    )
    parser.add_argument(
        "--max-events",
        type=_positive_int,
        default=MAX_EVENTS,
        metavar="N",
        help=f"maximum number of events displayed by the page; beyond that, the view is "
        f"subsampled with a warning (default: {MAX_EVENTS})",
    )
    return parser


def _error(message: str) -> int:
    print(f"heaptrace: error: {message}", file=sys.stderr)
    return EXIT_ERROR


def main(argv: Optional[List[str]] = None) -> int:
    # argparse exits with code 2 on a usage error, which is what we want.
    args = build_parser().parse_args(argv)

    try:
        parsed = parse_file(args.log, strict=args.strict)
    except LogFormatError as exc:
        return _error(f"{args.log}: {exc}")
    except OSError as exc:
        return _error(f"cannot read '{args.log}': {exc.strerror or exc}")

    for warning in parsed.warnings[: args.limit]:
        print(f"heaptrace: warning: {warning}", file=sys.stderr)
    hidden = len(parsed.warnings) - args.limit
    if hidden > 0:
        print(f"heaptrace: warning: ... and {hidden} more warning(s)", file=sys.stderr)

    analysis = analyze(parsed, align=args.align)
    sys.stdout.write(render_report(analysis, args.log, args.limit))

    code = exit_code(analysis)
    if args.html:
        try:
            write_html(args.html, analysis, args.log, args.max_events)
        except OSError as exc:
            return _error(f"cannot write '{args.html}': {exc.strerror or exc}")
        print(f"heaptrace: visualization page written to {args.html}", file=sys.stderr)
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
