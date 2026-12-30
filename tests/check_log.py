#!/usr/bin/env python3
"""Consistency check of a heaptrace log (tracer tests, day 1).

This is NOT the analyzer: it only checks that the log is complete and
well-formed. The Python analyzer (day 2) does the real work.

Usage:
    check_log.py LOG --expect M=2 C=1 R=1 F=3 [--live N] [--bad-frees N]
    check_log.py LOG --lenient            (format and seq only)

Checks:
  - the first line is the header "# heaptrace v1 pid=<n>";
  - every line follows the format of the design document, including the
    last one (terminated by a newline);
  - the seq values are 1, 2, 3, ... with no gap;
  - the number of lines of each type equals --expect (types not listed: 0);
  - the number of blocks still live at the end equals --live (default 0);
  - the number of frees on a non-live address (excluding NULL) equals --bad-frees
    (default 0).
"""
import argparse
import re
import sys

HEX = r"0x[0-9a-f]+"
PATTERNS = {
    "M": re.compile(rf"^M (\d+) (\d+) ({HEX})$"),
    "C": re.compile(rf"^C (\d+) (\d+) (\d+) ({HEX})$"),
    "R": re.compile(rf"^R (\d+) ({HEX}) (\d+) ({HEX})$"),
    "F": re.compile(rf"^F (\d+) ({HEX})$"),
}
HEADER = re.compile(r"^# heaptrace v1 pid=\d+$")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--expect", nargs="*", default=[], metavar="T=N")
    ap.add_argument("--live", type=int, default=0)
    ap.add_argument("--bad-frees", type=int, default=0)
    ap.add_argument("--baseline-m", type=int, default=0,
                    help="allocations made by the process itself (see tests/programs/noop.c), "
                         "added to the expected M")
    ap.add_argument("--baseline-live", type=int, default=0,
                    help="blocks from this baseline still live at the end, added to --live")
    ap.add_argument("--lenient", action="store_true",
                    help="only checks the format and the seq values (not the counts)")
    args = ap.parse_args()

    expected = {"M": 0, "C": 0, "R": 0, "F": 0}
    for item in args.expect:
        kind, _, n = item.partition("=")
        expected[kind] = int(n)
    expected["M"] += args.baseline_m
    args.live += args.baseline_live

    with open(args.log, "rb") as f:
        raw = f.read()
    errors = []
    if raw and not raw.endswith(b"\n"):
        errors.append("the last line is not terminated by a newline")
    lines = raw.decode("utf-8", "replace").splitlines()

    if not lines or not HEADER.match(lines[0]):
        errors.append(f"missing or invalid header: {lines[0] if lines else '(empty)'!r}")
        lines = lines[1:]
    else:
        lines = lines[1:]

    counts = {"M": 0, "C": 0, "R": 0, "F": 0}
    live = set()
    bad_frees = 0
    expected_seq = 1

    for lineno, line in enumerate(lines, start=2):
        kind = line[:1]
        m = PATTERNS.get(kind) and PATTERNS[kind].match(line)
        if not m:
            errors.append(f"line {lineno} malformed: {line!r}")
            continue
        counts[kind] += 1
        g = m.groups()
        if int(g[0]) != expected_seq:
            errors.append(f"line {lineno}: seq {g[0]} instead of {expected_seq}")
        expected_seq = int(g[0]) + 1

        if kind in ("M", "C"):
            ptr = int(g[-1], 16)
            if ptr:
                live.add(ptr)
        elif kind == "R":
            old, size, ptr = int(g[1], 16), int(g[2]), int(g[3], 16)
            if old and old not in live:
                bad_frees += 1  # realloc of an unknown pointer: same category
            if ptr:
                live.discard(old)  # move or in-place resize
                live.add(ptr)
            elif size == 0:
                live.discard(old)  # realloc(p, 0) that frees
            # otherwise: failure, the old block stays live
        else:  # F
            ptr = int(g[1], 16)
            if ptr:
                if ptr in live:
                    live.remove(ptr)
                else:
                    bad_frees += 1

    if not args.lenient:
        if counts != expected:
            errors.append(f"event types: got {counts}, expected {expected}")
        if len(live) != args.live:
            errors.append(f"live blocks at the end: {len(live)}, expected {args.live}")
        if bad_frees != args.bad_frees:
            errors.append(f"free on unknown address: {bad_frees}, expected {args.bad_frees}")

    for e in errors:
        print(f"check_log: {args.log}: {e}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
