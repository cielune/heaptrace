"""Text report and exit code.

The report is deterministic (no date, no absolute path added) so that
it can be compared with reference files.

Exit codes of the command:
  0  no anomaly or leak (informational entries and skipped lines do not count)
  1  at least one anomaly or leak
  2  usage error, unreadable file or invalid log (decided by cli.py)
"""
from __future__ import annotations

from typing import List, Optional

from .analysis import Analysis
from .invariants import Anomaly, fmt_addr

DEFAULT_LIMIT = 20

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

LIMITATIONS = (
    "Limitations: the allocator's internal metadata (headers, pointers, padding) is not\n"
    "  visible to the program: it lies in the holes and is counted there. Sizes are the\n"
    "  requested ones, not the reserved ones. These metrics describe the address space\n"
    "  seen by the program, not the memory actually consumed by the allocator."
)


def exit_code(analysis: Analysis) -> int:
    s = analysis.summary
    return EXIT_FINDINGS if (s.anomaly_count or s.leak_count) else EXIT_OK


def _n(count: int, singular: str, plural: Optional[str] = None) -> str:
    """"0 blocks", "1 block", "2 blocks" (English plural applies to anything but 1)."""
    if count != 1:
        return f"{count} {plural or singular + 's'}"
    return f"{count} {singular}"


def _listing(items: List[Anomaly], limit: int, noun_rest: str) -> List[str]:
    lines = [f"  seq {a.seq}: {a.type} at {fmt_addr(a.addr)}: {a.message}" for a in items[:limit]]
    rest = len(items) - limit
    if rest > 0:
        lines.append(f"  ... and {rest} more {noun_rest} (see --limit to show more)")
    return lines


def render_report(analysis: Analysis, name: str, limit: int = DEFAULT_LIMIT) -> str:
    """Builds the text report. `name` is the log name as it should be displayed."""
    s = analysis.summary
    out: List[str] = []

    out.append("heaptrace: analysis report")
    if analysis.header is None:
        out.append(f"Log: {name} (header missing)")
    else:
        pid = f", pid {analysis.header.pid}" if analysis.header.pid is not None else ""
        out.append(f"Log: {name} (format v{analysis.header.version}{pid})")
    counts = " ".join(f"{k}={s.counts[k]}" for k in ("M", "C", "R", "F"))
    out.append(f"Events: {s.event_count} ({counts})")

    hs = s.heap_stats
    realloc_parts = [
        (hs.realloc_in_place, "in place"),
        (hs.realloc_moved, "moved"),
        (hs.realloc_as_malloc, "null old pointer"),
        (hs.realloc_as_free, "size 0 freeing the block"),
        (hs.realloc_failed, "failed (block kept)"),
    ]
    shown = [f"{label} {n}" for n, label in realloc_parts if n]
    if shown:
        out.append("  realloc: " + ", ".join(shown))
    if hs.failed_allocs:
        out.append(f"  failed allocations (null address): {hs.failed_allocs}")
    if hs.free_null:
        out.append(f"  free(NULL): {hs.free_null}")
    if analysis.warnings:
        out.append(f"Skipped lines: {len(analysis.warnings)} (see the warnings on stderr)")

    out.append("")
    out.append("Memory (requested sizes, as seen by the program):")
    if s.event_count == 0:
        out.append("  no events in the log")
    else:
        if s.peak_seq is None:
            out.append("  peak live bytes: 0 bytes")
        else:
            out.append(
                f"  peak live bytes: {_n(s.peak_bytes, 'byte')} at seq {s.peak_seq}, "
                f"in {_n(s.peak_blocks, 'block')}"
            )
        out.append(
            f"  live blocks at end of log: {s.final_live_blocks} "
            f"({_n(s.final_live_bytes, 'byte')})"
        )
        st = s.series_stats
        if st is None:
            out.append("  utilization and fragmentation: not applicable (no live block sampled)")
        else:
            out.append(
                f"  extent utilization: mean {st.utilization_mean * 100:.1f}%, "
                f"minimum {st.utilization_min * 100:.1f}%"
            )
            out.append(
                f"  external fragmentation: mean {st.fragmentation_mean:.3f}, "
                f"maximum {st.fragmentation_max:.3f} (at seq {st.fragmentation_max_seq})"
            )
        if s.sample_step > 1:
            out.append(f"  (metrics computed every {s.sample_step} events)")

    out.append("")
    leaks = analysis.leaks
    if not leaks:
        out.append("Leaks: none")
    else:
        out.append(f"Leaks: {_n(s.leak_count, 'block')}, {_n(s.leak_bytes, 'byte')} not freed")
        out.extend(_listing(leaks, limit, "leak(s)"))

    errors = analysis.errors
    if not errors:
        out.append("Anomalies: none")
    else:
        out.append(f"Anomalies: {len(errors)}")
        out.extend(_listing(errors, limit, "anomaly(ies)"))

    infos = analysis.infos
    if infos:
        out.append(f"Information: {len(infos)}")
        out.extend(_listing(infos, limit, "information entry(ies)"))

    out.append("")
    if not (s.anomaly_count or s.leak_count):
        out.append("Result: no anomaly or leak (exit code 0)")
    else:
        out.append(
            f"Result: {_n(s.anomaly_count, 'anomaly', 'anomalies')} and {_n(s.leak_count, 'leak')} "
            f"(exit code 1)"
        )
    out.append("")
    out.append(LIMITATIONS)
    return "\n".join(out) + "\n"
