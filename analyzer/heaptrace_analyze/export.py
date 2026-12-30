"""Data sent to the HTML page (day 3, task 11).

build_page_data() returns a dictionary containing only JSON types:

  meta       format version, pid, log name, number of events (total and
             shown), alignment, `warnings` list (texts to display in a banner)
  events     shown events: seq, kind, ptr, and depending on the type size, nmemb, old_ptr
  blocks     blocks with their lifetime interval: id, addr, size, alloc_seq, free_seq
             (null if the block is still live at the end), kind, resize, resize_of
  anomalies  type, seq, addr, message, info (true for informational entries)
  series     metric points: seq, live_bytes, live_blocks, extent, utilization,
             fragmentation
  summary    peak, leaks, extent, number of events per type, etc.

State at time t: the blocks such that alloc_seq <= t < free_seq. The page therefore
does not need to store a state per event.

Subsampling: beyond MAX_EVENTS events, only some events are shown (one in K,
plus the first, the last, the peak one and those where an anomaly is detected).
Blocks that are live at no shown time are removed. A warning is added to
meta.warnings.
"""
from __future__ import annotations

import json
import math
from bisect import bisect_left
from typing import Any, Dict, List, Optional

from . import __version__
from .analysis import Analysis
from .invariants import LEAK

#: Beyond this number of events, the view is subsampled (requirement 8.7).
MAX_EVENTS = 20_000
#: Maximum number of "anomaly" events added beyond the regular sample.
MAX_ANOMALY_EVENTS = 2_000
#: Maximum number of anomalies sent to the page.
MAX_ANOMALIES = 5_000
#: An address beyond this value is no longer exact in JavaScript (floating-point numbers).
JS_SAFE_INTEGER = 2**53 - 1


def select_event_indices(analysis: Analysis, max_events: int = MAX_EVENTS) -> List[int]:
    """Indices of the events to show, sorted. All of them if the log fits in max_events."""
    total = len(analysis.events)
    if total <= max_events:
        return list(range(total))

    extras_budget = min(MAX_ANOMALY_EVENTS, max_events // 2)
    regular_budget = max(1, max_events - extras_budget - 3)
    step = math.ceil(total / regular_budget)
    chosen = set(range(step - 1, total, step))
    chosen.update((0, total - 1))

    peak = analysis.summary.peak_seq
    anomaly_seqs = {a.seq for a in analysis.anomalies if not a.is_info and a.type != LEAK}
    wanted = set(anomaly_seqs)
    if peak is not None:
        wanted.add(peak)
    first_index_of_seq: Dict[int, int] = {}
    for index, event in enumerate(analysis.events):
        if event.seq in wanted and event.seq not in first_index_of_seq:
            first_index_of_seq[event.seq] = index
    if peak in first_index_of_seq:
        chosen.add(first_index_of_seq[peak])
    anomaly_indices = sorted({first_index_of_seq[s] for s in anomaly_seqs if s in first_index_of_seq})
    chosen.update(anomaly_indices[:extras_budget])
    return sorted(chosen)


def _event_dict(event) -> Dict[str, Any]:
    out: Dict[str, Any] = {"seq": event.seq, "kind": event.kind, "ptr": event.ptr}
    if event.size is not None:
        out["size"] = event.size
    if event.nmemb is not None:
        out["nmemb"] = event.nmemb
    if event.old_ptr is not None:
        out["old_ptr"] = event.old_ptr
    return out


def _block_dict(block) -> Dict[str, Any]:
    return {
        "id": block.id,
        "addr": block.addr,
        "size": block.size,
        "alloc_seq": block.alloc_seq,
        "free_seq": block.free_seq,
        "kind": block.kind,
        "resize": block.resize,
        "resize_of": block.resize_of,
    }


def _visible_blocks(analysis: Analysis, shown_seqs: List[int], everything: bool) -> List:
    """Blocks live at at least one of the shown times (all of them if nothing is removed)."""
    if everything:
        return analysis.blocks
    kept = []
    for block in analysis.blocks:
        i = bisect_left(shown_seqs, block.alloc_seq)  # first shown time >= alloc_seq
        if i < len(shown_seqs) and (block.free_seq is None or shown_seqs[i] < block.free_seq):
            kept.append(block)
    return kept


def build_page_data(
    analysis: Analysis, name: str = "", max_events: int = MAX_EVENTS
) -> Dict[str, Any]:
    if max_events < 1:
        raise ValueError("max_events must be at least 1")
    s = analysis.summary
    total = len(analysis.events)
    indices = select_event_indices(analysis, max_events)
    subsampled = len(indices) < total
    shown = [analysis.events[i] for i in indices]
    shown_seqs = sorted({e.seq for e in shown})
    blocks = _visible_blocks(analysis, shown_seqs, everything=not subsampled)

    warnings: List[str] = []
    if subsampled:
        warnings.append(
            f"Large log: {total} events, of which {len(shown)} shown "
            f"(about one in {math.ceil(total / max(1, len(shown)))}, plus the first, the last, "
            f"the peak one and those where an anomaly is detected). "
            f"Blocks that are live only between two shown events do not appear."
        )
    if analysis.warnings:
        warnings.append(
            f"{len(analysis.warnings)} log line(s) ignored (malformed or truncated)."
        )
    anomalies = analysis.anomalies
    if len(anomalies) > MAX_ANOMALIES:
        warnings.append(
            f"{len(anomalies)} anomalies and informational entries in total: the first {MAX_ANOMALIES} "
            f"(by seq) are shown."
        )
        anomalies = anomalies[:MAX_ANOMALIES]
    if any(b.addr + b.size > JS_SAFE_INTEGER for b in blocks):
        warnings.append(
            "Some addresses exceed 2^53: the page displays them approximately."
        )

    header = analysis.header
    return {
        "meta": {
            "tool_version": __version__,
            "name": name,
            "format_version": header.version if header else None,
            "pid": header.pid if header else None,
            "event_count": total,
            "shown_events": len(shown),
            "subsampled": subsampled,
            "align": analysis.align,
            "warnings": warnings,
        },
        "events": [_event_dict(e) for e in shown],
        "blocks": [_block_dict(b) for b in blocks],
        "anomalies": [
            {"type": a.type, "seq": a.seq, "addr": a.addr, "message": a.message, "info": a.is_info}
            for a in anomalies
        ],
        "series": [
            {
                "seq": p.seq,
                "live_bytes": p.live_bytes,
                "live_blocks": p.live_blocks,
                "extent": p.extent,
                "utilization": round(p.utilization, 6),
                "fragmentation": round(p.fragmentation, 6),
            }
            for p in analysis.series
        ],
        "summary": {
            "event_count": s.event_count,
            "counts": dict(s.counts),
            "peak_bytes": s.peak_bytes,
            "peak_seq": s.peak_seq,
            "peak_blocks": s.peak_blocks,
            "final_live_bytes": s.final_live_bytes,
            "final_live_blocks": s.final_live_blocks,
            "leak_count": s.leak_count,
            "leak_bytes": s.leak_bytes,
            "anomaly_count": s.anomaly_count,
            "info_count": s.info_count,
            "max_extent": s.max_extent,
        },
    }


def to_json(data: Dict[str, Any]) -> str:
    """Compact JSON, safe to embed in a <script> tag: ASCII only and no '<'."""
    text = json.dumps(data, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return text.replace("<", "\\u003c")
