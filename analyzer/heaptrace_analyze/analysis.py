"""Orchestration : rejoue un journal analysé et rassemble tous les résultats.

C'est ce module qui relie parser, model, invariants et metrics. Il produit un
objet Analysis que le rapport texte (report.py) et la page HTML (html.py)
consomment.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import invariants
from .invariants import Anomaly, DEFAULT_ALIGN
from .metrics import SERIES_TARGET_POINTS, Sample, SeriesCollector, SeriesStats, summarize_series
from .model import Block, Heap, HeapStats
from .parser import Event, Header, LogWarning, ParseResult


@dataclass
class Summary:
    event_count: int
    counts: Dict[str, int]  # nombre d'événements par type : M, C, R, F
    peak_bytes: int
    peak_seq: Optional[int]  # None si aucun octet n'a jamais été vivant
    peak_blocks: int
    final_live_bytes: int
    final_live_blocks: int
    leak_count: int
    leak_bytes: int
    anomaly_count: int  # anomalies hors fuites et hors informations
    info_count: int
    sample_step: int
    max_extent: int
    series_stats: Optional[SeriesStats]
    heap_stats: HeapStats


@dataclass
class Analysis:
    header: Optional[Header]
    align: int
    events: List[Event]
    blocks: List[Block]  # historique de tous les blocs
    anomalies: List[Anomaly]  # toutes, informations et fuites comprises, par seq croissant
    series: List[Sample]
    summary: Summary
    warnings: List[LogWarning] = field(default_factory=list)

    @property
    def leaks(self) -> List[Anomaly]:
        return [a for a in self.anomalies if a.type == invariants.LEAK]

    @property
    def infos(self) -> List[Anomaly]:
        return [a for a in self.anomalies if a.is_info]

    @property
    def errors(self) -> List[Anomaly]:
        """Anomalies proprement dites : ni fuites, ni informations."""
        return [a for a in self.anomalies if not a.is_info and a.type != invariants.LEAK]


def analyze(
    parsed: ParseResult,
    align: int = DEFAULT_ALIGN,
    target_points: int = SERIES_TARGET_POINTS,
) -> Analysis:
    """Rejoue les événements dans l'ordre et calcule anomalies et métriques."""
    events = parsed.events
    heap = Heap(align)
    collector = SeriesCollector(len(events), target_points)
    counts = {"M": 0, "C": 0, "R": 0, "F": 0}

    for index, event in enumerate(events):
        counts[event.kind] += 1
        heap.apply(event)
        collector.observe(index, event.seq, heap)

    # Fin du journal : tout bloc encore vivant est une fuite.
    leak_anomalies = invariants.leaks(heap.live)
    anomalies = heap.anomalies + leak_anomalies
    anomalies.sort(key=lambda a: a.seq)  # tri stable : à seq égal, ordre de détection

    series = collector.samples
    stats = summarize_series(series)
    summary = Summary(
        event_count=len(events),
        counts=counts,
        peak_bytes=heap.peak_bytes,
        peak_seq=heap.peak_seq,
        peak_blocks=heap.peak_blocks,
        final_live_bytes=heap.live_bytes,
        final_live_blocks=heap.live_count,
        leak_count=len(leak_anomalies),
        leak_bytes=sum(b.size for b in heap.live),
        anomaly_count=sum(1 for a in anomalies if not a.is_info and a.type != invariants.LEAK),
        info_count=sum(1 for a in anomalies if a.is_info),
        sample_step=collector.step,
        max_extent=stats.max_extent if stats else 0,
        series_stats=stats,
        heap_stats=heap.stats,
    )
    return Analysis(
        header=parsed.header,
        align=align,
        events=events,
        blocks=heap.blocks,
        anomalies=anomalies,
        series=series,
        summary=summary,
        warnings=parsed.warnings,
    )
