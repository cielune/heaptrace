"""Métriques d'utilisation de la mémoire.

Définitions (document de conception), à un instant donné, avec les blocs
vivants triés par adresse :

  octets vivants    somme des tailles demandées des blocs vivants
  étendue           fin du dernier bloc moins début du premier
  trous             espaces entre deux blocs vivants consécutifs
  utilisation       octets vivants / étendue (0 s'il n'y a pas d'étendue)
  fragmentation     1 - (plus grand trou / somme des trous), et 0 s'il n'y a aucun trou

Limite : les métadonnées de l'allocateur (en-têtes, pointeurs) se trouvent dans
les trous et ne sont pas visibles. Ces métriques décrivent l'espace vu du
programme, pas la mémoire réellement consommée par l'allocateur.

Coût : le calcul d'un échantillon parcourt tous les blocs vivants. Les octets
vivants, le nombre de blocs et le pic sont suivis à chaque événement par le
modèle (coût constant) ; l'étendue, les trous et ce qui en dérive ne sont
calculés que toutes les K événements, K étant choisi pour obtenir environ
SERIES_TARGET_POINTS points.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

#: Nombre de points visé pour la série (exigence 6, tâche 8.3).
SERIES_TARGET_POINTS = 2000


@dataclass(frozen=True)
class Sample:
    seq: int
    live_bytes: int
    live_blocks: int
    extent: int
    utilization: float
    fragmentation: float


def snapshot(blocks: Iterable) -> Tuple[int, int, int]:
    """Renvoie (étendue, somme des trous, plus grand trou) pour des blocs triés par adresse.

    Les blocs doivent avoir les attributs `addr` et `end`. Si des blocs se
    chevauchent (anomalie OVERLAP), la fin retenue est la plus grande vue
    jusque-là, et seuls les vrais espaces vides comptent comme trous.
    """
    iterator = iter(blocks)
    first = next(iterator, None)
    if first is None:
        return 0, 0, 0
    start = first.addr
    reach = first.end
    total_holes = 0
    largest_hole = 0
    for block in iterator:
        if block.addr > reach:
            gap = block.addr - reach
            total_holes += gap
            if gap > largest_hole:
                largest_hole = gap
        if block.end > reach:
            reach = block.end
    return reach - start, total_holes, largest_hole


def utilization(live_bytes: int, extent: int) -> float:
    return live_bytes / extent if extent > 0 else 0.0


def fragmentation(total_holes: int, largest_hole: int) -> float:
    """1 - plus grand trou / somme des trous ; 0 quand il n'y a aucun trou."""
    if total_holes == 0:
        return 0.0
    return 1.0 - largest_hole / total_holes


def make_sample(seq: int, live_bytes: int, live_blocks: Sequence) -> Sample:
    extent, total_holes, largest_hole = snapshot(live_blocks)
    return Sample(
        seq=seq,
        live_bytes=live_bytes,
        live_blocks=len(live_blocks),
        extent=extent,
        utilization=utilization(live_bytes, extent),
        fragmentation=fragmentation(total_holes, largest_hole),
    )


def sampling_step(event_count: int, target_points: int = SERIES_TARGET_POINTS) -> int:
    """Intervalle K entre deux échantillons pour viser `target_points` points (au moins 1)."""
    if target_points < 1:
        raise ValueError("target_points doit être au moins 1")
    return max(1, -(-event_count // target_points))  # division par excès


class SeriesCollector:
    """Décide à quels événements prendre un échantillon : tous les K événements,
    et toujours le dernier."""

    def __init__(self, event_count: int, target_points: int = SERIES_TARGET_POINTS):
        self.event_count = event_count
        self.step = sampling_step(event_count, target_points)
        self.samples: List[Sample] = []

    def observe(self, index: int, seq: int, heap) -> None:
        """À appeler après l'événement d'indice `index` (à partir de 0)."""
        if (index + 1) % self.step == 0 or index == self.event_count - 1:
            self.samples.append(make_sample(seq, heap.live_bytes, heap.live))


@dataclass(frozen=True)
class SeriesStats:
    """Résumé des échantillons où au moins un bloc est vivant."""

    samples: int
    max_extent: int
    utilization_mean: float
    utilization_min: float
    fragmentation_mean: float
    fragmentation_max: float
    fragmentation_max_seq: int


def summarize_series(samples: Sequence[Sample]) -> Optional[SeriesStats]:
    """None s'il n'y a aucun échantillon avec un bloc vivant."""
    busy = [s for s in samples if s.live_blocks > 0]
    if not busy:
        return None
    worst = max(busy, key=lambda s: s.fragmentation)  # premier en cas d'égalité
    return SeriesStats(
        samples=len(busy),
        max_extent=max(s.extent for s in busy),
        utilization_mean=sum(s.utilization for s in busy) / len(busy),
        utilization_min=min(s.utilization for s in busy),
        fragmentation_mean=sum(s.fragmentation for s in busy) / len(busy),
        fragmentation_max=worst.fragmentation,
        fragmentation_max_seq=worst.seq,
    )
