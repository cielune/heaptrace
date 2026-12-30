"""Memory usage metrics.

Definitions (design document), at a given time, with the live blocks
sorted by address:

  live bytes        sum of the requested sizes of the live blocks
  extent            end of the last block minus start of the first
  holes             gaps between two consecutive live blocks
  utilization       live bytes / extent (0 if there is no extent)
  fragmentation     1 - (largest hole / sum of holes), and 0 if there is no hole

Limitation: the allocator's metadata (headers, pointers) lies in the
holes and is not visible. These metrics describe the space as seen by the
program, not the memory actually consumed by the allocator.

Cost: computing a sample walks all live blocks. Live bytes,
the block count and the peak are tracked on every event by the
model (constant cost); the extent, the holes and what derives from them are
computed only every K events, K being chosen to get about
SERIES_TARGET_POINTS points.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

#: Target number of points for the series (requirement 6, task 8.3).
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
    """Returns (extent, sum of holes, largest hole) for blocks sorted by address.

    Blocks must have the attributes `addr` and `end`. If blocks
    overlap (OVERLAP anomaly), the end used is the largest seen
    so far, and only real empty gaps count as holes.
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
    """1 - largest hole / sum of holes; 0 when there is no hole."""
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
    """Interval K between two samples to aim for `target_points` points (at least 1)."""
    if target_points < 1:
        raise ValueError("target_points must be at least 1")
    return max(1, -(-event_count // target_points))  # ceiling division


class SeriesCollector:
    """Decides at which events to take a sample: every K events,
    and always the last one."""

    def __init__(self, event_count: int, target_points: int = SERIES_TARGET_POINTS):
        self.event_count = event_count
        self.step = sampling_step(event_count, target_points)
        self.samples: List[Sample] = []

    def observe(self, index: int, seq: int, heap) -> None:
        """To be called after the event with index `index` (starting at 0)."""
        if (index + 1) % self.step == 0 or index == self.event_count - 1:
            self.samples.append(make_sample(seq, heap.live_bytes, heap.live))


@dataclass(frozen=True)
class SeriesStats:
    """Summary of the samples where at least one block is live."""

    samples: int
    max_extent: int
    utilization_mean: float
    utilization_min: float
    fragmentation_mean: float
    fragmentation_max: float
    fragmentation_max_seq: int


def summarize_series(samples: Sequence[Sample]) -> Optional[SeriesStats]:
    """None if there is no sample with a live block."""
    busy = [s for s in samples if s.live_blocks > 0]
    if not busy:
        return None
    worst = max(busy, key=lambda s: s.fragmentation)  # first one in case of a tie
    return SeriesStats(
        samples=len(busy),
        max_extent=max(s.extent for s in busy),
        utilization_mean=sum(s.utilization for s in busy) / len(busy),
        utilization_min=min(s.utilization for s in busy),
        fragmentation_mean=sum(s.fragmentation for s in busy) / len(busy),
        fragmentation_max=worst.fragmentation,
        fragmentation_max_seq=worst.seq,
    )
