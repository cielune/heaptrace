"""Heap model: replays the events and maintains the state.

State kept:
  - the list of live blocks, sorted by address (two parallel lists to
    find the neighbors of an address by binary search);
  - the history of all blocks, with their allocation and free seq;
  - the dictionary of recently freed addresses (address -> seq of the
    last free). A new allocation at that address removes it from there,
    so an address that is reused and then freed normally does not give a false
    DOUBLE_FREE.

A realloc is handled as the free of the old block followed by the
allocation of the new one (requirement 4.2): the old block gets a free
seq, and a new block is created at the realloc's seq. For an in-place
resize, the new block has the same address (`resize` field = "in_place"); for
a move, a different address (`resize` = "moved"). `resize_of` gives
the id of the old block.

A block is live at time t if alloc_seq <= t < free_seq.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Dict, List, Optional

from . import invariants
from .invariants import Anomaly, DEFAULT_ALIGN
from .parser import Event


@dataclass
class Block:
    id: int
    addr: int
    size: int  # requested size, in bytes
    alloc_seq: int
    free_seq: Optional[int] = None
    kind: str = "M"  # type of the event that created it: M, C or R
    resize_of: Optional[int] = None  # id of the previous block (realloc)
    resize: Optional[str] = None  # "in_place" or "moved" (realloc of a live block)

    @property
    def end(self) -> int:
        return self.addr + self.size


@dataclass
class HeapStats:
    """Counters of particular events."""

    realloc_as_malloc: int = 0  # realloc(NULL, n)
    realloc_as_free: int = 0  # realloc(p, 0) that returns NULL
    realloc_failed: int = 0  # realloc(p, n) that returns NULL, n > 0
    realloc_in_place: int = 0
    realloc_moved: int = 0
    failed_allocs: int = 0  # malloc, calloc or realloc that returns NULL with a size > 0
    free_null: int = 0  # free(NULL)


class Heap:
    def __init__(self, align: int = DEFAULT_ALIGN):
        if align < 1:
            raise ValueError("alignment must be at least 1")
        self.align = align
        self.blocks: List[Block] = []  # history, in creation order
        self.anomalies: List[Anomaly] = []
        self.stats = HeapStats()
        self.live_bytes = 0
        self.peak_bytes = 0
        self.peak_seq: Optional[int] = None
        self.peak_blocks = 0
        self._addrs: List[int] = []  # addresses of the live blocks, sorted
        self._live: List[Block] = []  # live blocks, in the same order
        self._freed: Dict[int, int] = {}  # address -> seq of the last free

    # ----------------------------------------------------------------- reading

    @property
    def live(self) -> List[Block]:
        """Live blocks sorted by address (do not modify)."""
        return self._live

    @property
    def live_count(self) -> int:
        return len(self._live)

    def _find_live(self, addr: int) -> int:
        """Index of the live block that starts at `addr`, or -1. If there are
        several (after an OVERLAP at the same address), the most recent one."""
        i = bisect_right(self._addrs, addr) - 1
        if i >= 0 and self._addrs[i] == addr:
            return i
        return -1

    def _container(self, addr: int) -> Optional[Block]:
        """Live block that contains `addr` without being its start."""
        i = bisect_right(self._addrs, addr) - 1
        if i < 0:
            return None
        block = self._live[i]
        if block.addr < addr < block.addr + invariants.effective_size(block.size):
            return block
        return None

    # ------------------------------------------------------------ modification

    def _insert(self, seq: int, kind: str, addr: int, size: int, *,
                resize_of: Optional[int] = None, resize: Optional[str] = None) -> Block:
        """Creates a live block, checks for overlap with its two neighbors."""
        block = Block(len(self.blocks), addr, size, seq, None, kind, resize_of, resize)
        i = bisect_right(self._addrs, addr)
        prev = self._live[i - 1] if i > 0 else None
        nxt = self._live[i] if i < len(self._live) else None
        self.anomalies.extend(invariants.check_overlap(seq, block, prev, nxt))
        self._addrs.insert(i, addr)
        self._live.insert(i, block)
        self.blocks.append(block)
        self.live_bytes += size
        return block

    def _close(self, index: int, seq: int) -> Block:
        """Removes the live block at index `index` and records its free seq."""
        block = self._live.pop(index)
        self._addrs.pop(index)
        block.free_seq = seq
        self.live_bytes -= block.size
        return block

    def _report(self, anomaly: Optional[Anomaly]) -> None:
        if anomaly is not None:
            self.anomalies.append(anomaly)

    # ------------------------------------------------------------ events

    def apply(self, event: Event) -> None:
        """Replays an event. Detected anomalies are appended to self.anomalies."""
        kind = event.kind
        if kind == "M" or kind == "C":
            self._allocate(event, event.alloc_size)
        elif kind == "F":
            self._free(event)
        else:
            self._realloc(event)

        if self.live_bytes > self.peak_bytes:
            self.peak_bytes = self.live_bytes
            self.peak_seq = event.seq
            self.peak_blocks = len(self._live)

    def _allocate(self, event: Event, size: int, call: Optional[str] = None, *, info: bool = True,
                  resize_of: Optional[int] = None, resize: Optional[str] = None) -> None:
        """M, C, or the "allocation" part of a realloc."""
        if size == 0 and info:
            self._report(invariants.zero_size_info(event.seq, call or call_name(event), event.ptr))
        if event.ptr == 0:
            if size > 0:
                self.stats.failed_allocs += 1  # allocation failure: nothing to do
            return
        self._report(invariants.check_misaligned(event.seq, event.ptr, self.align))
        self._freed.pop(event.ptr, None)  # address reused: new block with no link
        self._insert(event.seq, event.kind, event.ptr, size, resize_of=resize_of, resize=resize)

    def _bad_free(self, seq: int, addr: int, what: str) -> None:
        self.anomalies.append(
            invariants.classify_bad_free(seq, addr, what, self._freed.get(addr), self._container(addr))
        )

    def _free(self, event: Event) -> None:
        if event.ptr == 0:
            self.stats.free_null += 1  # free(NULL): allowed, not an error
            return
        self._release(event.seq, event.ptr, "free")

    def _release(self, seq: int, addr: int, what: str) -> None:
        """Frees the block that starts at addr; otherwise reports DOUBLE_FREE or INVALID_FREE."""
        index = self._find_live(addr)
        if index < 0:
            self._bad_free(seq, addr, what)
            return
        self._close(index, seq)
        self._freed[addr] = seq

    def _realloc(self, event: Event) -> None:
        old, size, new = event.old_ptr, event.size, event.ptr

        # 1. null old pointer: it is a malloc
        if old == 0:
            self.stats.realloc_as_malloc += 1
            self._allocate(event, size, "realloc(NULL, 0)")
            return

        # 2. zero size: information, then free of the old pointer if the result is NULL
        if size == 0:
            self._report(invariants.zero_size_info(event.seq, "realloc(p, 0)", new or old))
            if new == 0:
                self.stats.realloc_as_free += 1
                self._release(event.seq, old, "realloc")
                return
            # non-null result: the rest handles it as a resize

        index = self._find_live(old)
        if index < 0:
            # Invalid old pointer: reported, then the result, if any, is
            # handled as a fresh allocation.
            self._bad_free(event.seq, old, "realloc")
            if new == 0:
                if size > 0:
                    self.stats.failed_allocs += 1
                return
            self._allocate(event, size, "realloc", info=False)
            return

        # 3. failure (null result, non-zero size): the old block stays live
        if new == 0:
            self.stats.realloc_failed += 1
            self.stats.failed_allocs += 1
            return

        previous = self._close(index, event.seq)
        if new == old:
            # 4. in-place resize: same address, the neighbors are checked again
            self.stats.realloc_in_place += 1
            self._insert(event.seq, "R", new, size, resize_of=previous.id, resize="in_place")
            return

        # 5. move: the old block is freed, the new one is an allocation
        self.stats.realloc_moved += 1
        self._freed[old] = event.seq
        self._report(invariants.check_misaligned(event.seq, new, self.align))
        self._freed.pop(new, None)
        self._insert(event.seq, "R", new, size, resize_of=previous.id, resize="moved")


def call_name(event: Event) -> str:
    """Original call in readable form, for messages."""
    if event.kind == "M":
        return f"malloc({event.size})"
    if event.kind == "C":
        return f"calloc({event.nmemb}, {event.size})"
    return "realloc"
