"""Allocator invariants and common anomaly format.

This module holds the detection conditions, as functions that modify
nothing. The heap model (model.py) calls them on every event.

| Type            | Condition                                                          |
|-----------------|--------------------------------------------------------------------|
| OVERLAP         | a new (or grown) block overlaps a neighboring live block            |
| DOUBLE_FREE     | free of an address already freed and not reallocated since          |
| INVALID_FREE    | free of an address never returned, or inside a block                |
| MISALIGNED      | returned address not a multiple of the configured alignment         |
| LEAK            | block still live at the end of the log                              |
| INFO_ZERO_SIZE  | malloc(0), calloc with a zero product, realloc(p, 0): information   |

A realloc whose old pointer is not a live block is reported as
DOUBLE_FREE or INVALID_FREE (the message says "realloc"): realloc frees
the old block, so the fault is the same.

The seq field of an anomaly is the seq of the event that reveals it. For LEAK,
it is the allocation seq of the leaking block (this is where the visualization
page jumps to).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Iterable, List, Optional

if TYPE_CHECKING:  # pragma: no cover
    from .model import Block

OVERLAP = "OVERLAP"
DOUBLE_FREE = "DOUBLE_FREE"
INVALID_FREE = "INVALID_FREE"
MISALIGNED = "MISALIGNED"
LEAK = "LEAK"
INFO_ZERO_SIZE = "INFO_ZERO_SIZE"

#: Types that are mere information: they do not affect the exit code.
INFO_TYPES = frozenset({INFO_ZERO_SIZE})

DEFAULT_ALIGN = 16


@dataclass(frozen=True)
class Anomaly:
    """Common format: type, seq, address, human-readable message."""

    type: str
    seq: int
    addr: int
    message: str

    @property
    def is_info(self) -> bool:
        return self.type in INFO_TYPES


def fmt_addr(addr: int) -> str:
    return f"0x{addr:x}"


def effective_size(size: int) -> int:
    """Size used to detect overlaps: a block of size 0
    still occupies its address (a returned pointer must be unique)."""
    return size if size > 0 else 1


def describe(block: "Block") -> str:
    return (
        f"block {fmt_addr(block.addr)} (size {block.size}, allocated at seq {block.alloc_seq})"
    )


def check_misaligned(seq: int, addr: int, align: int) -> Optional[Anomaly]:
    if addr % align == 0:
        return None
    return Anomaly(
        MISALIGNED,
        seq,
        addr,
        f"address {fmt_addr(addr)} not aligned to {align} bytes (remainder {addr % align})",
    )


def check_overlap(
    seq: int, new: "Block", prev: Optional["Block"], nxt: Optional["Block"]
) -> List[Anomaly]:
    """Compares block `new` with its two live neighbors in address order.

    `prev` is the last live block with address <= new.addr, `nxt` the first
    with address > new.addr (new is not in the list yet).
    """
    found: List[Anomaly] = []
    new_end = new.addr + effective_size(new.size)
    if prev is not None and prev.addr + effective_size(prev.size) > new.addr:
        found.append(
            Anomaly(
                OVERLAP,
                seq,
                new.addr,
                f"{describe(new)} overlaps {describe(prev)}",
            )
        )
    if nxt is not None and nxt.addr < new_end:
        found.append(
            Anomaly(
                OVERLAP,
                seq,
                new.addr,
                f"{describe(new)} overlaps {describe(nxt)}",
            )
        )
    return found


def classify_bad_free(
    seq: int,
    addr: int,
    what: str,
    freed_seq: Optional[int],
    container: Optional["Block"],
) -> Anomaly:
    """Decides whether `what` ("free" or "realloc") applied to an address that
    is not the start of a live block is a DOUBLE_FREE or an INVALID_FREE.

    freed_seq   seq of the last free of this address if it is among the
                recently freed addresses, else None
    container   live block that contains the address without it being its start
    """
    if freed_seq is not None:
        return Anomaly(
            DOUBLE_FREE,
            seq,
            addr,
            f"{what} of {fmt_addr(addr)}, already freed at seq {freed_seq} and not reallocated since",
        )
    if container is not None:
        return Anomaly(
            INVALID_FREE,
            seq,
            addr,
            f"{what} of {fmt_addr(addr)}, address inside {describe(container)} "
            f"without being its start",
        )
    return Anomaly(
        INVALID_FREE,
        seq,
        addr,
        f"{what} of {fmt_addr(addr)}, address never returned by the allocator",
    )


def zero_size_info(seq: int, call: str, addr: int) -> Anomaly:
    return Anomaly(
        INFO_ZERO_SIZE,
        seq,
        addr,
        f"{call}: implementation-defined behavior "
        f"(NULL or unique pointer), not an error",
    )


def leaks(live_blocks: Iterable["Block"]) -> List[Anomaly]:
    """One LEAK per block still live at the end of the log, by increasing allocation seq."""
    found = [
        Anomaly(
            LEAK,
            block.alloc_seq,
            block.addr,
            f"block {fmt_addr(block.addr)} of {block.size} bytes allocated at seq {block.alloc_seq} "
            f"never freed",
        )
        for block in live_blocks
    ]
    found.sort(key=lambda a: a.seq)
    return found
