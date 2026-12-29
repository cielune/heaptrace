"""Tâche 6 : modèle du tas (blocs vivants, historique, realloc, réutilisation d'adresse)."""
from heaptrace_analyze.invariants import DOUBLE_FREE, INFO_ZERO_SIZE, INVALID_FREE
from heaptrace_analyze.model import Heap
from heaptrace_analyze.parser import parse_text

from conftest import found, make_analysis


def replay(body: str, align: int = 16) -> Heap:
    heap = Heap(align)
    for event in parse_text("# heaptrace v1 pid=1\n" + body).events:
        heap.apply(event)
    return heap


def block_at(heap: Heap, alloc_seq: int):
    return next(b for b in heap.blocks if b.alloc_seq == alloc_seq)


# --- M, C, F ----------------------------------------------------------------

def test_malloc_and_calloc_create_live_blocks():
    heap = replay("M 1 100 0x1000\nC 2 10 8 0x2000\n")
    assert [(b.addr, b.size, b.alloc_seq, b.kind) for b in heap.live] == [
        (0x1000, 100, 1, "M"),
        (0x2000, 80, 2, "C"),  # calloc : nmemb * taille
    ]
    assert heap.live_bytes == 180 and heap.live_count == 2


def test_live_list_stays_sorted_by_address():
    heap = replay("M 1 16 0x3000\nM 2 16 0x1000\nM 3 16 0x2000\n")
    assert [b.addr for b in heap.live] == [0x1000, 0x2000, 0x3000]


def test_failed_allocation_is_not_a_block():
    heap = replay("M 1 100 0x0\nC 2 5 8 0x0\n")
    assert heap.blocks == [] and heap.live_bytes == 0
    assert heap.stats.failed_allocs == 2 and heap.anomalies == []


def test_free_records_the_free_seq():
    heap = replay("M 1 100 0x1000\nF 2 0x1000\n")
    block = heap.blocks[0]
    assert (block.alloc_seq, block.free_seq) == (1, 2)
    assert heap.live == [] and heap.live_bytes == 0


def test_free_null_is_not_an_error():
    heap = replay("F 1 0x0\n")
    assert heap.anomalies == [] and heap.stats.free_null == 1


def test_free_only_removes_the_matching_block():
    heap = replay("M 1 16 0x1000\nM 2 16 0x2000\nM 3 16 0x3000\nF 4 0x2000\n")
    assert [b.addr for b in heap.live] == [0x1000, 0x3000]
    assert heap.live_bytes == 32


# --- adresse réutilisée -----------------------------------------------------

def test_reused_address_is_a_new_unrelated_block():
    heap = replay("M 1 64 0x1000\nF 2 0x1000\nM 3 32 0x1000\n")
    first, second = heap.blocks
    assert (first.alloc_seq, first.free_seq) == (1, 2)
    assert (second.alloc_seq, second.free_seq, second.size) == (3, None, 32)
    assert second.resize_of is None  # aucun lien avec l'ancien bloc
    assert heap.anomalies == []


def test_reused_address_freed_normally_is_not_a_double_free():
    heap = replay("M 1 64 0x1000\nF 2 0x1000\nM 3 64 0x1000\nF 4 0x1000\n")
    assert heap.anomalies == []


def test_reallocating_an_address_removes_it_from_the_recently_freed_dictionary():
    heap = replay("M 1 64 0x1000\nF 2 0x1000\n")
    assert heap._freed == {0x1000: 2}
    heap.apply(parse_text("# heaptrace v1 pid=1\nM 3 64 0x1000\n").events[0])
    assert heap._freed == {}  # dictionnaire décrit dans le document de conception


def test_real_double_free_after_reuse_is_still_detected():
    analysis = make_analysis("M 1 64 0x1000\nF 2 0x1000\nM 3 64 0x1000\nF 4 0x1000\nF 5 0x1000\n")
    assert found(analysis) == [(DOUBLE_FREE, 5)]
    assert "seq 4" in analysis.anomalies[0].message  # dernière libération


# --- realloc : les cinq cas de la conception -------------------------------

def test_realloc_with_null_old_pointer_is_a_malloc():
    heap = replay("R 1 0x0 64 0x1000\n")
    block = heap.blocks[0]
    assert (block.addr, block.size, block.kind, block.resize_of) == (0x1000, 64, "R", None)
    assert heap.stats.realloc_as_malloc == 1


def test_realloc_size_zero_returning_null_frees_the_old_block():
    heap = replay("M 1 64 0x1000\nR 2 0x1000 0 0x0\n")
    assert heap.live == [] and heap.blocks[0].free_seq == 2
    assert heap.stats.realloc_as_free == 1
    assert [a.type for a in heap.anomalies] == [INFO_ZERO_SIZE]
    # l'adresse est désormais « récemment libérée » : un free de plus est un double free
    heap.apply(parse_text("# heaptrace v1 pid=1\nF 3 0x1000\n").events[0])
    assert heap.anomalies[-1].type == DOUBLE_FREE


def test_realloc_size_zero_returning_pointer_is_a_resize():
    heap = replay("M 1 64 0x1000\nR 2 0x1000 0 0x1000\n")
    assert [(b.addr, b.size) for b in heap.live] == [(0x1000, 0)]
    assert [a.type for a in heap.anomalies] == [INFO_ZERO_SIZE]


def test_realloc_failure_keeps_the_old_block_alive():
    heap = replay("M 1 64 0x1000\nR 2 0x1000 4096 0x0\n")
    assert [(b.addr, b.size, b.free_seq) for b in heap.live] == [(0x1000, 64, None)]
    assert len(heap.blocks) == 1
    assert heap.stats.realloc_failed == 1 and heap.stats.failed_allocs == 1
    assert heap.anomalies == []
    # l'ancien bloc est toujours libérable
    heap.apply(parse_text("# heaptrace v1 pid=1\nF 3 0x1000\n").events[0])
    assert heap.anomalies == [] and heap.live == []


def test_realloc_in_place_closes_the_old_block_and_opens_a_new_one():
    heap = replay("M 1 64 0x1000\nR 2 0x1000 128 0x1000\n")
    old, new = heap.blocks
    assert (old.alloc_seq, old.free_seq) == (1, 2)
    assert (new.alloc_seq, new.free_seq, new.addr, new.size) == (2, None, 0x1000, 128)
    assert (new.resize, new.resize_of, new.kind) == ("in_place", old.id, "R")
    assert heap.live_bytes == 128 and heap.stats.realloc_in_place == 1
    assert heap.anomalies == []
    # un realloc sur place ne « libère » pas l'adresse : un free ensuite est normal
    heap.apply(parse_text("# heaptrace v1 pid=1\nF 3 0x1000\n").events[0])
    assert heap.anomalies == []


def test_realloc_shrinking_in_place():
    heap = replay("M 1 128 0x1000\nR 2 0x1000 16 0x1000\n")
    assert heap.live_bytes == 16 and heap.blocks[1].resize == "in_place"


def test_realloc_move_closes_the_old_block_and_opens_a_new_one():
    heap = replay("M 1 64 0x1000\nR 2 0x1000 256 0x2000\n")
    old, new = heap.blocks
    assert (old.free_seq, new.addr, new.resize, new.resize_of) == (2, 0x2000, "moved", old.id)
    assert [b.addr for b in heap.live] == [0x2000]
    assert heap.stats.realloc_moved == 1


def test_free_of_the_old_address_after_a_move_is_a_double_free():
    analysis = make_analysis("M 1 64 0x1000\nR 2 0x1000 256 0x2000\nF 3 0x1000\nF 4 0x2000\n")
    assert found(analysis) == [(DOUBLE_FREE, 3)]
    assert "seq 2" in analysis.anomalies[0].message


def test_realloc_of_unknown_pointer_is_reported_and_the_result_is_a_new_block():
    analysis = make_analysis("R 1 0x7000 64 0x1000\nF 2 0x1000\n")
    assert found(analysis) == [(INVALID_FREE, 1)]
    assert "realloc" in analysis.anomalies[0].message
    assert analysis.summary.leak_count == 0


def test_realloc_of_unknown_pointer_that_fails_changes_nothing_else():
    analysis = make_analysis("R 1 0x7000 64 0x0\n")
    assert found(analysis) == [(INVALID_FREE, 1)]
    assert analysis.blocks == []


# --- pic ---------------------------------------------------------------------

def test_peak_is_the_first_time_the_maximum_is_reached():
    heap = replay("M 1 100 0x1000\nM 2 100 0x2000\nF 3 0x1000\nM 4 100 0x3000\nF 5 0x2000\n")
    assert (heap.peak_bytes, heap.peak_seq, heap.peak_blocks) == (200, 2, 2)  # pas le seq 4 : même valeur


def test_peak_of_an_empty_heap():
    heap = replay("")
    assert (heap.peak_bytes, heap.peak_seq) == (0, None)


def test_realloc_growth_counts_toward_the_peak():
    heap = replay("M 1 100 0x1000\nR 2 0x1000 500 0x1000\nR 3 0x1000 10 0x1000\n")
    assert (heap.peak_bytes, heap.peak_seq) == (500, 2)
