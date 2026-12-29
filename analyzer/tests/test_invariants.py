"""Tâche 7 : détection des anomalies, sur les journaux synthétiques de tests/traces/."""
import pytest

from heaptrace_analyze.analysis import analyze
from heaptrace_analyze.invariants import (
    DOUBLE_FREE,
    INFO_ZERO_SIZE,
    INVALID_FREE,
    LEAK,
    MISALIGNED,
    OVERLAP,
    Anomaly,
    check_overlap,
)
from heaptrace_analyze.model import Block
from heaptrace_analyze.parser import parse_file
from heaptrace_analyze.report import exit_code

from conftest import TRACES, found, make_analysis


def analyze_trace(name: str, align: int = 16):
    return analyze(parse_file(str(TRACES / name)), align=align)


# (journal, anomalies attendues sous forme (type, seq), code de sortie)
TRACE_EXPECTATIONS = [
    ("clean.log", [], 0),
    ("empty.log", [], 0),
    ("free_null.log", [], 0),
    ("malformed.log", [], 0),
    ("double_free.log", [(DOUBLE_FREE, 3)], 1),
    ("invalid_free.log", [(INVALID_FREE, 2)], 1),
    ("invalid_free_inner.log", [(INVALID_FREE, 2)], 1),
    ("leak.log", [(LEAK, 1), (LEAK, 3)], 1),
    ("overlap.log", [(OVERLAP, 2), (OVERLAP, 4)], 1),
    ("overlap_same_address.log", [(OVERLAP, 2)], 1),
    ("overlap_realloc.log", [(OVERLAP, 3)], 1),
    ("misaligned.log", [(MISALIGNED, 1), (MISALIGNED, 3)], 1),
    ("zero_size.log", [(INFO_ZERO_SIZE, 1), (INFO_ZERO_SIZE, 2), (INFO_ZERO_SIZE, 3), (INFO_ZERO_SIZE, 5)], 0),
    ("realloc_cases.log", [(INFO_ZERO_SIZE, 2)], 0),
    ("realloc_old_freed.log", [(DOUBLE_FREE, 3)], 1),
    ("realloc_invalid_old.log", [(INVALID_FREE, 1)], 1),
    ("reuse_address.log", [(DOUBLE_FREE, 5)], 1),
]


@pytest.mark.parametrize("name, expected, code", TRACE_EXPECTATIONS, ids=[t[0] for t in TRACE_EXPECTATIONS])
def test_each_trace_gives_exactly_the_expected_anomalies(name, expected, code):
    analysis = analyze_trace(name)
    assert found(analysis) == expected
    assert exit_code(analysis) == code


def test_every_trace_file_has_an_expectation():
    covered = {t[0] for t in TRACE_EXPECTATIONS}
    present = {p.name for p in TRACES.glob("*.log")}
    assert present == covered


# --- format commun (5.8) -----------------------------------------------------

def test_every_anomaly_has_type_seq_address_and_message():
    for name, _, _ in TRACE_EXPECTATIONS:
        for anomaly in analyze_trace(name).anomalies:
            assert isinstance(anomaly, Anomaly)
            assert anomaly.type and anomaly.seq >= 1
            assert isinstance(anomaly.addr, int)
            assert len(anomaly.message) > 10


def test_anomalies_are_sorted_by_seq():
    analysis = make_analysis("M 1 16 0x1000\nM 2 16 0x2000\nF 3 0x2000\nF 4 0x2000\n")
    # le LEAK est attribué au seq d'allocation (1), donc il passe avant le DOUBLE_FREE (4)
    assert found(analysis) == [(LEAK, 1), (DOUBLE_FREE, 4)]
    seqs = [a.seq for a in analysis.anomalies]
    assert seqs == sorted(seqs)


# --- OVERLAP -------------------------------------------------------------------

def test_overlap_message_names_both_blocks_and_the_detection_seq():
    analysis = analyze_trace("overlap.log")
    first = analysis.anomalies[0]
    assert first.seq == 2
    assert "0x1020" in first.message and "0x1000" in first.message
    assert "seq 2" in first.message and "seq 1" in first.message


def test_adjacent_blocks_do_not_overlap():
    analysis = make_analysis("M 1 16 0x1000\nM 2 16 0x1010\nM 3 16 0x0ff0\n")
    assert [a.type for a in analysis.anomalies if a.type == OVERLAP] == []


def test_block_swallowing_a_neighbour_is_detected():
    analysis = make_analysis("M 1 16 0x1010\nM 2 256 0x1000\n")
    assert (OVERLAP, 2) in found(analysis)


def test_new_block_overlapping_both_neighbours_gives_two_anomalies():
    analysis = make_analysis("M 1 16 0x1000\nM 2 16 0x1040\nM 3 128 0x1008\n")
    assert [(a.type, a.seq) for a in analysis.anomalies if a.type == OVERLAP] == [(OVERLAP, 3), (OVERLAP, 3)]


def test_zero_size_blocks_at_the_same_address_overlap_but_distinct_ones_do_not():
    assert (OVERLAP, 2) in found(make_analysis("M 1 0 0x1000\nM 2 0 0x1000\n"))
    assert not [a for a in make_analysis("M 1 0 0x1000\nM 2 0 0x1010\n").anomalies if a.type == OVERLAP]


def test_check_overlap_is_pure():
    prev = Block(0, 0x1000, 64, 1)
    new = Block(1, 0x1020, 16, 2)
    anomalies = check_overlap(2, new, prev, None)
    assert [a.type for a in anomalies] == [OVERLAP]
    assert prev.free_seq is None and (prev.addr, prev.size) == (0x1000, 64)


# --- DOUBLE_FREE / INVALID_FREE ----------------------------------------------

def test_free_of_an_address_inside_a_freed_block_is_invalid_not_double():
    analysis = make_analysis("M 1 64 0x1000\nF 2 0x1000\nF 3 0x1010\n")
    assert found(analysis) == [(INVALID_FREE, 3)]


def test_inner_free_message_mentions_the_containing_block():
    message = analyze_trace("invalid_free_inner.log").anomalies[0].message
    assert "0x1010" in message and "0x1000" in message and "intérieur" in message


def test_unknown_free_message():
    assert "jamais retournée" in analyze_trace("invalid_free.log").anomalies[0].message


def test_the_block_hit_by_an_invalid_free_stays_alive_and_leaks():
    analysis = make_analysis("M 1 64 0x1000\nF 2 0x1010\n")
    assert found(analysis) == [(LEAK, 1), (INVALID_FREE, 2)]


# --- MISALIGNED ----------------------------------------------------------------

def test_default_alignment_is_16():
    assert found(analyze_trace("misaligned.log")) == [(MISALIGNED, 1), (MISALIGNED, 3)]


def test_alignment_is_configurable():
    assert found(analyze_trace("misaligned.log", align=8)) == [(MISALIGNED, 3)]
    assert found(analyze_trace("misaligned.log", align=4)) == []


def test_alignment_is_not_checked_for_null_results():
    assert found(make_analysis("M 1 16 0x0\n")) == []


def test_misaligned_message_gives_the_alignment():
    assert "16 octets" in analyze_trace("misaligned.log").anomalies[0].message


# --- LEAK ------------------------------------------------------------------------

def test_leaks_list_size_and_allocation_seq():
    analysis = analyze_trace("leak.log")
    leaks = analysis.leaks
    assert [(a.seq, a.addr) for a in leaks] == [(1, 0x1000), (3, 0x1200)]
    assert "32 octets" in leaks[0].message and "seq 1" in leaks[0].message
    assert "64 octets" in leaks[1].message and "seq 3" in leaks[1].message
    assert (analysis.summary.leak_count, analysis.summary.leak_bytes) == (2, 96)


def test_leak_after_realloc_reports_the_realloc_seq_and_the_new_size():
    analysis = make_analysis("M 1 16 0x1000\nR 2 0x1000 64 0x1000\n")
    assert found(analysis) == [(LEAK, 2)]
    assert "64 octets" in analysis.leaks[0].message


def test_a_failed_realloc_leaves_the_original_block_to_leak():
    analysis = make_analysis("M 1 16 0x1000\nR 2 0x1000 999999 0x0\n")
    assert found(analysis) == [(LEAK, 1)]


# --- information malloc(0) / realloc(p, 0) -------------------------------------

def test_zero_size_is_information_not_an_error():
    analysis = analyze_trace("zero_size.log")
    assert all(a.is_info for a in analysis.anomalies)
    assert analysis.summary.anomaly_count == 0 and analysis.summary.info_count == 4
    assert exit_code(analysis) == 0


def test_calloc_with_zero_product_is_information():
    assert found(make_analysis("C 1 0 8 0x1000\nF 2 0x1000\n")) == [(INFO_ZERO_SIZE, 1)]
    assert found(make_analysis("C 1 8 0 0x1000\nF 2 0x1000\n")) == [(INFO_ZERO_SIZE, 1)]
