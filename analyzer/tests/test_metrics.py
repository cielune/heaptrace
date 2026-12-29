"""Tâche 8 : métriques (octets vivants, pic, étendue, utilisation, fragmentation, échantillonnage)."""
import pytest

from heaptrace_analyze.analysis import analyze
from heaptrace_analyze.metrics import (
    SERIES_TARGET_POINTS,
    fragmentation,
    sampling_step,
    snapshot,
    summarize_series,
    utilization,
)
from heaptrace_analyze.model import Block
from heaptrace_analyze.parser import Event, ParseResult

from conftest import make_analysis


def blocks(*pairs):
    """Blocs (adresse, taille) triés par adresse."""
    return [Block(i, addr, size, i + 1) for i, (addr, size) in enumerate(pairs)]


# --- définitions --------------------------------------------------------------

def test_reference_example_by_hand():
    # A [0x1000, 0x1100)  B [0x1200, 0x1300)  C [0x1800, 0x1900)
    # trous : 0x100 et 0x500 -> somme 0x600 = 1536, plus grand 0x500 = 1280
    # étendue : 0x1900 - 0x1000 = 0x900 = 2304 ; vivants : 3 * 256 = 768
    extent, holes, largest = snapshot(blocks((0x1000, 0x100), (0x1200, 0x100), (0x1800, 0x100)))
    assert (extent, holes, largest) == (2304, 1536, 1280)
    assert utilization(768, extent) == pytest.approx(1 / 3)
    assert fragmentation(holes, largest) == pytest.approx(1 / 6)


def test_no_hole_means_zero_fragmentation():
    extent, holes, largest = snapshot(blocks((0x1000, 0x100), (0x1100, 0x100), (0x1200, 0x40)))
    assert (extent, holes, largest) == (0x240, 0, 0)
    assert fragmentation(holes, largest) == 0.0
    assert utilization(0x240, extent) == 1.0


def test_single_block():
    extent, holes, largest = snapshot(blocks((0x1000, 64)))
    assert (extent, holes, largest) == (64, 0, 0)
    assert fragmentation(holes, largest) == 0.0


def test_single_hole_means_zero_fragmentation_too():
    # un seul trou : plus grand trou = somme des trous, donc 1 - 1 = 0
    extent, holes, largest = snapshot(blocks((0x1000, 16), (0x2000, 16)))
    assert holes == largest == 0x1000 - 16
    assert fragmentation(holes, largest) == 0.0


def test_equal_holes_give_half_fragmentation():
    _, holes, largest = snapshot(blocks((0x1000, 16), (0x1020, 16), (0x1040, 16)))
    assert (holes, largest) == (32, 16)
    assert fragmentation(holes, largest) == 0.5


def test_empty_heap():
    assert snapshot([]) == (0, 0, 0)
    assert utilization(0, 0) == 0.0
    assert fragmentation(0, 0) == 0.0


def test_overlapping_blocks_do_not_create_negative_holes():
    # B est entièrement dans A ; C commence après un vrai trou
    extent, holes, largest = snapshot(blocks((0x1000, 0x100), (0x1010, 0x10), (0x1200, 0x10)))
    assert (extent, holes, largest) == (0x210, 0x100, 0x100)


# --- série calculée par l'analyse -----------------------------------------------

def test_series_for_a_small_journal_has_one_point_per_event():
    analysis = make_analysis(
        "M 1 256 0x1000\nM 2 256 0x1200\nM 3 256 0x1800\nF 4 0x1200\nF 5 0x1000\nF 6 0x1800\n"
    )
    assert analysis.summary.sample_step == 1
    assert [s.seq for s in analysis.series] == [1, 2, 3, 4, 5, 6]
    third = analysis.series[2]
    assert (third.live_bytes, third.live_blocks, third.extent) == (768, 3, 2304)
    assert third.utilization == pytest.approx(1 / 3)
    assert third.fragmentation == pytest.approx(1 / 6)
    fourth = analysis.series[3]  # après F 0x1200 : A et C, un seul trou
    assert (fourth.live_bytes, fourth.live_blocks) == (512, 2)
    assert fourth.fragmentation == 0.0
    last = analysis.series[-1]
    assert (last.live_bytes, last.live_blocks, last.extent, last.utilization) == (0, 0, 0, 0.0)


def test_live_bytes_and_blocks_follow_realloc_and_calloc():
    analysis = make_analysis("C 1 4 8 0x1000\nR 2 0x1000 100 0x1000\nR 3 0x1000 10 0x2000\nF 4 0x2000\n")
    assert [(s.live_bytes, s.live_blocks) for s in analysis.series] == [(32, 1), (100, 1), (10, 1), (0, 0)]


def test_peak_and_its_seq():
    analysis = make_analysis("M 1 100 0x1000\nM 2 200 0x2000\nF 3 0x2000\nM 4 50 0x3000\nF 5 0x1000\nF 6 0x3000\n")
    s = analysis.summary
    assert (s.peak_bytes, s.peak_seq, s.peak_blocks) == (300, 2, 2)


def test_final_live_figures():
    analysis = make_analysis("M 1 100 0x1000\nM 2 200 0x2000\nF 3 0x1000\n")
    s = analysis.summary
    assert (s.final_live_bytes, s.final_live_blocks) == (200, 1)


def test_series_stats_ignore_empty_samples():
    analysis = make_analysis("M 1 256 0x1000\nF 2 0x1000\n")
    stats = analysis.summary.series_stats
    assert stats.samples == 1 and stats.utilization_mean == 1.0


def test_series_stats_none_when_nothing_was_ever_alive():
    analysis = make_analysis("M 1 8 0x0\n")
    assert analysis.summary.series_stats is None
    assert summarize_series([]) is None


# --- échantillonnage adaptatif ----------------------------------------------------

@pytest.mark.parametrize(
    "events, step",
    [(0, 1), (1, 1), (2000, 1), (2001, 2), (4000, 2), (4001, 3), (10_000, 5), (1_000_000, 500)],
)
def test_sampling_step(events, step):
    assert sampling_step(events) == step


def synthetic(n):
    """n événements qui alternent malloc de 16 octets et free du même bloc (peu de blocs
    vivants, donc des échantillons rapides à calculer)."""
    events = []
    for i in range(n):
        addr = 0x10000 + 32 * (i // 2)
        if i % 2 == 0:
            events.append(Event("M", i + 1, ptr=addr, size=16))
        else:
            events.append(Event("F", i + 1, ptr=addr))
    return ParseResult(None, events, [])

@pytest.mark.parametrize("n", [1999, 2000, 2001, 5000, 10_000, 12_345])
def test_series_has_about_2000_points(n):
    analysis = analyze(synthetic(n))
    points = len(analysis.series)
    assert points <= SERIES_TARGET_POINTS + 1
    assert points >= min(n, SERIES_TARGET_POINTS) // 2 if n > SERIES_TARGET_POINTS else points == n
    assert analysis.series[-1].seq == n  # le dernier événement est toujours échantillonné
    seqs = [s.seq for s in analysis.series]
    assert seqs == sorted(set(seqs))


def test_peak_is_exact_even_when_it_is_not_sampled():
    # 10 000 événements, donc un échantillon tous les 5. Au seq 7, un énorme bloc est alloué
    # puis libéré aussitôt : le pic tombe entre deux échantillons et doit pourtant être exact.
    parsed = synthetic(10_000)
    parsed.events[6] = Event("M", 7, ptr=0x900000, size=10_000_000)
    parsed.events[7] = Event("F", 8, ptr=0x900000)
    analysis = analyze(parsed)
    assert analysis.summary.sample_step == 5
    assert (analysis.summary.peak_bytes, analysis.summary.peak_seq) == (10_000_000, 7)
    assert 7 not in [s.seq for s in analysis.series]

def test_empty_journal_has_no_series():
    analysis = make_analysis("")
    assert analysis.series == [] and analysis.summary.peak_bytes == 0
