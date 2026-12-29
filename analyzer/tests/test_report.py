"""Tâche 9 : rapport texte, comparé à des fichiers de référence (tâche 10.4).

Les références sont dans tests/traces/expected/<journal>.txt. Pour les régénérer
après un changement voulu du format (puis relire le diff avec soin) :

    HEAPTRACE_UPDATE_GOLDEN=1 python -m pytest analyzer/tests/test_report.py
"""
import os

import pytest

from heaptrace_analyze.analysis import analyze
from heaptrace_analyze.parser import parse_file
from heaptrace_analyze.report import exit_code, render_report

from conftest import EXPECTED, TRACES, make_analysis

GOLDEN_TRACES = sorted(p.name for p in TRACES.glob("*.log"))


def report_for(name: str, align: int = 16, limit: int = 20) -> str:
    analysis = analyze(parse_file(str(TRACES / name)), align=align)
    return render_report(analysis, name, limit)


@pytest.mark.parametrize("name", GOLDEN_TRACES)
def test_report_matches_the_reference_file(name):
    reference = EXPECTED / (name.replace(".log", ".txt"))
    actual = report_for(name)
    if os.environ.get("HEAPTRACE_UPDATE_GOLDEN"):
        EXPECTED.mkdir(exist_ok=True)
        reference.write_text(actual, encoding="utf-8")
    assert reference.exists(), f"fichier de référence manquant : {reference}"
    assert actual == reference.read_text(encoding="utf-8")


def test_misaligned_reference_with_another_alignment():
    reference = EXPECTED / "misaligned_align8.txt"
    actual = report_for("misaligned.log", align=8)
    if os.environ.get("HEAPTRACE_UPDATE_GOLDEN"):
        reference.write_text(actual, encoding="utf-8")
    assert actual == reference.read_text(encoding="utf-8")


# --- contenu exigé ------------------------------------------------------------------

def test_report_lists_event_counts_peak_leaks_and_anomalies():
    text = report_for("leak.log")
    assert "Événements : 4 (M=3 C=0 R=0 F=1)" in text
    assert "pic d'octets vivants : 224 octets au seq 3" in text
    assert "Fuites : 2 blocs, 96 octets non libérés" in text
    assert "Anomalies : aucune" in text


def test_report_states_the_limits_of_the_metrics():
    text = report_for("clean.log")
    assert "métadonnées internes de l'allocateur" in text
    assert "comptées" in text and "trous" in text


def test_empty_journal_gives_an_empty_report_without_error():
    analysis = make_analysis("")
    text = render_report(analysis, "vide.log")
    assert "Événements : 0 (M=0 C=0 R=0 F=0)" in text
    assert "aucun événement" in text
    assert "Fuites : aucune" in text and "Anomalies : aucune" in text
    assert exit_code(analysis) == 0


def test_totally_empty_file_report_mentions_the_missing_header():
    text = render_report(make_analysis("", header=False), "vide.log")
    assert "en-tête absent" in text


# --- anomalies : ordre et limite d'affichage ------------------------------------------------

def many_double_frees(n):
    body = "M 1 16 0x1000\nF 2 0x1000\n"
    body += "".join(f"F {3 + i} 0x1000\n" for i in range(n))
    return make_analysis(body)


def test_anomalies_are_listed_by_increasing_seq():
    text = render_report(many_double_frees(5), "x.log")
    seqs = [int(line.split()[1]) for line in text.splitlines() if line.startswith("  seq ") and "DOUBLE_FREE" in line]
    assert seqs == [3, 4, 5, 6, 7]


def test_display_limit_and_count_of_the_rest():
    text = render_report(many_double_frees(30), "x.log", limit=20)
    lines = [l for l in text.splitlines() if l.startswith("  seq ")]
    assert len(lines) == 20
    assert "Anomalies : 30" in text
    assert "... et 10 autre(s) anomalie(s)" in text
    assert "(code de sortie 1)" in text and "30 anomalies" in text


def test_no_trailer_when_everything_fits():
    text = render_report(many_double_frees(3), "x.log", limit=3)
    assert "autre(s)" not in text


def test_limit_applies_to_leaks_too():
    body = "".join(f"M {i + 1} 16 0x{0x1000 + 32 * i:x}\n" for i in range(5))
    text = render_report(make_analysis(body), "x.log", limit=2)
    assert "Fuites : 5 blocs, 80 octets non libérés" in text
    assert "... et 3 autre(s) fuite(s)" in text


def test_information_is_listed_separately_from_anomalies():
    text = report_for("zero_size.log")
    assert "Anomalies : aucune" in text and "Informations : 4" in text
    assert "INFO_ZERO_SIZE" in text
    assert "aucune anomalie ni fuite (code de sortie 0)" in text


def test_ignored_lines_are_counted():
    analysis = analyze(parse_file(str(TRACES / "malformed.log")))
    assert "Lignes ignorées : 5" in render_report(analysis, "malformed.log")


# --- code de sortie ----------------------------------------------------------------------------

@pytest.mark.parametrize(
    "body, code",
    [
        ("M 1 8 0x1000\nF 2 0x1000\n", 0),
        ("M 1 0 0x1000\nF 2 0x1000\n", 0),  # information seulement
        ("M 1 8 0x1000\n", 1),  # fuite seulement
        ("M 1 8 0x1000\nF 2 0x1000\nF 3 0x1000\n", 1),  # anomalie seulement
        ("", 0),
    ],
)
def test_exit_code(body, code):
    assert exit_code(make_analysis(body)) == code
