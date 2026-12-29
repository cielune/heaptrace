"""Outils partagés par les tests de l'analyseur."""
from pathlib import Path

import pytest

from heaptrace_analyze.analysis import analyze
from heaptrace_analyze.parser import parse_text

REPO = Path(__file__).resolve().parents[2]
TRACES = REPO / "tests" / "traces"
EXPECTED = TRACES / "expected"

HEADER = "# heaptrace v1 pid=1\n"


def make_analysis(body: str, align: int = 16, header: bool = True):
    """Analyse un journal écrit directement dans le test (l'en-tête est ajouté)."""
    text = (HEADER if header else "") + body
    return analyze(parse_text(text), align=align)


@pytest.fixture
def run():
    return make_analysis


def found(analysis):
    """Anomalies sous forme de couples (type, seq), pour comparer facilement."""
    return [(a.type, a.seq) for a in analysis.anomalies]
