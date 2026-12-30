"""Helpers shared by the analyzer tests."""
from pathlib import Path

import pytest

from heaptrace_analyze.analysis import analyze
from heaptrace_analyze.parser import parse_text

REPO = Path(__file__).resolve().parents[2]
TRACES = REPO / "tests" / "traces"
EXPECTED = TRACES / "expected"

HEADER = "# heaptrace v1 pid=1\n"


def make_analysis(body: str, align: int = 16, header: bool = True):
    """Analyzes a log written directly in the test (the header is added)."""
    text = (HEADER if header else "") + body
    return analyze(parse_text(text), align=align)


@pytest.fixture
def run():
    return make_analysis


def found(analysis):
    """Anomalies as (type, seq) pairs, for easy comparison."""
    return [(a.type, a.seq) for a in analysis.anomalies]
