"""End-to-end tests (day 4, task 14): test program -> tracer -> log ->
analyzer -> comparison with the expected result.

Run by `make test` (target test-e2e), which first builds the tracer and the
programs. Without these builds, the tests are skipped with a message.
"""
import json
import re
import subprocess
from pathlib import Path

import pytest

from heaptrace_analyze.analysis import analyze
from heaptrace_analyze.parser import parse_file

REPO = Path(__file__).resolve().parents[2]
HEAPTRACE = REPO / "bin" / "heaptrace"
TRACER = REPO / "build" / "libheaptrace.so"
BUMP = REPO / "build" / "bump_alloc.so"
PROGRAMS = REPO / "tests" / "programs"

pytestmark = pytest.mark.skipif(
    not TRACER.exists() or not (PROGRAMS / "simple").exists(),
    reason="tracer or test programs not built: run `make`",
)

SIGABRT_STATUS = 134  # status seen by a shell for a program killed by SIGABRT

# name: (exit status with glibc, M/C/R/F counts, expected anomalies (type, seq))
# Healthy programs must give neither anomaly nor leak; faulty ones exactly
# the anomaly described in the header of their .c file.
HEALTHY = {
    "simple": {"M": 2, "C": 1, "R": 1, "F": 3},
    "many_small": {"M": 1000, "C": 0, "R": 0, "F": 1000},
    "free_disorder": {"M": 96, "C": 0, "R": 0, "F": 96},
    "realloc_loop": {"M": 0, "C": 0, "R": 199, "F": 1},
    "edge_cases": {"M": 2, "C": 1, "R": 2, "F": 3},
}
FAULTY = {
    # name: (program exit status with glibc, counts, expected anomalies)
    "leak": (0, {"M": 3, "C": 0, "R": 0, "F": 1}, [("LEAK", 1), ("LEAK", 3)]),
    "double_free": (SIGABRT_STATUS, {"M": 1, "C": 0, "R": 0, "F": 2}, [("DOUBLE_FREE", 3)]),
    "invalid_free": (SIGABRT_STATUS, {"M": 1, "C": 0, "R": 0, "F": 2}, [("INVALID_FREE", 3)]),
}


def heaptrace_run(tmp_path, program, *extra, name="trace.log"):
    log = tmp_path / name
    done = subprocess.run(
        [str(HEAPTRACE), "run", "--out", str(log), *extra, "--", *program],
        capture_output=True,
        text=True,
    )
    return done, log


def heaptrace_analyze(log, *extra):
    return subprocess.run([str(HEAPTRACE), "analyze", str(log), *extra], capture_output=True, text=True)


def findings(log):
    analysis = analyze(parse_file(str(log)))
    return analysis, [(a.type, a.seq) for a in analysis.anomalies]


# --- healthy programs (9.2) -----------------------------------------------------------------

@pytest.mark.parametrize("name", HEALTHY)
def test_healthy_program_gives_zero_anomaly_and_zero_leak(tmp_path, name):
    run, log = heaptrace_run(tmp_path, [str(PROGRAMS / name)])
    assert run.returncode == 0

    analysis, anomalies = findings(log)
    assert anomalies == []
    assert analysis.summary.counts == HEALTHY[name]
    assert analysis.summary.final_live_blocks == 0

    report = heaptrace_analyze(log)
    assert report.returncode == 0, report.stdout
    assert "Result: no anomaly or leak" in report.stdout


# --- faulty programs (9.3) -----------------------------------------------------------------

@pytest.mark.parametrize("name", FAULTY)
def test_faulty_program_gives_exactly_the_expected_anomaly(tmp_path, name):
    program_status, counts, expected = FAULTY[name]
    run, log = heaptrace_run(tmp_path, [str(PROGRAMS / name)])
    assert run.returncode == program_status  # the traced program's status is propagated

    analysis, anomalies = findings(log)
    assert anomalies == expected
    assert analysis.summary.counts == counts

    report = heaptrace_analyze(log)
    assert report.returncode == 1


def test_leak_report_lists_sizes_and_allocation_seq(tmp_path):
    _, log = heaptrace_run(tmp_path, [str(PROGRAMS / "leak")])
    analysis, _ = findings(log)
    assert [(a.seq, a.message.split(" of ")[1].split(" ")[0]) for a in analysis.leaks] == [(1, "32"), (3, "64")]
    assert (analysis.summary.leak_count, analysis.summary.leak_bytes) == (2, 96)


# --- exit status of the traced program (3.3) ----------------------------------------------------------

@pytest.mark.parametrize("status", [0, 1, 7, 42, 255])
def test_exit_status_of_the_traced_program_is_propagated(tmp_path, status):
    run, log = heaptrace_run(tmp_path, ["sh", "-c", f"exit {status}"])
    assert run.returncode == status
    assert log.exists()


def test_signal_death_is_propagated_as_128_plus_signal(tmp_path):
    run, _ = heaptrace_run(tmp_path, ["sh", "-c", "kill -TERM $$"])
    assert run.returncode == 128 + 15


def test_arguments_reach_the_traced_program(tmp_path):
    run, _ = heaptrace_run(tmp_path, ["sh", "-c", 'test "$1" = "a b" && exit 5; exit 6', "sh", "a b"])
    assert run.returncode == 5


# --- program output unchanged ----------------------------------------------------------------------

@pytest.mark.parametrize("name", list(HEALTHY) + list(FAULTY))
def test_program_output_is_the_same_with_and_without_the_tracer(tmp_path, name):
    plain = subprocess.run([str(PROGRAMS / name)], capture_output=True, text=True)
    traced, _ = heaptrace_run(tmp_path, [str(PROGRAMS / name)])
    plain_status = 128 - plain.returncode if plain.returncode < 0 else plain.returncode  # Python: -6 for SIGABRT
    assert traced.returncode == plain_status
    assert (traced.stdout == plain.stdout) and traced.stdout != ""
    traced_err = "\n".join(l for l in traced.stderr.splitlines() if not l.startswith("heaptrace:"))
    assert traced_err.strip() == plain.stderr.strip()


# --- with another allocator (--alloc): the tool sees what the allocator does not report --------------------------

needs_bump = pytest.mark.skipif(not BUMP.exists(), reason="test allocator not built")


@needs_bump
@pytest.mark.parametrize("name", ["simple", "many_small", "free_disorder", "realloc_loop"])
def test_healthy_programs_are_clean_with_another_allocator(tmp_path, name):
    run, log = heaptrace_run(tmp_path, [str(PROGRAMS / name)], "--alloc", str(BUMP))
    assert run.returncode == 0
    analysis, anomalies = findings(log)
    assert anomalies == []
    assert analysis.summary.counts == HEALTHY[name]  # no stray event: the reentrancy guard works


@needs_bump
@pytest.mark.parametrize("name", ["double_free", "invalid_free", "leak"])
def test_faulty_programs_are_still_detected_when_the_allocator_does_not_notice(tmp_path, name):
    # bump_alloc ignores frees: the program no longer crashes (status 0), but the tool
    # still reports exactly the same anomaly.
    _, counts, expected = FAULTY[name]
    run, log = heaptrace_run(tmp_path, [str(PROGRAMS / name)], "--alloc", str(BUMP))
    assert run.returncode == 0
    analysis, anomalies = findings(log)
    assert anomalies == expected
    assert analysis.summary.counts == counts


# --- HTML page on real logs (8.1) ----------------------------------------------------------------

@pytest.mark.parametrize("name", ["leak", "double_free", "simple"])
def test_html_page_of_a_real_trace_embeds_the_analysis(tmp_path, name):
    _, log = heaptrace_run(tmp_path, [str(PROGRAMS / name)])
    page = tmp_path / "report.html"
    done = heaptrace_analyze(log, "--html", str(page))
    assert done.returncode in (0, 1)
    text = page.read_text(encoding="utf-8")
    data = json.loads(re.search(r'<script id="heaptrace-data" type="application/json">(.*?)</script>', text, re.S).group(1))
    analysis, anomalies = findings(log)
    assert [(a["type"], a["seq"]) for a in data["anomalies"]] == anomalies
    assert data["summary"]["peak_bytes"] == analysis.summary.peak_bytes
    assert len(data["events"]) == analysis.summary.event_count
