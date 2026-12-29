"""Tâche 9 : commande `analyze` (options, codes de sortie 0, 1, 2) et script bin/heaptrace."""
import shutil
import subprocess

import pytest

from heaptrace_analyze.cli import main

from conftest import REPO, TRACES

HEAPTRACE = REPO / "bin" / "heaptrace"


def run_main(capsys, *args):
    code = main([str(a) for a in args])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# --- codes de sortie ----------------------------------------------------------------

@pytest.mark.parametrize(
    "name, code",
    [
        ("clean.log", 0),
        ("empty.log", 0),
        ("free_null.log", 0),
        ("zero_size.log", 0),
        ("malformed.log", 0),
        ("double_free.log", 1),
        ("invalid_free.log", 1),
        ("leak.log", 1),
        ("overlap.log", 1),
        ("misaligned.log", 1),
    ],
)
def test_exit_codes_0_and_1(capsys, name, code):
    got, out, _ = run_main(capsys, TRACES / name)
    assert got == code
    assert "rapport d'analyse" in out


def test_exit_code_2_for_a_missing_file(capsys, tmp_path):
    code, out, err = run_main(capsys, tmp_path / "absent.log")
    assert code == 2 and out == ""
    assert "impossible de lire" in err


def test_exit_code_2_for_a_directory(capsys, tmp_path):
    code, _, err = run_main(capsys, tmp_path)
    assert code == 2 and "impossible de lire" in err


def test_exit_code_2_for_an_invalid_header(capsys, tmp_path):
    path = tmp_path / "t.log"
    path.write_text("M 1 8 0x10\n")
    code, out, err = run_main(capsys, path)
    assert code == 2 and out == "" and "en-tête" in err


def test_exit_code_2_for_an_unsupported_version(capsys, tmp_path):
    path = tmp_path / "t.log"
    path.write_text("# heaptrace v9 pid=1\n")
    code, _, err = run_main(capsys, path)
    assert code == 2 and "v9" in err


@pytest.mark.parametrize("args", [[], ["--align", "0", "x"], ["--align", "abc", "x"], ["--limit", "0", "x"], ["--bogus", "x"]])
def test_exit_code_2_for_usage_errors(capsys, args):
    with pytest.raises(SystemExit) as info:
        main(args)
    assert info.value.code == 2


# --- journal vide ---------------------------------------------------------------------

def test_zero_byte_file_gives_an_empty_report(capsys, tmp_path):
    path = tmp_path / "vide.log"
    path.write_bytes(b"")
    code, out, err = run_main(capsys, path)
    assert code == 0 and err == ""
    assert "Événements : 0" in out


# --- --strict, avertissements -----------------------------------------------------------

def test_malformed_lines_are_warned_with_their_number(capsys):
    code, out, err = run_main(capsys, TRACES / "malformed.log")
    assert code == 0
    assert err.count("avertissement") == 5
    for line_no in (4, 6, 7, 8, 9):
        assert f"ligne {line_no} :" in err
    assert "Lignes ignorées : 5" in out


def test_strict_stops_with_code_2(capsys):
    code, out, err = run_main(capsys, TRACES / "malformed.log", "--strict")
    assert code == 2 and out == ""
    assert "ligne 4" in err


def test_strict_is_harmless_on_a_clean_journal(capsys):
    code, _, err = run_main(capsys, TRACES / "clean.log", "--strict")
    assert code == 0 and err == ""


def test_truncated_last_line_is_warned_and_ignored(capsys, tmp_path):
    path = tmp_path / "t.log"
    path.write_text("# heaptrace v1 pid=1\nM 1 8 0x1000\nF 2 0x1000\nM 3 8 0x20")
    code, out, err = run_main(capsys, path)
    assert code == 0  # la ligne tronquée est ignorée : pas de bloc en plus
    assert "tronquée" in err and "ligne 4" in err
    assert "Événements : 2" in out


def test_warnings_are_capped_by_limit(capsys, tmp_path):
    path = tmp_path / "t.log"
    path.write_text("# heaptrace v1 pid=1\n" + "bidon\n" * 30)
    code, _, err = run_main(capsys, path, "--limit", "5")
    assert code == 0
    assert err.count("avertissement : ligne") == 5
    assert "et 25 autre(s) avertissement(s)" in err


# --- options ------------------------------------------------------------------------------

def test_align_option_changes_the_result(capsys):
    assert run_main(capsys, TRACES / "misaligned.log")[0] == 1
    code, out, _ = run_main(capsys, TRACES / "misaligned.log", "--align", "8")
    assert code == 1 and "non alignée sur 8 octets" in out and "0x1008" not in out.split("Anomalies")[1]
    assert run_main(capsys, TRACES / "misaligned.log", "--align", "4")[0] == 0


def test_limit_option(capsys):
    code, out, _ = run_main(capsys, TRACES / "overlap.log", "--limit", "1")
    assert code == 1
    assert "... et 1 autre(s) anomalie(s)" in out


def test_html_option_is_accepted_but_not_implemented_yet(capsys, tmp_path):
    target = tmp_path / "rapport.html"
    code, out, err = run_main(capsys, TRACES / "clean.log", "--html", target)
    assert code == 0 and "rapport d'analyse" in out
    assert "jour 3" in err and not target.exists()


def test_report_goes_to_stdout_and_warnings_to_stderr(capsys):
    _, out, err = run_main(capsys, TRACES / "malformed.log")
    assert "heaptrace: avertissement" not in out and "rapport" not in err


# --- script bin/heaptrace analyze ------------------------------------------------------------

needs_bash = pytest.mark.skipif(shutil.which("bash") is None or shutil.which("python3") is None, reason="bash et python3 requis")


@needs_bash
@pytest.mark.parametrize("name, code", [("clean.log", 0), ("double_free.log", 1), ("leak.log", 1)])
def test_script_propagates_the_exit_code(name, code):
    done = subprocess.run([str(HEAPTRACE), "analyze", str(TRACES / name)], capture_output=True, text=True)
    assert done.returncode == code
    assert "rapport d'analyse" in done.stdout


@needs_bash
def test_script_returns_2_for_a_missing_file(tmp_path):
    done = subprocess.run([str(HEAPTRACE), "analyze", str(tmp_path / "absent.log")], capture_output=True, text=True)
    assert done.returncode == 2 and "impossible de lire" in done.stderr


@needs_bash
def test_script_passes_options_through():
    done = subprocess.run(
        [str(HEAPTRACE), "analyze", str(TRACES / "misaligned.log"), "--align", "4"], capture_output=True, text=True
    )
    assert done.returncode == 0
