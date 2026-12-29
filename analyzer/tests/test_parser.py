"""Tâche 5 : lecture du journal."""
import pytest

from heaptrace_analyze.parser import (
    Event,
    LogFormatError,
    parse_file,
    parse_line,
    parse_text,
)

H = "# heaptrace v1 pid=42\n"


def test_header_is_read():
    result = parse_text(H)
    assert result.header.version == 1
    assert result.header.pid == 42
    assert result.events == [] and result.warnings == []


def test_the_four_event_types():
    result = parse_text(
        H
        + "M 1 100 0x1000\n"
        + "C 2 10 8 0x1070\n"
        + "R 3 0x1070 160 0x2000\n"
        + "F 4 0x1000\n"
    )
    m, c, r, f = result.events
    assert (m.kind, m.seq, m.size, m.ptr) == ("M", 1, 100, 0x1000)
    assert (c.kind, c.seq, c.nmemb, c.size, c.ptr) == ("C", 2, 10, 8, 0x1070)
    assert (r.kind, r.seq, r.old_ptr, r.size, r.ptr) == ("R", 3, 0x1070, 160, 0x2000)
    assert (f.kind, f.seq, f.ptr) == ("F", 4, 0x1000)
    assert c.alloc_size == 80 and m.alloc_size == 100 and r.alloc_size == 160 and f.alloc_size is None


def test_line_numbers_are_kept():
    result = parse_text(H + "# commentaire\n\nM 1 8 0x10\n")
    assert result.events[0].line_no == 4


def test_null_pointer_is_zero():
    result = parse_text(H + "M 1 8 0x0\nF 2 0x0\n")
    assert [e.ptr for e in result.events] == [0, 0]


def test_uppercase_hex_and_crlf_are_accepted():
    result = parse_text("# heaptrace v1 pid=1\r\nM 1 8 0xABCdef\r\n")
    assert result.events[0].ptr == 0xABCDEF and not result.warnings


def test_comments_and_blank_lines_are_ignored():
    result = parse_text(H + "# un commentaire\n\n   \nM 1 8 0x10\n")
    assert len(result.events) == 1 and not result.warnings


# --- en-tête ---------------------------------------------------------------

def test_zero_byte_file_is_an_empty_journal():
    result = parse_text("")
    assert result.header is None and result.events == [] and result.warnings == []


def test_unsupported_version_is_fatal():
    with pytest.raises(LogFormatError, match="v2"):
        parse_text("# heaptrace v2 pid=1\nM 1 8 0x10\n")


@pytest.mark.parametrize(
    "text",
    [
        "M 1 8 0x10\n",  # pas d'en-tête
        "# autre chose\nM 1 8 0x10\n",
        "\n# heaptrace v1 pid=1\n",  # l'en-tête doit être la première ligne
        "# heaptrace vX pid=1\n",
    ],
)
def test_missing_or_invalid_header_is_fatal(text):
    with pytest.raises(LogFormatError) as info:
        parse_text(text)
    assert info.value.line_no == 1


# --- lignes mal formées ----------------------------------------------------

@pytest.mark.parametrize(
    "line, fragment",
    [
        ("X 2 8 0x2000", "type d'événement inconnu"),
        ("M 2 abc 0x2000", "taille invalide"),
        ("M 2 -5 0x2000", "taille invalide"),
        ("M x 8 0x2000", "seq invalide"),
        ("M 2 8 2000", "adresse invalide"),
        ("M 2 8 0x", "adresse invalide"),
        ("M 2 8 0xZZ", "adresse invalide"),
        ("M 2 8 0x10000000000000000", "adresse invalide"),  # plus de 64 bits
        ("M 2 99999999999999999999999 0x10", "hors limites"),
        ("M 2 8", "attend 3 champ"),
        ("F 2", "attend 2 champ"),
        ("F 2 0x10 extra", "attend 2 champ"),
        ("C 2 8 0x10", "attend 4 champ"),
        ("R 2 0x10 8", "attend 4 champ"),
        ("m 2 8 0x10", "type d'événement inconnu"),
    ],
)
def test_malformed_line_is_reported_with_its_number(line, fragment):
    result = parse_text(H + "M 1 8 0x100\n" + line + "\nF 3 0x100\n")
    assert [e.seq for e in result.events] == [1, 3]  # la ligne fautive est ignorée, le reste est lu
    assert len(result.warnings) == 1
    warning = result.warnings[0]
    assert warning.line_no == 3
    assert fragment in warning.message
    assert str(warning).startswith("ligne 3 : ")


def test_strict_stops_at_the_first_malformed_line():
    with pytest.raises(LogFormatError) as info:
        parse_text(H + "M 1 8 0x100\nbidon\nF 3 0x100\n", strict=True)
    assert info.value.line_no == 3
    assert str(info.value).startswith("ligne 3 : ")


def test_parse_line_raises_value_error():
    with pytest.raises(ValueError):
        parse_line("M 1")
    assert parse_line("F 9 0x10").seq == 9


# --- journal tronqué -------------------------------------------------------

def test_truncated_last_line_is_ignored_with_a_warning():
    result = parse_text(H + "M 1 8 0x100\nF 2 0x1")  # la dernière ligne n'a pas de saut de ligne
    assert [e.seq for e in result.events] == [1]
    assert len(result.warnings) == 1
    assert result.warnings[0].line_no == 3
    assert "tronquée" in result.warnings[0].message


def test_last_line_without_newline_is_ignored_even_if_it_looks_valid():
    # Le traceur termine toujours ses lignes : sans saut de ligne, on ne peut pas
    # savoir si "0x1000" était "0x10003040" avant la coupure.
    result = parse_text(H + "M 1 8 0x100\nF 2 0x100")
    assert [e.seq for e in result.events] == [1]
    assert "tronquée" in result.warnings[0].message


def test_truncated_line_does_not_stop_strict_mode():
    result = parse_text(H + "M 1 8 0x100\nF 2 0x1", strict=True)
    assert [e.seq for e in result.events] == [1] and len(result.warnings) == 1


def test_truncated_header_gives_an_empty_journal_with_a_warning():
    result = parse_text("# heaptrace v1 pi")
    assert result.header is None and result.events == []
    assert len(result.warnings) == 1


# --- seq ---------------------------------------------------------------------

def test_non_increasing_seq_is_a_warning_and_the_event_is_kept():
    result = parse_text(H + "M 5 8 0x100\nM 5 8 0x200\nM 3 8 0x300\n")
    assert len(result.events) == 3
    assert [w.line_no for w in result.warnings] == [3, 4]
    assert "non croissant" in result.warnings[0].message


def test_non_increasing_seq_is_fatal_in_strict_mode():
    with pytest.raises(LogFormatError, match="non croissant"):
        parse_text(H + "M 5 8 0x100\nM 4 8 0x200\n", strict=True)


# --- fichiers ----------------------------------------------------------------

def test_parse_file(tmp_path):
    path = tmp_path / "t.log"
    path.write_text(H + "M 1 8 0x100\nF 2 0x100\n", encoding="utf-8")
    result = parse_file(str(path))
    assert [e.kind for e in result.events] == ["M", "F"]


def test_parse_file_missing_raises_oserror(tmp_path):
    with pytest.raises(OSError):
        parse_file(str(tmp_path / "absent.log"))


def test_parse_file_with_invalid_utf8_does_not_crash(tmp_path):
    path = tmp_path / "t.log"
    path.write_bytes(b"# heaptrace v1 pid=1\nM 1 8 0x100\n\xff\xfe\nF 3 0x100\n")
    result = parse_file(str(path))
    assert len(result.events) == 2 and len(result.warnings) == 1


def test_event_is_a_plain_value():
    assert Event("F", 1, 0x10) == Event("F", 1, 0x10)
