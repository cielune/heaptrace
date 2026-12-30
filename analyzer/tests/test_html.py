"""Task 12: standalone HTML page, and analyze --html command."""
import json
import re
import shutil
import subprocess

import pytest

from heaptrace_analyze.analysis import analyze
from heaptrace_analyze.cli import main
from heaptrace_analyze.export import build_page_data
from heaptrace_analyze.html import VIEWER_DIR, render_html, write_html
from heaptrace_analyze.parser import parse_file

from conftest import TRACES, make_analysis


def page_for(name, **kwargs):
    analysis = analyze(parse_file(str(TRACES / name)))
    return render_html(analysis, name, **kwargs), analysis


def embedded_data(page: str):
    match = re.search(r'<script id="heaptrace-data" type="application/json">(.*?)</script>', page, re.S)
    assert match, "data block missing"
    return json.loads(match.group(1))


# --- self-containment (8.1) -----------------------------------------------------------------------

def test_page_is_a_single_self_contained_document():
    page, _ = page_for("clean.log")
    assert page.startswith("<!DOCTYPE html>")
    assert "<style>" in page and '<script id="heaptrace-data"' in page
    assert "__HEAPTRACE_" not in page  # all tokens are replaced


def test_page_has_no_external_resource():
    page, _ = page_for("leak.log")
    assert not re.search(r"<link\b|<img\b|<iframe\b|<script[^>]+\bsrc=|@import|url\(", page, re.I)
    assert not re.search(r"\b(src|href)\s*=\s*[\"']?(https?:)?//", page, re.I)
    # only URL allowed: the SVG namespace, which is not a resource to load
    urls = set(re.findall(r"https?://[^\s\"'<>)]+", page))
    assert urls <= {"http://www.w3.org/2000/svg"}


def test_embedded_data_is_exactly_the_exported_data():
    page, analysis = page_for("overlap.log")
    assert embedded_data(page) == build_page_data(analysis, "overlap.log")


def test_hostile_log_name_cannot_break_out_of_the_data_block():
    analysis = make_analysis("M 1 8 0x1000\nF 2 0x1000\n")
    name = "</script><script>alert(1)</script>"
    page = render_html(analysis, name)
    assert "</script><script>alert(1)" not in page
    assert embedded_data(page)["meta"]["name"] == name


def test_inserted_content_is_never_reinterpreted_as_a_token():
    analysis = make_analysis("M 1 8 0x1000\n")
    page = render_html(analysis, "__HEAPTRACE_JS__")
    assert embedded_data(page)["meta"]["name"] == "__HEAPTRACE_JS__"
    assert page.count("heaptrace-data") >= 1


def test_page_of_an_empty_log():
    page, _ = page_for("empty.log")
    assert embedded_data(page)["events"] == []


def test_subsampling_banner_is_in_the_data():
    page, _ = page_for("clean.log", max_events=5)
    meta = embedded_data(page)["meta"]
    assert meta["subsampled"] and any("Large log" in w for w in meta["warnings"])


# --- the template and the script are consistent (useful when editing viewer/) -------------------------------

def test_every_id_used_by_the_script_exists_in_the_template():
    script = (VIEWER_DIR / "viewer.js").read_text(encoding="utf-8")
    template = (VIEWER_DIR / "template.html").read_text(encoding="utf-8")
    used = set(re.findall(r'\$\("([\w-]+)"\)', script)) | set(re.findall(r'getElementById\("([\w-]+)"\)', script))
    defined = set(re.findall(r'\bid="([\w-]+)"', template))
    assert used and not (used - defined), f"ids used by viewer.js but missing from the template: {used - defined}"


def test_template_has_exactly_one_of_each_token_outside_comments():
    template = (VIEWER_DIR / "template.html").read_text(encoding="utf-8")
    without_comments = re.sub(r"<!--.*?-->", "", template, flags=re.S)
    for token in ("__HEAPTRACE_CSS__", "__HEAPTRACE_JS__", "__HEAPTRACE_DATA__"):
        assert without_comments.count(token) == 1
        assert token not in template.split("-->")[0]  # no token in the header comment


@pytest.mark.skipif(shutil.which("node") is None, reason="node missing: viewer.js syntax not checked")
def test_viewer_script_has_valid_syntax():
    done = subprocess.run(["node", "--check", str(VIEWER_DIR / "viewer.js")], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


# --- file and command line -------------------------------------------------------------------------

def test_write_html(tmp_path):
    analysis = analyze(parse_file(str(TRACES / "clean.log")))
    target = tmp_path / "r.html"
    write_html(str(target), analysis, "clean.log")
    assert target.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_write_html_to_an_unwritable_path_raises(tmp_path):
    analysis = make_analysis("")
    with pytest.raises(OSError):
        write_html(str(tmp_path / "absent" / "r.html"), analysis)


def test_cli_html_writes_the_page_and_keeps_report_and_exit_code(capsys, tmp_path):
    target = tmp_path / "report.html"
    code = main([str(TRACES / "leak.log"), "--html", str(target)])
    captured = capsys.readouterr()
    assert code == 1  # leaks: the exit code does not depend on --html
    assert "Leaks: 2 blocks" in captured.out
    assert "report.html" in captured.err
    assert embedded_data(target.read_text(encoding="utf-8"))["summary"]["leak_count"] == 2


def test_cli_html_on_a_clean_log(capsys, tmp_path):
    target = tmp_path / "r.html"
    assert main([str(TRACES / "clean.log"), "--html", str(target)]) == 0
    assert target.exists()


def test_cli_html_unwritable_is_an_error(capsys, tmp_path):
    code = main([str(TRACES / "clean.log"), "--html", str(tmp_path / "absent" / "r.html")])
    captured = capsys.readouterr()
    assert code == 2 and "cannot write" in captured.err
    assert "analysis report" in captured.out  # the text report was still produced


def test_cli_max_events_option(capsys, tmp_path):
    target = tmp_path / "r.html"
    main([str(TRACES / "clean.log"), "--html", str(target), "--max-events", "4"])
    meta = embedded_data(target.read_text(encoding="utf-8"))["meta"]
    assert meta["subsampled"] is True and meta["shown_events"] <= 4


def test_cli_without_html_writes_no_file(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    main([str(TRACES / "clean.log")])
    assert list(tmp_path.iterdir()) == []
