"""Task 11: data sent to the page (JSON object, subsampling beyond 20,000 events)."""
import json
import random

import pytest

from heaptrace_analyze import export
from heaptrace_analyze.analysis import analyze
from heaptrace_analyze.export import MAX_EVENTS, build_page_data, select_event_indices, to_json
from heaptrace_analyze.parser import parse_file, parse_text

from conftest import TRACES, make_analysis


def trace_data(name, **kwargs):
    analysis = analyze(parse_file(str(TRACES / name)))
    return build_page_data(analysis, name, **kwargs)


# --- structure ----------------------------------------------------------------------

def test_top_level_keys():
    data = trace_data("clean.log")
    assert set(data) == {"meta", "events", "blocks", "anomalies", "series", "summary"}


def test_data_is_plain_json():
    data = trace_data("overlap.log")
    assert json.loads(json.dumps(data)) == data


def test_meta():
    meta = trace_data("leak.log")["meta"]
    assert meta["name"] == "leak.log"
    assert (meta["format_version"], meta["pid"]) == (1, 303)
    assert (meta["event_count"], meta["shown_events"], meta["subsampled"]) == (4, 4, False)
    assert meta["align"] == 16 and meta["warnings"] == []


def test_events_carry_only_their_own_fields():
    events = trace_data("clean.log")["events"]
    assert events[0] == {"seq": 1, "kind": "M", "ptr": 0x1000, "size": 100}
    assert events[1] == {"seq": 2, "kind": "C", "ptr": 0x1070, "size": 8, "nmemb": 10}
    assert events[3] == {"seq": 4, "kind": "R", "ptr": 0x1070, "size": 128, "old_ptr": 0x1070}
    assert events[5] == {"seq": 6, "kind": "F", "ptr": 0}


def test_blocks_have_their_lifetime():
    blocks = trace_data("leak.log")["blocks"]
    assert [(b["addr"], b["size"], b["alloc_seq"], b["free_seq"]) for b in blocks] == [
        (0x1000, 32, 1, None),  # leak: never freed
        (0x1100, 128, 2, 4),
        (0x1200, 64, 3, None),
    ]


def test_blocks_carry_realloc_links():
    blocks = trace_data("realloc_cases.log")["blocks"]
    in_place = [b for b in blocks if b["resize"] == "in_place"]
    moved = [b for b in blocks if b["resize"] == "moved"]
    assert len(in_place) == 1 and len(moved) == 1
    assert moved[0]["resize_of"] == in_place[0]["id"]


def test_anomalies_format():
    anomalies = trace_data("zero_size.log")["anomalies"]
    assert set(anomalies[0]) == {"type", "seq", "addr", "message", "info"}
    assert all(a["info"] for a in anomalies)
    leaks = trace_data("leak.log")["anomalies"]
    assert [(a["type"], a["seq"], a["info"]) for a in leaks] == [("LEAK", 1, False), ("LEAK", 3, False)]


def test_series_and_summary():
    data = trace_data("leak.log")
    assert [p["seq"] for p in data["series"]] == [1, 2, 3, 4]
    assert set(data["series"][0]) == {"seq", "live_bytes", "live_blocks", "extent", "utilization", "fragmentation"}
    s = data["summary"]
    assert (s["peak_bytes"], s["peak_seq"], s["peak_blocks"]) == (224, 3, 3)
    assert (s["leak_count"], s["leak_bytes"], s["anomaly_count"]) == (2, 96, 0)
    assert s["counts"] == {"M": 3, "C": 0, "R": 0, "F": 1}


def test_empty_log():
    data = trace_data("empty.log")
    assert data["events"] == [] and data["blocks"] == [] and data["series"] == []
    assert data["summary"]["peak_seq"] is None


def test_log_warnings_become_a_banner():
    data = trace_data("malformed.log")
    assert any("5 log line(s)" in w for w in data["meta"]["warnings"])


# --- safety of the insertion into the page ---------------------------------------------------------

def test_to_json_is_safe_inside_a_script_tag():
    analysis = make_analysis("M 1 8 0x1000\n")
    data = build_page_data(analysis, "</script><script>alert('é')</script><!--")
    text = to_json(data)
    assert "<" not in text and text.isascii()
    assert json.loads(text)["meta"]["name"] == "</script><script>alert('é')</script><!--"


# --- subsampling (8.7) --------------------------------------------------------------------

def random_log(n, seed=1):
    """Valid log of n events (random malloc/free), with an invalid free at the end."""
    rng = random.Random(seed)
    live, lines, addr = [], ["# heaptrace v1 pid=1"], 0x10000
    for seq in range(1, n + 1):
        if live and rng.random() < 0.5:
            lines.append(f"F {seq} 0x{live.pop(rng.randrange(len(live))):x}")
        else:
            addr += 0x1000
            live.append(addr)
            lines.append(f"M {seq} {rng.choice([16, 100, 4000])} 0x{addr:x}")
    lines.append(f"F {n + 1} 0x1234")  # INVALID_FREE
    return "\n".join(lines) + "\n"


def test_default_threshold_is_20000():
    assert MAX_EVENTS == 20_000


def test_log_at_the_limit_is_not_subsampled():
    analysis = analyze(parse_text(random_log(199)))  # 200 events
    data = build_page_data(analysis, max_events=200)
    assert data["meta"]["subsampled"] is False and len(data["events"]) == 200
    assert data["meta"]["warnings"] == []


def test_subsampled_view_is_bounded_and_warns():
    analysis = analyze(parse_text(random_log(3000)))
    data = build_page_data(analysis, max_events=500)
    meta = data["meta"]
    assert meta["subsampled"] is True
    assert meta["event_count"] == 3001 and meta["shown_events"] == len(data["events"]) <= 500
    assert any("Large log" in w and "3001" in w for w in meta["warnings"])


def test_subsampled_view_keeps_first_last_peak_and_anomaly_events():
    analysis = analyze(parse_text(random_log(3000)))
    data = build_page_data(analysis, max_events=500)
    shown = [e["seq"] for e in data["events"]]
    assert shown == sorted(shown)
    assert shown[0] == 1 and shown[-1] == 3001
    assert analysis.summary.peak_seq in shown
    invalid = [a for a in data["anomalies"] if a["type"] == "INVALID_FREE"]
    assert invalid and all(a["seq"] in shown for a in invalid)


def test_subsampled_state_matches_the_full_state_at_every_shown_instant():
    """The property that matters: at every shown time, the remaining live blocks
    are exactly those of the full log (only invisible blocks are removed)."""
    analysis = analyze(parse_text(random_log(2000, seed=7)))
    full = build_page_data(analysis, max_events=10**9)
    sub = build_page_data(analysis, max_events=300)
    assert len(sub["blocks"]) < len(full["blocks"])

    def alive(blocks, seq):
        return {b["id"] for b in blocks if b["alloc_seq"] <= seq and (b["free_seq"] is None or seq < b["free_seq"])}

    for event in sub["events"]:
        assert alive(sub["blocks"], event["seq"]) == alive(full["blocks"], event["seq"])


def test_select_event_indices_is_bounded_for_a_big_log():
    analysis = analyze(parse_text(random_log(60_000)))
    indices = select_event_indices(analysis)  # default threshold: 20,000
    assert len(indices) <= MAX_EVENTS and indices == sorted(set(indices))
    assert indices[0] == 0 and indices[-1] == len(analysis.events) - 1


def test_many_anomalies_are_capped(monkeypatch):
    monkeypatch.setattr(export, "MAX_ANOMALIES", 5)
    body = "M 1 16 0x1000\nF 2 0x1000\n" + "".join(f"F {3 + i} 0x1000\n" for i in range(20))
    data = build_page_data(make_analysis(body))
    assert len(data["anomalies"]) == 5
    assert any("20 anomalies" in w for w in data["meta"]["warnings"])


def test_huge_addresses_trigger_a_precision_warning():
    data = build_page_data(make_analysis("M 1 16 0xfffffffffff00000\nF 2 0xfffffffffff00000\n"))
    assert any("2^53" in w for w in data["meta"]["warnings"])


def test_invalid_max_events():
    with pytest.raises(ValueError):
        build_page_data(make_analysis(""), max_events=0)
