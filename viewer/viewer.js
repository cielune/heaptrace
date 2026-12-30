/*
 * Behaviour of the heaptrace page. No dependencies, no external resources.
 *
 * Data: a JSON object in <script id="heaptrace-data"> (see export.py) with
 * meta, events, blocks, anomalies, series, summary.
 *
 * Principle: the current instant is the index of a displayed event. The heap state
 * after that event = the blocks with alloc_seq <= seq < free_seq.
 */
(function () {
  "use strict";

  var data = JSON.parse(document.getElementById("heaptrace-data").textContent);
  var meta = data.meta;
  var events = data.events;
  var blocks = data.blocks;
  var anomalies = data.anomalies;
  var series = data.series;
  var summary = data.summary;

  var MAX_DRAWN_BLOCKS = 5000;   // beyond this, the bar does not draw every block
  var SIZE_BOUNDS = [16, 64, 256, 1024, 4096, 16384, 65536];  // classes size-0 to size-6, size-7 above
  var SIZE_LABELS = ["≤ 16 B", "≤ 64 B", "≤ 256 B", "≤ 1 KiB", "≤ 4 KiB", "≤ 16 KiB", "≤ 64 KiB", "> 64 KiB"];

  function $(id) { return document.getElementById(id); }
  function hex(n) { return "0x" + n.toString(16); }

  function fmtBytes(n) {
    if (n >= 1048576) { return (n / 1048576).toFixed(1) + " MiB"; }
    if (n >= 1024) { return (n / 1024).toFixed(1) + " KiB"; }
    return n + " B";
  }

  function sizeClass(size) {
    for (var i = 0; i < SIZE_BOUNDS.length; i++) {
      if (size <= SIZE_BOUNDS[i]) { return i; }
    }
    return SIZE_BOUNDS.length;
  }

  function aliveAt(block, seq) {
    return block.alloc_seq <= seq && (block.free_seq === null || seq < block.free_seq);
  }

  // Index of the last displayed event whose seq is <= seq (0 if none).
  function indexAtOrBefore(seq) {
    var lo = 0, hi = events.length - 1, found = 0;
    while (lo <= hi) {
      var mid = (lo + hi) >> 1;
      if (events[mid].seq <= seq) { found = mid; lo = mid + 1; } else { hi = mid - 1; }
    }
    return found;
  }

  function describe(e) {
    var ptr = hex(e.ptr);
    if (e.kind === "M") { return "malloc(" + e.size + ") = " + ptr; }
    if (e.kind === "C") { return "calloc(" + e.nmemb + ", " + e.size + ") = " + ptr; }
    if (e.kind === "R") { return "realloc(" + hex(e.old_ptr) + ", " + e.size + ") = " + ptr; }
    return "free(" + ptr + ")";
  }

  function anomalyClass(a) {
    if (a.info) { return "info"; }
    return a.type === "LEAK" ? "leak" : "error";
  }

  var RANK = { error: 3, leak: 2, info: 1 };

  // ------------------------------------------------------------------ setup

  var blockById = {};
  var globalLo = Infinity, globalHi = 0;
  blocks.forEach(function (b) {
    blockById[b.id] = b;
    if (b.addr < globalLo) { globalLo = b.addr; }
    if (b.addr + b.size > globalHi) { globalHi = b.addr + b.size; }
  });
  if (globalLo === Infinity) { globalLo = 0; }

  var anomaliesBySeq = {};
  anomalies.forEach(function (a) {
    (anomaliesBySeq[a.seq] = anomaliesBySeq[a.seq] || []).push(a);
  });

  var current = 0;
  var selectedId = null;
  var timer = null;
  var items = [];
  var previousItem = null;

  // ------------------------------------------------------------------ header

  function buildHeader() {
    var parts = [meta.name || "log",
                 meta.format_version === null ? "header missing" : "format v" + meta.format_version + ", pid " + meta.pid,
                 meta.event_count + " events" + (meta.subsampled ? " (" + meta.shown_events + " shown)" : ""),
                 "alignment " + meta.align];
    var line2 = "peak: " + fmtBytes(summary.peak_bytes) +
      (summary.peak_seq === null ? "" : " at seq " + summary.peak_seq) +
      "; leaks: " + summary.leak_count + " (" + fmtBytes(summary.leak_bytes) + ")" +
      "; anomalies: " + summary.anomaly_count;
    $("meta").textContent = parts.join(" · ") + "\n" + line2;
    $("meta").style.whiteSpace = "pre-line";

    meta.warnings.forEach(function (w) {
      var div = document.createElement("div");
      div.className = "banner";
      div.textContent = w;
      $("banners").appendChild(div);
    });
  }

  function buildLegend() {
    var legend = $("legend");
    SIZE_LABELS.forEach(function (label, i) {
      var item = document.createElement("span");
      var swatch = document.createElement("span");
      swatch.className = "swatch size-" + i;
      item.appendChild(swatch);
      item.appendChild(document.createTextNode(label));
      legend.appendChild(item);
    });
    var hole = document.createElement("span");
    hole.textContent = "light background = hole";
    legend.appendChild(hole);
  }

  // ------------------------------------------------------------------ event list

  function buildEventList() {
    var list = $("events");
    var fragment = document.createDocumentFragment();
    events.forEach(function (e, i) {
      var li = document.createElement("li");
      li.dataset.index = String(i);
      li.textContent = "#" + e.seq + " " + describe(e);
      var marks = anomaliesBySeq[e.seq];
      if (marks) {
        var best = marks.reduce(function (acc, a) {
          return RANK[anomalyClass(a)] > RANK[acc] ? anomalyClass(a) : acc;
        }, "info");
        li.className = best;
        var badge = document.createElement("span");
        badge.className = "badge";
        badge.textContent = marks.map(function (a) { return a.type; }).join(", ");
        badge.title = marks.map(function (a) { return a.message; }).join("\n");
        li.appendChild(badge);
      }
      items.push(li);
      fragment.appendChild(li);
    });
    list.appendChild(fragment);
    list.addEventListener("click", function (ev) {
      var li = ev.target.closest("li");
      if (li) { goTo(Number(li.dataset.index)); }
    });
  }

  function scrollListTo(li) {
    var list = $("events");
    var top = li.offsetTop, bottom = top + li.offsetHeight;
    if (top < list.scrollTop) { list.scrollTop = top; }
    else if (bottom > list.scrollTop + list.clientHeight) { list.scrollTop = bottom - list.clientHeight; }
  }

  // ------------------------------------------------------------------ address bar

  function drawBar(seq) {
    var alive = blocks.filter(function (b) { return aliveAt(b, seq); });
    var lo = globalLo, hi = globalHi;
    if ($("zoom").checked && alive.length > 0) {
      lo = Infinity; hi = 0;
      alive.forEach(function (b) {
        if (b.addr < lo) { lo = b.addr; }
        if (b.addr + b.size > hi) { hi = b.addr + b.size; }
      });
    }
    var span = Math.max(hi - lo, 1);

    var bar = $("bar");
    bar.textContent = "";
    var fragment = document.createDocumentFragment();
    var liveBytes = 0;
    alive.forEach(function (b, i) {
      liveBytes += b.size;
      if (i >= MAX_DRAWN_BLOCKS) { return; }
      var div = document.createElement("div");
      div.className = "block size-" + sizeClass(b.size) + (b.id === selectedId ? " selected" : "");
      div.style.left = ((b.addr - lo) / span * 100) + "%";
      div.style.width = (Math.max(b.size, 1) / span * 100) + "%";
      div.dataset.id = String(b.id);
      div.title = hex(b.addr) + " · " + b.size + " B · allocated at seq " + b.alloc_seq;
      fragment.appendChild(div);
    });
    bar.appendChild(fragment);

    $("axis-lo").textContent = hex(lo);
    $("axis-hi").textContent = hex(hi);
    $("status").textContent = "Live blocks: " + alive.length + " · live bytes: " + liveBytes;
    $("bar-note").textContent = alive.length > MAX_DRAWN_BLOCKS
      ? "Only the first " + MAX_DRAWN_BLOCKS + " blocks are drawn (" + alive.length + " live)."
      : "";
  }

  // ------------------------------------------------------------------ block detail

  function drawDetail(seq) {
    var box = $("detail");
    var b = selectedId === null ? null : blockById[selectedId];
    if (!b) { box.textContent = "Click a block in the bar."; return; }
    var origin = { M: "malloc", C: "calloc", R: "realloc" }[b.kind] || b.kind;
    var lines = [
      "Address: " + hex(b.addr),
      "Requested size: " + b.size + " B",
      "Allocated at seq: " + b.alloc_seq + " (" + origin + ")",
      "Freed at seq: " + (b.free_seq === null ? "never (still live at the end of the log)" : b.free_seq)
    ];
    if (b.resize) {
      var from = blockById[b.resize_of];
      lines.push("Realloc " + (b.resize === "in_place" ? "in place" : "with move") +
                 (from ? " from block " + hex(from.addr) + " (" + from.size + " B)" : ""));
    }
    lines.push("At the current instant (seq " + seq + "): " +
               (aliveAt(b, seq) ? "live" : (b.alloc_seq > seq ? "not yet allocated" : "freed")));
    box.textContent = lines.join("\n");
    box.style.whiteSpace = "pre-line";
  }

  // ------------------------------------------------------------------ chart

  var chart = { ready: false };

  function svgEl(name, attrs) {
    var el = document.createElementNS("http://www.w3.org/2000/svg", name);
    Object.keys(attrs).forEach(function (k) { el.setAttribute(k, attrs[k]); });
    return el;
  }

  function buildChart() {
    var svg = $("chart");
    var W = 600, H = 150, padX = 4, padTop = 16, padBottom = 4;
    if (series.length === 0) { return; }
    var seqMin = events[0].seq, seqMax = events[events.length - 1].seq;
    var maxBytes = Math.max(summary.peak_bytes, 1);

    function x(seq) { return seqMax === seqMin ? W / 2 : padX + (seq - seqMin) / (seqMax - seqMin) * (W - 2 * padX); }
    function y(v) { return H - padBottom - v / maxBytes * (H - padTop - padBottom); }

    var points = series.map(function (p) { return x(p.seq).toFixed(1) + "," + y(p.live_bytes).toFixed(1); });
    svg.appendChild(svgEl("polyline", { "class": "line", points: points.join(" ") }));

    if (summary.peak_seq !== null) {
      var px = x(summary.peak_seq);
      svg.appendChild(svgEl("circle", { "class": "peak", cx: px, cy: y(summary.peak_bytes), r: 3 }));
      var label = svgEl("text", { x: px > W / 2 ? px - 6 : px + 6, y: 10, "text-anchor": px > W / 2 ? "end" : "start" });
      label.textContent = "peak: " + fmtBytes(summary.peak_bytes) + " (seq " + summary.peak_seq + ")";
      svg.appendChild(label);
    }

    var cursor = svgEl("line", { "class": "cursor", x1: 0, x2: 0, y1: 0, y2: H });
    svg.appendChild(cursor);

    svg.addEventListener("click", function (ev) {
      var rect = svg.getBoundingClientRect();
      var vx = (ev.clientX - rect.left) / rect.width * W;
      var seq = seqMin + (vx - padX) / (W - 2 * padX) * (seqMax - seqMin);
      goTo(indexAtOrBefore(Math.round(seq)));
    });

    chart = { ready: true, x: x, cursor: cursor, H: H };
  }

  function drawCursor(seq) {
    if (!chart.ready) { return; }
    var cx = chart.x(seq);
    chart.cursor.setAttribute("x1", cx);
    chart.cursor.setAttribute("x2", cx);
  }

  // ------------------------------------------------------------------ anomalies

  function buildAnomalies() {
    var list = $("anomalies");
    if (anomalies.length === 0) {
      var none = document.createElement("li");
      none.textContent = "No anomalies or leaks.";
      none.style.cursor = "default";
      list.appendChild(none);
      return;
    }
    anomalies.forEach(function (a) {
      var li = document.createElement("li");
      li.className = anomalyClass(a);
      li.dataset.seq = String(a.seq);
      li.textContent = "seq " + a.seq + " : " + a.type + " at " + hex(a.addr) + " : " + a.message;
      list.appendChild(li);
    });
    list.addEventListener("click", function (ev) {
      var li = ev.target.closest("li");
      if (li && li.dataset.seq !== undefined) { goTo(indexAtOrBefore(Number(li.dataset.seq))); }
    });
  }

  // ------------------------------------------------------------------ navigation

  function render() {
    var e = events[current];
    $("slider").value = String(current);
    $("position").textContent = "Event " + (current + 1) + " / " + events.length +
      " (seq " + e.seq + ") : " + describe(e);

    if (previousItem) { previousItem.classList.remove("current"); }
    previousItem = items[current];
    previousItem.classList.add("current");
    scrollListTo(previousItem);

    drawBar(e.seq);
    drawDetail(e.seq);
    drawCursor(e.seq);
  }

  function goTo(index) {
    current = Math.max(0, Math.min(events.length - 1, index));
    render();
  }

  function setPlaying(on) {
    if (timer !== null) { clearInterval(timer); timer = null; }
    $("btn-play").textContent = on ? "Pause" : "Play";
    if (!on) { return; }
    if (current >= events.length - 1) { goTo(0); }
    timer = setInterval(function () {
      goTo(current + 1);
      if (current >= events.length - 1) { setPlaying(false); }
    }, 1000 / Number($("speed").value));
  }

  function init() {
    buildHeader();
    buildLegend();
    buildAnomalies();

    if (events.length === 0) {
      $("position").textContent = "No events in the log.";
      ["btn-prev", "btn-play", "btn-next", "speed", "slider", "zoom"].forEach(function (id) { $(id).disabled = true; });
      return;
    }

    buildEventList();
    buildChart();

    $("slider").max = String(events.length - 1);
    $("slider").addEventListener("input", function () { goTo(Number(this.value)); });
    $("btn-prev").addEventListener("click", function () { goTo(current - 1); });
    $("btn-next").addEventListener("click", function () { goTo(current + 1); });
    $("btn-play").addEventListener("click", function () { setPlaying(timer === null); });
    $("speed").addEventListener("change", function () { if (timer !== null) { setPlaying(true); } });
    $("zoom").addEventListener("change", function () { drawBar(events[current].seq); });

    $("bar").addEventListener("click", function (ev) {
      var block = ev.target.closest(".block");
      selectedId = block ? Number(block.dataset.id) : null;
      drawBar(events[current].seq);
      drawDetail(events[current].seq);
    });

    document.addEventListener("keydown", function (ev) {
      if (["INPUT", "SELECT", "TEXTAREA"].indexOf(ev.target.tagName) !== -1) { return; }
      if (ev.key === "ArrowLeft") { goTo(current - 1); }
      if (ev.key === "ArrowRight") { goTo(current + 1); }
    });

    goTo(0);
  }

  init();
})();
