#!/usr/bin/env node
/*
 * Automated checks of the visualization pages in a real browser
 * (checklist: slider, playback, block click, jump to an anomaly, chart,
 * large log).
 *
 * Mostly useful after changing viewer/: rerunning this script tells you whether a
 * feature stopped working. It relies on the ids in viewer/template.html
 * (and on the "block" class of the bar blocks and "current" on the current row).
 *
 * Usage (puppeteer-core and an installed Chrome or Edge; the directory must be a
 * regular local path, not a network share):
 *
 *     npm install puppeteer-core
 *     CHROME_PATH="/path/to/chrome" node check_page.js <pages-dir>
 *
 * <pages-dir> contains .html files produced by
 * `heaptrace analyze <log> --html <file>`. Each page is compared with the
 * data it embeds. Exit code 0 if everything passes, 1 otherwise.
 */
"use strict";

const fs = require("fs");
const path = require("path");
const { pathToFileURL } = require("url");
const puppeteer = require("puppeteer-core");

const CHROME = process.env.CHROME_PATH ||
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";

let failures = 0;
let checks = 0;

function check(ok, label, detail) {
  checks++;
  if (!ok) { failures++; }
  console.log("  " + (ok ? "ok    " : "FAIL  ") + label + (!ok && detail ? " : " + detail : ""));
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function readState(page) {
  return page.evaluate(() => {
    const pos = document.getElementById("position").textContent;
    const m = /Event (\d+) \/ (\d+) \(seq (\d+)\)/.exec(pos);
    const status = document.getElementById("status").textContent;
    const s = /Live blocks: (\d+) · live bytes: (\d+)/.exec(status);
    const current = document.querySelectorAll("#events li.current");
    return {
      position: pos,
      index: m ? Number(m[1]) - 1 : null,
      total: m ? Number(m[2]) : null,
      seq: m ? Number(m[3]) : null,
      aliveBlocks: s ? Number(s[1]) : null,
      aliveBytes: s ? Number(s[2]) : null,
      drawn: document.querySelectorAll("#bar .block").length,
      currentRows: current.length,
      currentRowIndex: current.length === 1 ? Number(current[0].dataset.index) : null,
      slider: Number(document.getElementById("slider").value),
      axisLo: document.getElementById("axis-lo").textContent,
      axisHi: document.getElementById("axis-hi").textContent,
      cursorX: (document.querySelector("#chart .cursor") || { getAttribute: () => null }).getAttribute("x1"),
    };
  });
}

// Moves the slider through the HTML range input, as a user would.
async function setSlider(page, value) {
  await page.evaluate((v) => {
    const s = document.getElementById("slider");
    s.value = String(v);
    s.dispatchEvent(new Event("input", { bubbles: true }));
  }, value);
}

function expectedAlive(data, seq) {
  const alive = data.blocks.filter((b) => b.alloc_seq <= seq && (b.free_seq === null || seq < b.free_seq));
  return { count: alive.length, bytes: alive.reduce((a, b) => a + b.size, 0), blocks: alive };
}

async function checkPage(browser, file) {
  console.log("\n" + path.basename(file));
  const page = await browser.newPage();
  const problems = [];
  const external = [];
  page.on("pageerror", (e) => problems.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error") { problems.push(m.text()); } });
  page.on("request", (r) => {
    const u = r.url();
    if (!u.startsWith("file:") && !u.startsWith("data:") && !u.startsWith("about:")) { external.push(u); }
  });
  await page.setViewport({ width: 1280, height: 900 });
  await page.goto(pathToFileURL(file).href);

  const data = await page.evaluate(() => JSON.parse(document.getElementById("heaptrace-data").textContent));
  const n = data.events.length;

  check(problems.length === 0, "no JavaScript or console errors", problems.join(" | "));
  check(external.length === 0, "no external requests", external.join(", "));

  // Banner: present if and only if the view is subsampled (or another warning applies)
  const banners = await page.$$eval("#banners .banner", (els) => els.map((e) => e.textContent));
  check(banners.length === data.meta.warnings.length, "banners = warnings in the data",
    banners.length + " shown, " + data.meta.warnings.length + " expected");
  if (data.meta.subsampled) {
    check(/large/i.test(banners.join(" ")) && n <= 20000, "large log: warning banner and at most 20000 events",
      n + " events");
  }

  // Anomaly list
  const anomalyRows = await page.$$eval("#anomalies li", (els) => els.length);
  check(anomalyRows === Math.max(1, data.anomalies.length), "anomaly list is complete",
    anomalyRows + " rows for " + data.anomalies.length + " anomalies");

  if (n === 0) {
    const disabled = await page.$eval("#slider", (e) => e.disabled);
    check(disabled, "empty log: controls disabled");
    await page.close();
    return;
  }

  const rows = await page.$$eval("#events li", (els) => els.length);
  check(rows === n, "one row per event in the list", rows + " rows, " + n + " events");

  // Chart
  const chart = await page.evaluate(() => ({
    line: !!document.querySelector("#chart polyline"),
    peak: !!document.querySelector("#chart .peak"),
  }));
  check(chart.line === (data.series.length > 0), "chart: live bytes curve");
  check(chart.peak === (data.summary.peak_seq !== null), "chart: peak marked");

  // Initial state
  let st = await readState(page);
  check(st.index === 0 && st.total === n && st.currentRows === 1 && st.currentRowIndex === 0,
    "initial state: first event, a single highlighted row");

  // Time slider: state matches the data at each tested instant
  const step = Math.max(1, Math.floor(n / (n > 2000 ? 150 : n)));
  let badState = null;
  let cursorMoves = new Set();
  const overlaps = data.anomalies.some((a) => a.type === "OVERLAP");
  for (let i = 0; i < n; i += step) {
    await setSlider(page, i);
    st = await readState(page);
    const exp = expectedAlive(data, data.events[i].seq);
    if (st.index !== i || st.seq !== data.events[i].seq) { badState = "instant " + i + ": " + st.position; break; }
    if (st.currentRows !== 1 || st.currentRowIndex !== i) { badState = "instant " + i + ": highlighted row " + st.currentRowIndex; break; }
    if (st.aliveBlocks !== exp.count || st.aliveBytes !== exp.bytes) {
      badState = "instant " + i + ": " + st.aliveBlocks + " blocks/" + st.aliveBytes + " B instead of " + exp.count + "/" + exp.bytes; break;
    }
    if (st.drawn !== Math.min(exp.count, 5000)) { badState = "instant " + i + ": " + st.drawn + " blocks drawn"; break; }
    cursorMoves.add(st.cursorX);
  }
  check(badState === null, "slider: state (live blocks, bytes, highlighted row) matches the data", badState);
  if (n > 1 && data.series.length > 0) {
    check(cursorMoves.size > 1, "chart: the current-instant marker moves");
  }

  // Bar: proportional positions, within [0, 100] %, no overlap unless there is an OVERLAP anomaly
  const peakIndex = Math.max(0, data.events.findIndex((e) => e.seq === data.summary.peak_seq));
  await setSlider(page, peakIndex);
  const geometry = await page.$$eval("#bar .block", (els) => els.map((e) => ({
    left: parseFloat(e.style.left), width: parseFloat(e.style.width), id: Number(e.dataset.id),
  })));
  geometry.sort((a, b) => a.left - b.left);
  // The browser rounds percentages: tolerance of 0.001 percentage point.
  const EPS = 1e-3;
  let geomOk = geometry.every((g) => g.left >= -EPS && g.left + g.width <= 100 + EPS);
  if (!overlaps) {
    for (let i = 1; i < geometry.length; i++) {
      if (geometry[i - 1].left + geometry[i - 1].width > geometry[i].left + EPS) { geomOk = false; }
    }
  }
  check(geomOk, "address bar: blocks within bounds and no visual overlap", JSON.stringify(geometry.slice(0, 6)));

  // Scale fitted to live blocks (checkbox)
  const aliveAtPeak = expectedAlive(data, data.events[peakIndex].seq).blocks;
  if (aliveAtPeak.length > 0) {
    await page.click("#zoom");
    st = await readState(page);
    const lo = Math.min(...aliveAtPeak.map((b) => b.addr));
    const hi = Math.max(...aliveAtPeak.map((b) => b.addr + b.size));
    check(st.axisLo === "0x" + lo.toString(16) && st.axisHi === "0x" + hi.toString(16),
      "\"fit scale\" checkbox: axis bounds = live blocks", st.axisLo + " " + st.axisHi);
    await page.click("#zoom");
  }

  // Block click: address, size, allocation and free seq
  if (aliveAtPeak.length > 0) {
    const target = await page.$("#bar .block");
    const id = await target.evaluate((e) => Number(e.dataset.id));
    const block = data.blocks.find((b) => b.id === id);
    // click() on the element: also works when blocks overlap (OVERLAP anomaly)
    await target.evaluate((e) => e.click());
    const detail = await page.$eval("#detail", (e) => e.textContent);
    check(detail.includes("Address: 0x" + block.addr.toString(16)) &&
          detail.includes("Requested size: " + block.size + " B") &&
          detail.includes("Allocated at seq: " + block.alloc_seq) &&
          detail.includes("Freed at seq: " + (block.free_seq === null ? "never" : block.free_seq)),
      "block click: address, size, allocation and free seq", detail.replace(/\n/g, " | "));
    const selected = await page.$$eval("#bar .block.selected", (els) => els.length);
    check(selected === 1, "block click: the block is marked selected");
  } else {
    console.log("  (no live block at the peak: block click not tested)");
  }

  // Previous / next buttons and keyboard
  await setSlider(page, 0);
  if (n > 2) {
    await page.click("#btn-next");
    st = await readState(page);
    check(st.index === 1, "Next button");
    await page.click("#btn-next");
    await page.click("#btn-prev");
    st = await readState(page);
    check(st.index === 1, "Previous button");
    await page.keyboard.press("ArrowRight");
    st = await readState(page);
    check(st.index === 2, "keyboard right arrow");
    await page.click("#btn-prev");
    await page.click("#btn-prev");
    await page.click("#btn-prev");
    st = await readState(page);
    check(st.index === 0, "Previous stops at the first event");
  }

  // Playback
  if (n > 3) {
    await setSlider(page, 0);
    await page.select("#speed", "100");
    await page.click("#btn-play");
    const label = await page.$eval("#btn-play", (e) => e.textContent);
    await sleep(Math.min(600, 40 + n * 12));
    st = await readState(page);
    check(label === "Pause" && st.index > 0, "playback: the button switches to Pause and the instant advances", label + ", index " + st.index);
    if (st.index < n - 1) {
      await page.click("#btn-play");
      const stopped = await readState(page);
      await sleep(150);
      const later = await readState(page);
      check(later.index === stopped.index, "playback: Pause stops the advance");
    }
  }

  // Jump to an anomaly from the list
  const items = await page.$$("#anomalies li[data-seq]");
  if (items.length > 0) {
    let jumpOk = true, detailBad = "";
    for (let k = 0; k < Math.min(items.length, 8); k++) {
      const seq = Number(await items[k].evaluate((e) => e.dataset.seq));
      await items[k].click();
      st = await readState(page);
      const expectedIndex = data.events.reduce((acc, e, i) => (e.seq <= seq ? i : acc), 0);
      if (st.index !== expectedIndex || st.currentRows !== 1) { jumpOk = false; detailBad = "anomaly seq " + seq + ": index " + st.index + " instead of " + expectedIndex; break; }
    }
    check(jumpOk, "anomaly click: jump to the related event", detailBad);
  }

  // Anomaly marking in the event list (non-subsampled logs)
  if (!data.meta.subsampled) {
    const marks = await page.$$eval("#events li", (els) => els.map((e) => ({ seq: e.textContent.match(/^#(\d+)/)[1], cls: e.className })));
    const errorSeqs = new Set(data.anomalies.filter((a) => !a.info && a.type !== "LEAK").map((a) => String(a.seq)));
    const marked = marks.filter((m) => /\berror\b/.test(m.cls)).map((m) => m.seq);
    check(errorSeqs.size === new Set(marked).size && [...errorSeqs].every((s) => marked.includes(s)),
      "events with anomalies are marked in the list", "marked " + marked.join(",") + " expected " + [...errorSeqs].join(","));
    const leakSeqs = new Set(data.anomalies.filter((a) => a.type === "LEAK").map((a) => String(a.seq)));
    const leakMarked = marks.filter((m) => /\bleak\b/.test(m.cls) || /\berror\b/.test(m.cls)).map((m) => m.seq);
    check([...leakSeqs].every((s) => leakMarked.includes(s)), "leaks marked on the allocation event");
  }

  // Chart click
  if (data.series.length > 0 && n > 3) {
    const box = await (await page.$("#chart")).boundingBox();
    await page.mouse.click(box.x + box.width * 0.5, box.y + box.height * 0.5);
    st = await readState(page);
    check(st.index > 0 && st.index < n - 1, "chart click: jump to an intermediate instant", "index " + st.index);
  }

  await page.close();
}

async function checkReactivity(browser, file) {
  console.log("\nResponsiveness: " + path.basename(file));
  const page = await browser.newPage();
  await page.setViewport({ width: 1280, height: 900 });
  await page.goto(pathToFileURL(file).href);
  const n = await page.$$eval("#events li", (els) => els.length);
  const steps = 300;
  await setSlider(page, Math.floor(n / 2));
  const ms = await page.evaluate(async (count) => {
    const s = document.getElementById("slider");
    const start = performance.now();
    for (let i = 0; i < count; i++) {
      s.value = String(Number(s.value) + 1);
      s.dispatchEvent(new Event("input", { bubbles: true }));
    }
    return performance.now() - start;
  }, steps);
  const perStep = ms / steps;
  check(perStep < 50, "responsiveness: " + perStep.toFixed(1) + " ms per step over " + n + " events (threshold 50 ms)");
  await page.close();
}

(async () => {
  const dir = process.argv[2];
  if (!dir || !fs.existsSync(dir)) {
    console.error("usage: node check_page.js <pages-dir>");
    process.exit(2);
  }
  const files = fs.readdirSync(dir).filter((f) => f.endsWith(".html")).sort().map((f) => path.join(dir, f));
  if (files.length === 0) { console.error("no .html page in " + dir); process.exit(2); }

  const browser = await puppeteer.launch({ executablePath: CHROME, headless: true, args: ["--no-sandbox"] });
  try {
    for (const file of files) { await checkPage(browser, file); }
    for (const file of files) {
      if (path.basename(file).startsWith("big")) { await checkReactivity(browser, file); }
    }
  } finally {
    await browser.close();
  }
  console.log("\n" + (checks - failures) + " check(s) passed, " + failures + " failed");
  process.exit(failures === 0 ? 0 : 1);
})().catch((e) => { console.error(e); process.exit(2); });
