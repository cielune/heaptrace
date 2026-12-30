# heaptrace

**heaptrace** is a debugging tool for memory allocators written in C. It records a program's calls to `malloc`, `calloc`, `realloc` and `free` (through `LD_PRELOAD`, without modifying the program), replays the recording to rebuild the heap state, detects invariant violations (overlap, double free, misaligned address, leak...) and produces a text report and an HTML page to browse the history.

Target audience: students writing their own allocator who want to see what it actually does, without reading a pointer dump by hand.

![The visualization page](docs/viewer.png)

> Positioning: heaptrace checks the invariants of a user-written allocator from what it returns to the program, and replays the heap history in an offline page. This differs from [heaptrack](https://github.com/KDE/heaptrack) and [bytehound](https://github.com/koute/bytehound), which profile memory consumption by call site, and from [villoc](https://github.com/wapiflapi/villoc), which visualizes glibc heaps for exploit analysis.

## Installation

Requirements: Linux x86-64 with glibc, `gcc`, `make`, Python 3.10 or later. The analyzer has no dependencies; `pytest` is only needed for the tests.

```sh
sudo apt install build-essential python3 python3-venv   # Debian, Ubuntu
git clone <this repository> && cd heaptrace
make                                                     # builds build/libheaptrace.so and the test programs
python3 -m venv .venv && .venv/bin/pip install pytest   # for make test (optional)
```

## Usage

```sh
# 1. Trace a program (glibc by default)
bin/heaptrace run -- ./tests/programs/leak

# ... or trace your own allocation library
bin/heaptrace run --alloc ./libmalloc.so --out trace.log -- ./my_program arg1 arg2

# 2. Analyze the log
bin/heaptrace analyze heaptrace.log

# 3. Visualization page (single file, works offline)
bin/heaptrace analyze heaptrace.log --html report.html
```

Example report (from the log `tests/traces/leak.log`):

```
Events: 4 (M=3 C=0 R=0 F=1)
Memory (requested sizes, as seen by the program):
  peak live bytes: 224 bytes at seq 3, in 3 blocks
  live blocks at end of log: 2 (96 bytes)
  external fragmentation: mean 0.091, maximum 0.364 (at seq 3)
Leaks: 2 blocks, 96 bytes not freed
  seq 1: LEAK at 0x1000: block 0x1000 of 32 bytes allocated at seq 1 never freed
  seq 3: LEAK at 0x1200: block 0x1200 of 64 bytes allocated at seq 3 never freed
Anomalies: none
Result: 0 anomalies and 2 leaks (exit code 1)
```

### `heaptrace run [--alloc <lib.so>] [--out <file>] -- <program> [args...]`

| Option | Purpose |
|---|---|
| `--alloc <lib.so>` | allocation library to trace (default: glibc) |
| `--out <file>` | log file to write (default: `heaptrace.log`) |

The exit code is that of the traced program (128 + n if it is killed by signal n; 2 for a usage error; 127 if the program is not found).

### `heaptrace analyze <log> [options]`

| Option | Purpose |
|---|---|
| `--strict` | stop at the first malformed line (otherwise: a warning with its line number, and the line is ignored) |
| `--align <n>` | expected address alignment, in bytes (default 16) |
| `--html <file>` | write the visualization page |
| `--limit <n>` | maximum number of anomalies, leaks and warnings shown (default 20) |
| `--max-events <n>` | above this, the page subsamples the view and says so (default 20,000) |

Exit code: **0** no anomaly and no leak, **1** at least one anomaly or leak, **2** usage error, unreadable file or invalid log.

### What is detected

| Anomaly | Condition |
|---|---|
| `OVERLAP` | a new or grown block overlaps a live block |
| `DOUBLE_FREE` | `free` of an address that was already freed and not reallocated since |
| `INVALID_FREE` | `free` of an address that was never returned, or that lies inside a block |
| `MISALIGNED` | returned address is not a multiple of the alignment (`--align`) |
| `LEAK` | block still live at the end of the log |
| `INFO_ZERO_SIZE` | `malloc(0)`, `realloc(p, 0)`: informational, not an error (implementation-defined behavior) |

A `realloc` is treated as freeing the old block followed by allocating the new one, distinguishing an in-place resize from a move. Metrics: live bytes and blocks, peak, address extent, utilization, external fragmentation (1 - largest hole / sum of holes).

## Architecture

```
  C program under test
        │ calls malloc / free / calloc / realloc
        ▼
  libheaptrace.so   (LD_PRELOAD, loaded first)
        │ 1. forwards the call to the next allocator (dlsym RTLD_NEXT)
        │ 2. writes a line to the log
        ▼
  allocator under test  (glibc, or your libmalloc.so)

  trace.log ──► Python analyzer ──► text report (terminal, exit code)
                       │
                       └──► report.html (standalone page: address bar,
                                          time slider, chart, anomalies)
```

Log format: one line per call, written with a single `write`.

```
# heaptrace v1 pid=12345
M <seq> <size> <ptr>                 malloc(size) returned ptr
C <seq> <nmemb> <size> <ptr>         calloc(nmemb, size) returned ptr
R <seq> <old_ptr> <size> <ptr>       realloc(old_ptr, size) returned ptr
F <seq> <ptr>                        free(ptr)
```

Addresses are in hexadecimal, `0x0` is `NULL`. The `seq` is assigned when the call is entered; a `free` line is written before calling the real function (so it stays visible if the allocator under test crashes), the other lines after.

```
bin/heaptrace          bash script: run, analyze
tracer/                C: libheaptrace.so (tracer.c, logfmt.c, resolve.c)
analyzer/              Python: parser, model, invariants, metrics, analysis, report, export, html
viewer/                HTML page: template.html, viewer.css, viewer.js (assembled by html.py)
tests/programs/        C test programs, correct and faulty
tests/traces/          hand-written logs and reference reports (expected/)
tests/e2e/             end-to-end tests
tests/viewer/          browser check of the page (optional)
```

## Tests

```sh
make test
```

This runs: the tracer tests (with and without the tracer, `--alloc`, `dlsym` bootstrap, errors), the check that the tracer imports no allocating function, the same tests with a tracer built with UBSan, the analyzer unit tests (`pytest`), then the end-to-end tests: each test program is traced, analyzed and compared with the expected result (correct programs: zero anomalies and zero leaks; faulty ones: exactly the expected anomaly).

The anomalies that glibc prevents from occurring (`OVERLAP`, `MISALIGNED`) are tested with synthetic logs from `tests/traces/`. Text reports are compared with reference files (`HEAPTRACE_UPDATE_GOLDEN=1 pytest ...` to regenerate them).

The visualization page is checked in a real browser with `tests/viewer/` (see the header of `check_page.js`; requires Node.js, `puppeteer-core` and Chrome). Rerun it after every change to `viewer/`.

## Customizing the page

The page is assembled from `viewer/template.html`, `viewer/viewer.css` and `viewer/viewer.js` by `analyzer/heaptrace_analyze/html.py`. After a change, just rerun `bin/heaptrace analyze ... --html ...`. The template `id`s are used by the script and by `tests/viewer/check_page.js`.

## Known limitations

- Linux x86-64 and glibc only; **single-threaded, single-process** programs: if the program starts other processes, each one rewrites the log.
- Statically linked or setuid programs ignore `LD_PRELOAD`.
- Not traced: `posix_memalign`, `aligned_alloc`, `memalign`, direct `mmap`. There is no detection of invalid reads or writes in blocks (that is Valgrind's job), and no analysis of memory contents.
- The tracer cannot run under AddressSanitizer or Valgrind, which replace `malloc` themselves.
- The metrics describe the address space as seen by the program: allocator metadata (headers, pointers) is not visible and is counted in the holes, and sizes are the requested ones.
- One log line per call: a program making millions of calls produces a large log (about 2 s per million events for tracing, 6 s for analysis). The page shows at most 20,000 events and subsamples beyond that.
- Addresses above 2^53 are displayed approximately by the page.

## Technical choices

1. **C tracer via `LD_PRELOAD`**, loaded before the allocator under test: `dlsym(RTLD_NEXT)` then finds the allocator under test, without modifying the program.
2. **Text log, one `write` per line**: human-readable, no allocation in the tracer (so no recursion), and nothing is lost if the program crashes.
3. **Reentrancy guard and bootstrap reserve**: allocations triggered by `dlsym` or by the allocator under test itself are not logged.
4. **Python analyzer with no dependencies**: live blocks sorted by address and a block history; state at time t = blocks whose lifetime interval contains t.
5. **A single HTML page** with embedded JSON data: no server, works offline, easy to share as an attachment.
