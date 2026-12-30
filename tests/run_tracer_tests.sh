#!/usr/bin/env bash
# Tests of the tracer and of the `heaptrace run` script (day 1).
# Run by `make test`. Assumes `make all` and the test variants have been
# built (the Makefile's `test-tracer` target takes care of that).
#
# For each test program:
#   - run without the tracer, then with it (through bin/heaptrace run): same
#     standard output, same error output (apart from "heaptrace:" lines), same
#     exit code, equal to the expected code;
#   - the log produced is complete and contains the expected event counts
#     (tests/check_log.py).

set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
HT="$ROOT/bin/heaptrace"
LIB="${HEAPTRACE_TEST_LIB:-$ROOT/build/libheaptrace.so}" # make test-ubsan: UBSan build
BOOT_LIB="$ROOT/build/libheaptrace_bootstrap_test.so"
MISSING_LIB="$ROOT/build/libheaptrace_missing_test.so"
BUMP="$ROOT/build/bump_alloc.so"
PROG="$ROOT/tests/programs"
CHECK="$ROOT/tests/check_log.py"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
ulimit -c 0 # no core file for programs that abort themselves (SIGABRT)

passed=0
failed=0

ok()   { passed=$((passed + 1)); echo "  ok    $*"; }
fail() { failed=$((failed + 1)); echo "  FAIL  $*"; }

# check "description" command...   (succeeds if the command succeeds)
check() {
    local what="$1"; shift
    if "$@" >/dev/null 2>&1; then ok "$what"; else fail "$what"; fi
}

# run_to out err cmd... : runs cmd, writes stdout/stderr, returns its exit code.
# The subshell keeps bash from printing "Aborted (core dumped)" on our output.
run_to() {
    local out="$1" err="$2"; shift 2
    ( "$@" >"$out" 2>"$err"; exit $? ) 2>/dev/null
}

# Removes the lines added by heaptrace (script message, bump_alloc).
strip_ht() { grep -v -e '^heaptrace:' -e '^bump_alloc:' "$1"; }

# Baselines: allocations made by the process itself before any program code
# (none with the normal tracer; one with the UBSan build, which allocates at startup).
# They are logged like any other call: they are subtracted from the expected counts.
"$HT" run --out "$TMP/baseline.log" -- "$PROG/noop" >/dev/null 2>&1
BASE_M=$(grep -c '^M ' "$TMP/baseline.log")
BASE_FREED=$(grep '^F ' "$TMP/baseline.log" | grep -vc ' 0x0$')
BASE="--baseline-m $BASE_M --baseline-live $((BASE_M - BASE_FREED))"
echo "(process allocations before the program: $BASE_M)"

# ---------------------------------------------------------------------------
echo "== Test programs: with and without the tracer =="

# name  expected-code  "counts"  live-at-end  invalid-frees
programs=(
    "noop          0   M=0                 0 0"
    "simple        0   M=2,C=1,R=1,F=3     0 0"
    "many_small    0   M=1000,F=1000       0 0"
    "free_disorder 0   M=96,F=96           0 0"
    "realloc_loop  0   R=199,F=1          0 0"
    "edge_cases    0   M=2,C=1,R=2,F=3     0 0"
    "leak          0   M=3,F=1             2 0"
    "double_free   134 M=1,F=2             0 1"
    "invalid_free  134 M=1,F=2             0 1"
)

for entry in "${programs[@]}"; do
    read -r name want_rc counts live bad <<<"$entry"
    prog="$PROG/$name"
    log="$TMP/$name.log"

    run_to "$TMP/$name.out0" "$TMP/$name.err0" "$prog"; rc0=$?
    run_to "$TMP/$name.out1" "$TMP/$name.err1" "$HT" run --out "$log" -- "$prog"; rc1=$?

    [ "$rc0" -eq "$want_rc" ] && [ "$rc1" -eq "$want_rc" ] \
        && ok "$name: exit code $want_rc with and without the tracer" \
        || fail "$name: codes $rc0 (without) / $rc1 (with), expected $want_rc"

    cmp -s "$TMP/$name.out0" "$TMP/$name.out1" \
        && ok "$name: identical standard output" \
        || fail "$name: standard output differs"

    if diff <(strip_ht "$TMP/$name.err0") <(strip_ht "$TMP/$name.err1") >/dev/null; then
        ok "$name: identical error output"
    else
        fail "$name: error output differs"
    fi

    # shellcheck disable=SC2086
    python3 "$CHECK" "$log" --expect ${counts//,/ } --live "$live" --bad-frees "$bad" $BASE \
        && ok "$name: complete log ($counts, $live live, $bad invalid free(s))" \
        || fail "$name: incorrect log"
done

# ---------------------------------------------------------------------------
echo "== Test allocator via --alloc (reentrancy guard) =="
# bump_alloc.c makes calloc and realloc call malloc/free. Without a guard, the
# log would contain extra lines (a calloc would become C then M).

for entry in "simple M=2,C=1,R=1,F=3" "realloc_loop R=199,F=1" "many_small M=1000,F=1000"; do
    read -r name counts <<<"$entry"
    log="$TMP/bump_$name.log"
    run_to "$TMP/bump_$name.out" "$TMP/bump_$name.err" "$HT" run --alloc "$BUMP" --out "$log" -- "$PROG/$name"; rc=$?
    [ "$rc" -eq 0 ] && cmp -s "$TMP/$name.out0" "$TMP/bump_$name.out" \
        && ok "$name with --alloc: same result as with glibc" \
        || fail "$name with --alloc: different result (code $rc)"
    grep -q '^bump_alloc: loaded' "$TMP/bump_$name.err" \
        && ok "$name with --alloc: the test allocator is loaded" \
        || fail "$name with --alloc: bump_alloc not loaded"
    # shellcheck disable=SC2086
    python3 "$CHECK" "$log" --expect ${counts//,/ } $BASE \
        && ok "$name with --alloc: same events as with glibc ($counts)" \
        || fail "$name with --alloc: extra or missing events"
done

# Calls received by the test allocator: simple's calloc and realloc do
# reach it (the tracer passes them through).
grep -q 'calloc=1 realloc=1' "$TMP/bump_simple.err" \
    && ok "simple with --alloc: the allocator receives calloc=1 and realloc=1" \
    || fail "simple with --alloc: unexpected calls received ($(grep 'calls received' "$TMP/bump_simple.err"))"

# LD_PRELOAD order: the tracer first, then the allocator.
preload_seen="$("$HT" run --out "$TMP/env.log" --alloc "$BUMP" -- /usr/bin/env 2>/dev/null | grep '^LD_PRELOAD=')"
case "$preload_seen" in
    "LD_PRELOAD=$LIB:$BUMP") ok "LD_PRELOAD = tracer then allocator" ;;
    *) fail "unexpected LD_PRELOAD: $preload_seen" ;;
esac

# ---------------------------------------------------------------------------
echo "== Bootstrap: a dlsym that allocates =="
# The test variant makes malloc, calloc, realloc and free get called during
# resolution. The program must see no difference; the log contains only 2
# extra events (realloc of a pool block, then its free), never the calls
# made during resolution.

log="$TMP/boot.log"
run_to "$TMP/boot.out" "$TMP/boot.err" env HEAPTRACE_LIB="$BOOT_LIB" "$HT" run --out "$log" -- "$PROG/simple"; rc=$?
[ "$rc" -eq 0 ] && cmp -s "$TMP/simple.out0" "$TMP/boot.out" \
    && ok "bootstrap: identical output and exit code" \
    || fail "bootstrap: program disturbed (code $rc)"
python3 "$CHECK" "$log" --expect M=2 C=1 R=2 F=4 \
    && ok "bootstrap: no call made during resolution is logged as a program call" \
    || fail "bootstrap: incorrect log"
grep -q '^R 1 0x0 200 ' "$log" \
    && ok "bootstrap: the realloc of a pool block is logged as a fresh allocation" \
    || fail "bootstrap: expected R 0x0 line at the head of the log"

# ---------------------------------------------------------------------------
echo "== Errors: missing library, unresolved symbol, unwritable log =="

run_to "$TMP/m.out" "$TMP/m.err" env HEAPTRACE_LIB="$MISSING_LIB" "$HT" run --out "$TMP/m.log" -- "$PROG/simple"; rc=$?
[ "$rc" -eq 127 ] && grep -q "cannot resolve" "$TMP/m.err" && [ ! -s "$TMP/m.out" ] \
    && ok "unresolved symbol: message on stderr, program stopped (code 127), nothing executed" \
    || fail "unresolved symbol: code $rc, stderr: $(cat "$TMP/m.err")"

run_to "$TMP/n.out" "$TMP/n.err" env HEAPTRACE_LIB="$TMP/nonexistent.so" "$HT" run -- "$PROG/simple"; rc=$?
[ "$rc" -eq 2 ] && grep -q "make" "$TMP/n.err" \
    && ok "tracer not built: code 2 and 'make' command shown" \
    || fail "tracer not built: code $rc, stderr: $(cat "$TMP/n.err")"

run_to "$TMP/u.out" "$TMP/u.err" env LD_PRELOAD="$LIB" HEAPTRACE_OUT="$TMP/nonexistent/x.log" "$PROG/simple"; rc=$?
[ "$rc" -eq 0 ] && cmp -s "$TMP/simple.out0" "$TMP/u.out" && grep -q "cannot open log file" "$TMP/u.err" \
    && ok "unwritable HEAPTRACE_OUT: message on stderr, the program continues" \
    || fail "unwritable HEAPTRACE_OUT: code $rc, stderr: $(cat "$TMP/u.err")"

# ---------------------------------------------------------------------------
echo "== heaptrace script: usage, exit code, default log =="

run_to "$TMP/x.out" "$TMP/x.err" "$HT" run --out "$TMP/x.log" -- sh -c 'exit 7'; rc=$?
[ "$rc" -eq 7 ] && ok "the program's exit code (7) is propagated" || fail "propagated code: $rc instead of 7"
python3 "$CHECK" "$TMP/x.log" --lenient \
    && ok "a real program (sh) is traced without breaking the log" \
    || fail "invalid log for sh"

run_to "$TMP/y.out" "$TMP/y.err" "$HT" run --out "$TMP/y.log" -- /nonexistent/prog; rc=$?
[ "$rc" -eq 127 ] && ok "program not found: code 127" || fail "program not found: code $rc"

run_to "$TMP/z.out" "$TMP/z.err" "$HT" run; rc=$?
[ "$rc" -eq 2 ] && ok "no program: usage error (code 2)" || fail "no program: code $rc"

run_to "$TMP/z.out" "$TMP/z.err" "$HT" run --alloc "$TMP/missing.so" -- "$PROG/simple"; rc=$?
[ "$rc" -eq 2 ] && ok "nonexistent --alloc: code 2" || fail "nonexistent --alloc: code $rc"

run_to "$TMP/z.out" "$TMP/z.err" "$HT" run --bogus -- "$PROG/simple"; rc=$?
[ "$rc" -eq 2 ] && ok "unknown option: code 2" || fail "unknown option: code $rc"

mkdir "$TMP/cwd"
( cd "$TMP/cwd" && "$HT" run -- "$PROG/simple" >/dev/null 2>&1 )
[ -f "$TMP/cwd/heaptrace.log" ] \
    && ok "without --out: heaptrace.log in the current directory" \
    || fail "without --out: heaptrace.log missing"

# Running again overwrites the previous log (no duplicate lines).
( cd "$TMP/cwd" && "$HT" run -- "$PROG/simple" >/dev/null 2>&1 )
python3 "$CHECK" "$TMP/cwd/heaptrace.log" --expect M=2 C=1 R=1 F=3 $BASE \
    && ok "a second run replaces the log" \
    || fail "the second run did not replace the log"

# ---------------------------------------------------------------------------
echo
# No UBSan error (harmless with the normal build)
if grep -l 'runtime error' "$TMP"/*err* >/dev/null 2>&1; then
    fail "UBSan reported an undefined behavior error: $(grep -h 'runtime error' "$TMP"/*err* | head -3)"
fi

echo "Tracer tests ($(basename "$LIB")): $passed passed, $failed failed"
[ "$failed" -eq 0 ]
