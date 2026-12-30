#!/usr/bin/env bash
# Checks that the tracer calls malloc, calloc, realloc or free neither
# directly nor through a standard library function that allocates
# (requirement 2.2, task 16.2).
#
# Two checks on build/libheaptrace.so:
#   1. allowlist of imported symbols: any imported function that is not in
#      the list fails the test (printf, fopen, strdup, qsort... allocate, or
#      may allocate);
#   2. no call to malloc, calloc, realloc or free in the disassembled code:
#      these names are defined by the tracer itself, so a call would not show
#      up as an imported symbol but as a call through the PLT.
#
# Usage: check_tracer_imports.sh [library.so]

set -u
LIB="${1:-$(dirname "${BASH_SOURCE[0]}")/../build/libheaptrace.so}"
[ -f "$LIB" ] || { echo "check_tracer_imports: $LIB not found (run make)" >&2; exit 2; }

# Allowed imported functions, and why they do not allocate.
#   __errno_location        address of errno
#   __memcpy_chk, memcpy,
#   strlen                  string copy and measurement
#   __stack_chk_fail        stack protection
#   _exit                   exit without running handlers
#   close, fcntl, open,
#   write, getpid, getenv   system calls and environment lookup
#   dlsym                   symbol resolution: does not allocate outside errors
#   dlerror                 called only when dlsym fails, during the bootstrap
#                           window (static pool), then the program stops
ALLOWED=" __errno_location __memcpy_chk memcpy memmove memset strlen __stack_chk_fail _exit close fcntl open write getpid getenv dlsym dlerror "
# Weak symbols added by the linker, with no effect on allocation.
IGNORED=" _ITM_deregisterTMCloneTable _ITM_registerTMCloneTable __cxa_finalize __gmon_start__ "

status=0

while read -r name; do
    name="${name%%@*}"
    case "$ALLOWED$IGNORED" in
        *" $name "*) ;;
        *) echo "import not allowed: $name" >&2; status=1 ;;
    esac
done < <(nm -D -u "$LIB" | awk '{print $NF}')

if objdump -d "$LIB" | grep -E 'call.*<(malloc|calloc|realloc|free)(@plt)?>' >/dev/null; then
    echo "direct call to malloc, calloc, realloc or free in the tracer:" >&2
    objdump -d "$LIB" | grep -E 'call.*<(malloc|calloc|realloc|free)(@plt)?>' >&2
    status=1
fi

if [ "$status" -eq 0 ]; then
    echo "tracer imports: compliant ($(nm -D -u "$LIB" | grep -c ' U ') imported functions, none allocates)"
fi
exit "$status"
