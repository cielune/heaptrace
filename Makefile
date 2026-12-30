# heaptrace: main targets
#   make         builds the tracer (build/libheaptrace.so) and the test programs
#   make test    builds everything, then runs the tracer and analyzer tests
#   make clean   removes everything that was built
#
# Linux x86-64, glibc. No warning tolerated (-Wall -Wextra -Werror).

BUILD   := build
PYTHON  := $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

CFLAGS_COMMON := -std=gnu11 -O2 -g -Wall -Wextra -Werror

# --- Tracer ----------------------------------------------------------------
# -fvisibility=hidden: only malloc, calloc, realloc and free are exported
#   (they are marked EXPORT in tracer.c).
# -fno-builtin-*: the compiler must not reinterpret our definitions of
#   malloc & co. (for example turning malloc + memset into calloc).
# (_GNU_SOURCE, needed for RTLD_NEXT, is defined in the sources.)
TRACER_SRC    := tracer/tracer.c tracer/logfmt.c tracer/resolve.c
TRACER_HDR    := tracer/logfmt.h tracer/resolve.h
TRACER_CFLAGS := $(CFLAGS_COMMON) -fPIC -fvisibility=hidden \
                 -fno-builtin-malloc -fno-builtin-calloc -fno-builtin-realloc -fno-builtin-free
TRACER_LDFLAGS := -shared -Wl,-z,defs -ldl

TRACER_LIB      := $(BUILD)/libheaptrace.so
# Test variant: simulates a dlsym that allocates (see resolve.c)
TRACER_BOOT_LIB := $(BUILD)/libheaptrace_bootstrap_test.so
# Test variant: a symbol is missing (see resolve.c)
TRACER_MISSING_LIB := $(BUILD)/libheaptrace_missing_test.so
# Test variant: built with UBSan, any undefined behavior error is fatal
TRACER_UBSAN_LIB  := $(BUILD)/libheaptrace_ubsan.so
BUMP_LIB        := $(BUILD)/bump_alloc.so

# --- Test programs (binaries next to the sources, ignored by Git) ----------
PROGRAM_NAMES := noop simple many_small free_disorder realloc_loop edge_cases \
                 leak double_free invalid_free
PROGRAMS      := $(addprefix tests/programs/,$(PROGRAM_NAMES))
# -O0 and -fno-builtin: the malloc/free calls of the test programs must really
#   happen (at -O2 the compiler may remove a malloc/free pair).
PROGRAM_CFLAGS := -std=gnu11 -O0 -g -Wall -Wextra -Werror -fno-builtin

.PHONY: all tracer programs test test-tracer test-imports test-ubsan test-analyzer test-e2e clean

all: tracer programs

tracer: $(TRACER_LIB)

programs: $(PROGRAMS)

$(TRACER_LIB): $(TRACER_SRC) $(TRACER_HDR) | $(BUILD)
	$(CC) $(TRACER_CFLAGS) $(TRACER_SRC) -o $@ $(TRACER_LDFLAGS)

$(TRACER_BOOT_LIB): $(TRACER_SRC) $(TRACER_HDR) | $(BUILD)
	$(CC) $(TRACER_CFLAGS) -DHEAPTRACE_TEST_BOOTSTRAP $(TRACER_SRC) -o $@ $(TRACER_LDFLAGS)

$(TRACER_MISSING_LIB): $(TRACER_SRC) $(TRACER_HDR) | $(BUILD)
	$(CC) $(TRACER_CFLAGS) -DHEAPTRACE_TEST_MISSING_SYMBOL $(TRACER_SRC) -o $@ $(TRACER_LDFLAGS)

$(TRACER_UBSAN_LIB): $(TRACER_SRC) $(TRACER_HDR) | $(BUILD)
	$(CC) $(TRACER_CFLAGS) -O1 -fsanitize=undefined -fno-sanitize-recover=all $(TRACER_SRC) -o $@ $(TRACER_LDFLAGS)

$(BUMP_LIB): tests/helpers/bump_alloc.c | $(BUILD)
	$(CC) -std=gnu11 -O2 -g -Wall -Wextra -Werror -fPIC -fno-builtin -shared $< -o $@

tests/programs/%: tests/programs/%.c tests/programs/common.h
	$(CC) $(PROGRAM_CFLAGS) $< -o $@

$(BUILD):
	mkdir -p $@

# --- Tests -----------------------------------------------------------------
# make test runs everything: tracer, tracer imports, UBSan, analyzer, then the
# end-to-end tests (test programs traced, analyzed, compared with the expected results).
test: test-tracer test-imports test-ubsan test-analyzer test-e2e

test-tracer: all $(TRACER_BOOT_LIB) $(TRACER_MISSING_LIB) $(BUMP_LIB)
	bash tests/run_tracer_tests.sh

# The tracer imports no function that allocates (requirement 2.2)
test-imports: tracer
	bash tests/check_tracer_imports.sh $(TRACER_LIB)

# Same tracer tests, with a UBSan build: any undefined behavior error stops
# the program and fails the test.
# (ASan and Valgrind are not possible: they replace malloc themselves.)
test-ubsan: all $(TRACER_UBSAN_LIB) $(TRACER_BOOT_LIB) $(TRACER_MISSING_LIB) $(BUMP_LIB)
	HEAPTRACE_LIB=$(abspath $(TRACER_UBSAN_LIB)) HEAPTRACE_TEST_LIB=$(abspath $(TRACER_UBSAN_LIB)) bash tests/run_tracer_tests.sh

test-analyzer:
	$(PYTHON) -m pytest analyzer/tests

test-e2e: all $(BUMP_LIB)
	$(PYTHON) -m pytest tests/e2e
clean:
	rm -rf $(BUILD) .pytest_cache
	rm -f $(PROGRAMS)
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
