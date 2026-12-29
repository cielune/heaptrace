# heaptrace : cibles principales
#   make         construit le traceur (build/libheaptrace.so) et les programmes d'essai
#   make test    construit tout, puis lance les tests du traceur et de l'analyseur
#   make clean   supprime tout ce qui a été construit
#
# Linux x86-64, glibc. Aucun avertissement toléré (-Wall -Wextra -Werror).

BUILD   := build
PYTHON  := $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

CFLAGS_COMMON := -std=gnu11 -O2 -g -Wall -Wextra -Werror

# --- Traceur ---------------------------------------------------------------
# -fvisibility=hidden : seuls malloc, calloc, realloc et free sont exportés
#   (ils sont marqués EXPORT dans tracer.c).
# -fno-builtin-* : le compilateur ne doit pas réinterpréter nos définitions de
#   malloc & co. (par exemple transformer malloc + memset en calloc).
# (_GNU_SOURCE, nécessaire à RTLD_NEXT, est défini dans les sources.)
TRACER_SRC    := tracer/tracer.c tracer/logfmt.c tracer/resolve.c
TRACER_HDR    := tracer/logfmt.h tracer/resolve.h
TRACER_CFLAGS := $(CFLAGS_COMMON) -fPIC -fvisibility=hidden \
                 -fno-builtin-malloc -fno-builtin-calloc -fno-builtin-realloc -fno-builtin-free
TRACER_LDFLAGS := -shared -Wl,-z,defs -ldl

TRACER_LIB      := $(BUILD)/libheaptrace.so
# Variante de test : simule un dlsym qui alloue (voir resolve.c)
TRACER_BOOT_LIB := $(BUILD)/libheaptrace_bootstrap_test.so
# Variante de test : un symbole est introuvable (voir resolve.c)
TRACER_MISSING_LIB := $(BUILD)/libheaptrace_missing_test.so
BUMP_LIB        := $(BUILD)/bump_alloc.so

# --- Programmes d'essai (binaires à côté des sources, ignorés par Git) ------
PROGRAM_NAMES := simple many_small free_disorder realloc_loop edge_cases \
                 leak double_free invalid_free
PROGRAMS      := $(addprefix tests/programs/,$(PROGRAM_NAMES))
# -O0 et -fno-builtin : les malloc/free des programmes d'essai doivent réellement
#   avoir lieu (à -O2 le compilateur peut supprimer une paire malloc/free).
PROGRAM_CFLAGS := -std=gnu11 -O0 -g -Wall -Wextra -Werror -fno-builtin

.PHONY: all tracer programs test test-tracer test-analyzer clean

all: tracer programs

tracer: $(TRACER_LIB)

programs: $(PROGRAMS)

$(TRACER_LIB): $(TRACER_SRC) $(TRACER_HDR) | $(BUILD)
	$(CC) $(TRACER_CFLAGS) $(TRACER_SRC) -o $@ $(TRACER_LDFLAGS)

$(TRACER_BOOT_LIB): $(TRACER_SRC) $(TRACER_HDR) | $(BUILD)
	$(CC) $(TRACER_CFLAGS) -DHEAPTRACE_TEST_BOOTSTRAP $(TRACER_SRC) -o $@ $(TRACER_LDFLAGS)

$(TRACER_MISSING_LIB): $(TRACER_SRC) $(TRACER_HDR) | $(BUILD)
	$(CC) $(TRACER_CFLAGS) -DHEAPTRACE_TEST_MISSING_SYMBOL $(TRACER_SRC) -o $@ $(TRACER_LDFLAGS)

$(BUMP_LIB): tests/helpers/bump_alloc.c | $(BUILD)
	$(CC) -std=gnu11 -O2 -g -Wall -Wextra -Werror -fPIC -fno-builtin -shared $< -o $@

tests/programs/%: tests/programs/%.c tests/programs/common.h
	$(CC) $(PROGRAM_CFLAGS) $< -o $@

$(BUILD):
	mkdir -p $@

# --- Tests -----------------------------------------------------------------
test: test-tracer test-analyzer

test-tracer: all $(TRACER_BOOT_LIB) $(TRACER_MISSING_LIB) $(BUMP_LIB)
	bash tests/run_tracer_tests.sh

test-analyzer:
	$(PYTHON) -m pytest analyzer/tests

clean:
	rm -rf $(BUILD) .pytest_cache
	rm -f $(PROGRAMS)
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
