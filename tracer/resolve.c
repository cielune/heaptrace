/*
 * resolve.c: lazy resolution through dlsym(RTLD_NEXT), and bootstrap.
 *
 * Core mechanism of the project: the tracer is preloaded before the allocator
 * under test. dlsym(RTLD_NEXT, "malloc") looks for the definition of "malloc"
 * in the libraries located after the tracer in the search order, that is,
 * the allocator under test (or glibc if there is no other).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "resolve.h"

#include "logfmt.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

ht_malloc_fn ht_real_malloc;
ht_calloc_fn ht_real_calloc;
ht_realloc_fn ht_real_realloc;
ht_free_fn ht_real_free;

int ht_resolved;
int ht_resolving;

/* ------------------------------------------------------------------ */
/* Bootstrap pool (task 3.4)                                          */
/* ------------------------------------------------------------------ */

/* Linear allocator: nothing is ever freed. The pool is in .bss, so it is
 * already zero-filled (which calloc requires). Each block is preceded by a
 * 16-byte header that keeps its size, so that realloc can copy. */
#define BOOT_ARENA_SIZE (64 * 1024)
#define BOOT_HEADER 16
#define BOOT_ALIGN 16

static unsigned char g_boot_arena[BOOT_ARENA_SIZE] __attribute__((aligned(BOOT_ALIGN)));
static size_t g_boot_used;

int ht_is_boot_ptr(const void *ptr)
{
    /* Compare as integers: comparing pointers to different objects is
     * undefined in C. */
    uintptr_t p = (uintptr_t)ptr;
    uintptr_t first = (uintptr_t)g_boot_arena;

    return p >= first && p < first + BOOT_ARENA_SIZE;
}

size_t ht_boot_size(const void *ptr)
{
    size_t size;
    memcpy(&size, (const unsigned char *)ptr - BOOT_HEADER, sizeof size);
    return size;
}

void *ht_boot_malloc(size_t size)
{
    size_t rounded;

    if (size > BOOT_ARENA_SIZE) { /* avoids overflow in the rounding */
        errno = ENOMEM;
        return NULL;
    }
    rounded = (size + BOOT_ALIGN - 1) & ~(size_t)(BOOT_ALIGN - 1);
    if (BOOT_HEADER + rounded > BOOT_ARENA_SIZE - g_boot_used) {
        errno = ENOMEM;
        return NULL;
    }

    unsigned char *block = g_boot_arena + g_boot_used;
    g_boot_used += BOOT_HEADER + rounded;
    memcpy(block, &size, sizeof size);
    return block + BOOT_HEADER;
}

void *ht_boot_calloc(size_t nmemb, size_t size)
{
    size_t total;

    if (__builtin_mul_overflow(nmemb, size, &total)) {
        errno = ENOMEM;
        return NULL;
    }
    return ht_boot_malloc(total); /* already zeroed */
}

void *ht_boot_realloc(void *ptr, size_t size)
{
    void *fresh;

    if (ptr == NULL)
        return ht_boot_malloc(size);
    if (!ht_is_boot_ptr(ptr)) {
        /* Should not happen: the size of this block is unknown. */
        errno = ENOMEM;
        return NULL;
    }
    fresh = ht_boot_malloc(size);
    if (fresh != NULL) {
        size_t old = ht_boot_size(ptr);
        memcpy(fresh, ptr, old < size ? old : size);
    }
    return fresh;
}

/* ------------------------------------------------------------------ */
/* Resolution (tasks 3.3 and 3.4)                                     */
/* ------------------------------------------------------------------ */

static void *resolve_symbol(const char *name)
{
    void *sym = dlsym(RTLD_NEXT, name);

    if (sym == NULL) {
        const char *why = dlerror();

        ht_err("heaptrace: cannot resolve '");
        ht_err(name);
        ht_err("' with dlsym(RTLD_NEXT): ");
        ht_err(why != NULL ? why : "unknown reason");
        ht_err("\nheaptrace: check the library given to --alloc; stopping the program\n");
        _exit(127);
    }
    return sym;
}

#ifdef HEAPTRACE_TEST_BOOTSTRAP
/* Test variant (make test): simulates a dlsym that allocates, by calling the
 * four functions during the bootstrap window, then using them again once
 * resolution is done. */
static void *volatile g_test_a;
static void *volatile g_test_b;
#endif

void ht_resolve_all(void)
{
    int saved_errno = errno;

    ht_resolving = 1;

#ifdef HEAPTRACE_TEST_BOOTSTRAP
    g_test_a = malloc(10);
    g_test_b = calloc(3, 4);
    g_test_b = realloc(g_test_b, 100);
    free(g_test_a); /* ignored: the real free is not known yet */
#endif

#ifdef HEAPTRACE_TEST_MISSING_SYMBOL
    /* Test variant: a missing symbol must stop the program with an
     * explicit message (requirement 2.4). */
    ht_real_malloc = (ht_malloc_fn)resolve_symbol("heaptrace_nonexistent_symbol");
#else
    ht_real_malloc = (ht_malloc_fn)resolve_symbol("malloc");
#endif
    ht_real_calloc = (ht_calloc_fn)resolve_symbol("calloc");
    ht_real_realloc = (ht_realloc_fn)resolve_symbol("realloc");
    ht_real_free = (ht_free_fn)resolve_symbol("free");

    ht_resolving = 0;
    ht_resolved = 1;

#ifdef HEAPTRACE_TEST_BOOTSTRAP
    free(g_test_a);                    /* pool pointer: ignored, not logged */
    g_test_b = realloc(g_test_b, 200); /* migrated to the allocator under test, logged as "R 0x0" */
    free(g_test_b);                    /* logged normally */
#endif

    errno = saved_errno;
}
