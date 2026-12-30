/*
 * tracer.c: the four intercepted functions (malloc, calloc, realloc, free).
 *
 * For each call made by the program:
 *   1. the call is numbered (seq) on entry;
 *   2. the real function (the allocator under test) is called;
 *   3. a line is written to the log;
 *   4. exactly the real function's value is returned, errno included.
 *
 * Three special cases, handled before anything else:
 *   - bootstrap: dlsym is resolving the real functions and asks for memory
 *     -> static pool, nothing is logged;
 *   - reentrancy: an allocation happens while we are already inside an
 *     interception (typically the allocator under test calling malloc, which
 *     lands on our malloc) -> passed through as is, not logged;
 *   - bootstrap pool pointer passed to free/realloc.
 *
 * Single-threaded programs only (see the requirements): the sequence counter
 * is atomic and the guard is thread-local, but lazy resolution and opening
 * the log are not protected.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "logfmt.h"
#include "resolve.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define EXPORT __attribute__((visibility("default")))
#define UNLIKELY(x) __builtin_expect(!!(x), 0)

/* Reentrancy guard (task 3.5). "initial-exec" TLS model: access does not go
 * through __tls_get_addr, which could itself allocate. */
static __thread int g_in_hook __attribute__((tls_model("initial-exec")));

static uint64_t g_seq;

static inline uint64_t next_seq(void)
{
    return __atomic_add_fetch(&g_seq, 1, __ATOMIC_RELAXED);
}

/* Checks that the real functions are known, and resolves them if needed.
 * Returns 1 if resolution is in progress: the caller must then use the
 * bootstrap pool (tasks 3.3 and 3.4). */
static inline int in_bootstrap(void)
{
    if (UNLIKELY(!ht_resolved)) {
        if (ht_resolving)
            return 1;
        ht_resolve_all();
    }
    return 0;
}

/* On load: opens the log and writes the header, even if the program never
 * allocates. Nothing here allocates (see logfmt.c). */
__attribute__((constructor)) static void ht_on_load(void)
{
    ht_log_init();
}

/* ------------------------------------------------------------------ */
/* malloc, calloc (tasks 3.6 and 3.7)                                  */
/* ------------------------------------------------------------------ */

EXPORT void *malloc(size_t size)
{
    if (UNLIKELY(in_bootstrap()))
        return ht_boot_malloc(size);
    if (g_in_hook)
        return ht_real_malloc(size);

    g_in_hook = 1;
    uint64_t seq = next_seq();
    void *ret = ht_real_malloc(size);
    int saved_errno = errno; /* task 3.8: errno of the real function */
    ht_log_malloc(seq, size, ret); /* ret == NULL: failure logged as is */
    g_in_hook = 0;
    errno = saved_errno;
    return ret;
}

EXPORT void *calloc(size_t nmemb, size_t size)
{
    if (UNLIKELY(in_bootstrap()))
        return ht_boot_calloc(nmemb, size);
    if (g_in_hook)
        return ht_real_calloc(nmemb, size);

    g_in_hook = 1;
    uint64_t seq = next_seq();
    void *ret = ht_real_calloc(nmemb, size);
    int saved_errno = errno;
    ht_log_calloc(seq, nmemb, size, ret);
    g_in_hook = 0;
    errno = saved_errno;
    return ret;
}

/* ------------------------------------------------------------------ */
/* realloc                                                             */
/* ------------------------------------------------------------------ */

/* realloc of a bootstrap pool pointer, after resolution. Such a block does
 * not come from the allocator under test: a new one is created there and the
 * data is copied. The log presents it as a fresh allocation (old pointer
 * null), since the old block was never logged. */
static void *realloc_from_boot(void *old, size_t size)
{
    int logged = !g_in_hook;
    uint64_t seq = 0;

    if (size == 0)
        return NULL; /* the pool is never freed */

    if (logged) {
        g_in_hook = 1;
        seq = next_seq();
    }
    void *ret = ht_real_malloc(size);
    if (ret != NULL) {
        size_t old_size = ht_boot_size(old);
        memcpy(ret, old, old_size < size ? old_size : size);
    }
    int saved_errno = errno;
    if (logged) {
        ht_log_realloc(seq, NULL, size, ret);
        g_in_hook = 0;
    }
    errno = saved_errno;
    return ret;
}

EXPORT void *realloc(void *ptr, size_t size)
{
    if (UNLIKELY(in_bootstrap()))
        return ht_boot_realloc(ptr, size);
    if (UNLIKELY(ptr != NULL && ht_is_boot_ptr(ptr)))
        return realloc_from_boot(ptr, size);
    if (g_in_hook)
        return ht_real_realloc(ptr, size);

    g_in_hook = 1;
    uint64_t seq = next_seq();
    void *ret = ht_real_realloc(ptr, size);
    int saved_errno = errno;
    ht_log_realloc(seq, ptr, size, ret);
    g_in_hook = 0;
    errno = saved_errno;
    return ret;
}

/* ------------------------------------------------------------------ */
/* free                                                                */
/* ------------------------------------------------------------------ */

EXPORT void free(void *ptr)
{
    if (UNLIKELY(in_bootstrap()))
        return; /* the pool is never freed; nothing to do */
    if (UNLIKELY(ht_is_boot_ptr(ptr)))
        return; /* same, and never logged */
    if (g_in_hook) {
        ht_real_free(ptr);
        return;
    }

    g_in_hook = 1;
    int entry_errno = errno;
    uint64_t seq = next_seq();

    /* free has no return value to record: log BEFORE the call. That way a
     * faulty free that crashes the allocator under test (a double free
     * detected by glibc, for example) remains visible in the log. */
    ht_log_free(seq, ptr);

    errno = entry_errno; /* the real free sees the same errno as it would without the tracer */
    ht_real_free(ptr);
    int saved_errno = errno;
    g_in_hook = 0;
    errno = saved_errno;
}
