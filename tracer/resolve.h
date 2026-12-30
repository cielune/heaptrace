/*
 * resolve.h: resolution of the real allocation functions, and bootstrap.
 *
 * The tracer defines malloc, calloc, realloc and free. To call the allocator
 * under test, it looks it up with dlsym(RTLD_NEXT, ...). But dlsym may itself
 * ask for memory (typically calloc) before the real functions are known.
 * During that window, requests are served from a small static pool (see
 * resolve.c).
 */
#ifndef HEAPTRACE_RESOLVE_H
#define HEAPTRACE_RESOLVE_H

#include <stddef.h>

typedef void *(*ht_malloc_fn)(size_t);
typedef void *(*ht_calloc_fn)(size_t, size_t);
typedef void *(*ht_realloc_fn)(void *, size_t);
typedef void (*ht_free_fn)(void *);

/* Real functions. Valid only when ht_resolved is 1. */
extern ht_malloc_fn ht_real_malloc;
extern ht_calloc_fn ht_real_calloc;
extern ht_realloc_fn ht_real_realloc;
extern ht_free_fn ht_real_free;

extern int ht_resolved;  /* 1 once the four functions are known */
extern int ht_resolving; /* 1 during resolution (bootstrap in progress) */

/* Resolves the four functions. If one is missing: message on stderr, then
 * the program is stopped (exit code 127). Must not be called when
 * ht_resolving is already 1. */
void ht_resolve_all(void);

/* Bootstrap pool, used only while ht_resolving is 1. The returned memory is
 * always zeroed. Returns NULL (errno = ENOMEM) if the request is too large
 * or the pool is exhausted. */
void *ht_boot_malloc(size_t size);
void *ht_boot_calloc(size_t nmemb, size_t size);
void *ht_boot_realloc(void *ptr, size_t size);

/* True if ptr belongs to the bootstrap pool. Such a pointer must never be
 * passed to the allocator under test, nor be logged. */
int ht_is_boot_ptr(const void *ptr);

/* Usable size of a pool block (ptr must satisfy ht_is_boot_ptr). */
size_t ht_boot_size(const void *ptr);

#endif
