/*
 * bump_alloc.c: tiny test allocator, used only by `make test` to check the
 * --alloc option and the tracer's reentrancy guard.
 *
 * This is NOT a student allocator. It advances a pointer through a large
 * static area and never frees.
 *
 * Deliberate quirk: calloc and realloc call malloc (and free) by name. When
 * the tracer is preloaded before this file, those internal calls land on the
 * tracer's malloc: without a reentrancy guard, a calloc would be logged
 * twice (C then M), and a realloc three times.
 *
 * When the library starts, a "bump_alloc: loaded" message is written on
 * stderr; at the end, the number of calls received by each function.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#define ARENA_SIZE (256u * 1024 * 1024)
#define HEADER 16

static unsigned char g_arena[ARENA_SIZE] __attribute__((aligned(4096)));
static size_t g_used;
static unsigned long g_calls_malloc, g_calls_calloc, g_calls_realloc, g_calls_free;

void *malloc(size_t size)
{
    g_calls_malloc++;
    size_t rounded = (size + 15) & ~(size_t)15;
    if (size > ARENA_SIZE || HEADER + rounded > ARENA_SIZE - g_used)
        return NULL;
    unsigned char *block = g_arena + g_used;
    g_used += HEADER + rounded;
    memcpy(block, &size, sizeof size);
    return block + HEADER;
}

void free(void *ptr)
{
    (void)ptr;
    g_calls_free++;
}

void *calloc(size_t nmemb, size_t size)
{
    g_calls_calloc++;
    size_t total;
    if (__builtin_mul_overflow(nmemb, size, &total))
        return NULL;
    void *p = malloc(total); /* internal call, deliberately through the public name */
    if (p != NULL)
        memset(p, 0, total);
    return p;
}

void *realloc(void *ptr, size_t size)
{
    g_calls_realloc++;
    if (ptr == NULL)
        return malloc(size);
    if (size == 0) {
        free(ptr);
        return NULL;
    }
    size_t old;
    memcpy(&old, (unsigned char *)ptr - HEADER, sizeof old);
    void *fresh = malloc(size);
    if (fresh == NULL)
        return NULL; /* the old block stays valid */
    memcpy(fresh, ptr, old < size ? old : size);
    free(ptr);
    return fresh;
}

static size_t fmt(char *dst, unsigned long v)
{
    char tmp[24];
    size_t n = 0, i;
    do {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    for (i = 0; i < n; i++)
        dst[i] = tmp[n - 1 - i];
    return n;
}

static void put(const char *s)
{
    ssize_t w = write(STDERR_FILENO, s, strlen(s));
    (void)w;
}

static void put_count(const char *name, unsigned long v)
{
    char num[24];
    size_t n = fmt(num, v);
    num[n] = '\0';
    put(" ");
    put(name);
    put("=");
    put(num);
}

__attribute__((constructor)) static void on_load(void)
{
    put("bump_alloc: loaded\n");
}

__attribute__((destructor)) static void on_exit_report(void)
{
    put("bump_alloc: calls received:");
    put_count("malloc", g_calls_malloc);
    put_count("calloc", g_calls_calloc);
    put_count("realloc", g_calls_realloc);
    put_count("free", g_calls_free);
    put("\n");
}
