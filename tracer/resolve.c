/*
 * resolve.c : résolution paresseuse par dlsym(RTLD_NEXT) et amorçage.
 *
 * Mécanisme central du projet : le traceur est préchargé avant l'allocateur
 * testé. dlsym(RTLD_NEXT, "malloc") cherche la définition de "malloc" dans les
 * bibliothèques situées après le traceur dans l'ordre de recherche, c'est-à-
 * dire l'allocateur testé (ou glibc s'il n'y en a pas d'autre).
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
/* Réserve d'amorçage (tâche 3.4)                                      */
/* ------------------------------------------------------------------ */

/* Allocateur linéaire : on ne libère jamais. La réserve est en zone .bss, donc
 * déjà remplie de zéros (ce que calloc exige). Chaque bloc est précédé d'un
 * en-tête de 16 octets qui garde sa taille, pour que realloc puisse copier. */
#define BOOT_ARENA_SIZE (64 * 1024)
#define BOOT_HEADER 16
#define BOOT_ALIGN 16

static unsigned char g_boot_arena[BOOT_ARENA_SIZE] __attribute__((aligned(BOOT_ALIGN)));
static size_t g_boot_used;

int ht_is_boot_ptr(const void *ptr)
{
    const unsigned char *p = ptr;
    return p >= g_boot_arena && p < g_boot_arena + BOOT_ARENA_SIZE;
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

    if (size > BOOT_ARENA_SIZE) { /* évite le dépassement dans l'arrondi */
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
    return ht_boot_malloc(total); /* déjà à zéro */
}

void *ht_boot_realloc(void *ptr, size_t size)
{
    void *fresh;

    if (ptr == NULL)
        return ht_boot_malloc(size);
    if (!ht_is_boot_ptr(ptr)) {
        /* Ne devrait pas arriver : on ne connaît pas la taille de ce bloc. */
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
/* Résolution (tâches 3.3 et 3.4)                                      */
/* ------------------------------------------------------------------ */

static void *resolve_symbol(const char *name)
{
    void *sym = dlsym(RTLD_NEXT, name);

    if (sym == NULL) {
        const char *why = dlerror();

        ht_err("heaptrace: impossible de résoudre '");
        ht_err(name);
        ht_err("' avec dlsym(RTLD_NEXT) : ");
        ht_err(why != NULL ? why : "raison inconnue");
        ht_err("\nheaptrace: vérifiez la bibliothèque donnée à --alloc ; arrêt du programme\n");
        _exit(127);
    }
    return sym;
}

#ifdef HEAPTRACE_TEST_BOOTSTRAP
/* Variante de test (make test) : simule un dlsym qui alloue, en appelant les
 * quatre fonctions pendant la fenêtre d'amorçage, puis en les utilisant une
 * fois la résolution terminée. */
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
    free(g_test_a); /* ignoré : la vraie free n'est pas encore connue */
#endif

#ifdef HEAPTRACE_TEST_MISSING_SYMBOL
    /* Variante de test : un symbole introuvable doit arrêter le programme
     * avec un message explicite (exigence 2.4). */
    ht_real_malloc = (ht_malloc_fn)resolve_symbol("heaptrace_symbole_inexistant");
#else
    ht_real_malloc = (ht_malloc_fn)resolve_symbol("malloc");
#endif
    ht_real_calloc = (ht_calloc_fn)resolve_symbol("calloc");
    ht_real_realloc = (ht_realloc_fn)resolve_symbol("realloc");
    ht_real_free = (ht_free_fn)resolve_symbol("free");

    ht_resolving = 0;
    ht_resolved = 1;

#ifdef HEAPTRACE_TEST_BOOTSTRAP
    free(g_test_a);                    /* pointeur de la réserve : ignoré, non journalisé */
    g_test_b = realloc(g_test_b, 200); /* migré vers l'allocateur testé, journalisé "R 0x0" */
    free(g_test_b);                    /* journalisé normalement */
#endif

    errno = saved_errno;
}
