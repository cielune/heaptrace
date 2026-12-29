/*
 * tracer.c : les quatre fonctions interceptées (malloc, calloc, realloc, free).
 *
 * Pour chaque appel du programme :
 *   1. on numérote l'appel (seq) à l'entrée ;
 *   2. on appelle la vraie fonction (l'allocateur testé) ;
 *   3. on écrit une ligne dans le journal ;
 *   4. on rend exactement la valeur de la vraie fonction, errno compris.
 *
 * Trois cas particuliers, traités avant tout le reste :
 *   - amorçage : dlsym est en train de résoudre les vraies fonctions et
 *     demande de la mémoire -> réserve statique, rien n'est journalisé ;
 *   - réentrance : une allocation survient pendant qu'on est déjà dans une
 *     interception (typiquement l'allocateur testé qui appelle malloc, qui
 *     tombe sur notre malloc) -> transmise telle quelle, non journalisée ;
 *   - pointeur de la réserve d'amorçage passé à free/realloc.
 *
 * Programmes mono-thread uniquement (voir les exigences) : le compteur de
 * séquence est atomique et la garde est locale au thread, mais la résolution
 * paresseuse et l'ouverture du journal ne sont pas protégées.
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

/* Garde de réentrance (tâche 3.5). Modèle de TLS "initial-exec" : l'accès ne
 * passe pas par __tls_get_addr, qui pourrait lui-même allouer. */
static __thread int g_in_hook __attribute__((tls_model("initial-exec")));

static uint64_t g_seq;

static inline uint64_t next_seq(void)
{
    return __atomic_add_fetch(&g_seq, 1, __ATOMIC_RELAXED);
}

/* Vérifie que les vraies fonctions sont connues, et les résout au besoin.
 * Renvoie 1 si on est en pleine résolution : l'appelant doit alors utiliser la
 * réserve d'amorçage (tâches 3.3 et 3.4). */
static inline int in_bootstrap(void)
{
    if (UNLIKELY(!ht_resolved)) {
        if (ht_resolving)
            return 1;
        ht_resolve_all();
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* malloc, calloc (tâches 3.6 et 3.7)                                  */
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
    int saved_errno = errno; /* tâche 3.8 : errno de la vraie fonction */
    ht_log_malloc(seq, size, ret); /* ret == NULL : échec journalisé tel quel */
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

/* realloc d'un pointeur de la réserve d'amorçage, après la résolution. Un tel
 * bloc ne vient pas de l'allocateur testé : on en crée un nouveau chez lui et
 * on copie. Le journal le présente comme une allocation neuve
 * (ancien pointeur nul), puisque l'ancien bloc n'a jamais été journalisé. */
static void *realloc_from_boot(void *old, size_t size)
{
    int logged = !g_in_hook;
    uint64_t seq = 0;

    if (size == 0)
        return NULL; /* la réserve ne se libère pas */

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
        return; /* la réserve ne se libère pas ; rien à faire */
    if (UNLIKELY(ht_is_boot_ptr(ptr)))
        return; /* idem, et jamais journalisé */
    if (g_in_hook) {
        ht_real_free(ptr);
        return;
    }

    g_in_hook = 1;
    int entry_errno = errno;
    uint64_t seq = next_seq();

    /* free n'a pas de valeur de retour à noter : on journalise AVANT l'appel.
     * Ainsi un free fautif qui fait planter l'allocateur testé (double free
     * détecté par glibc, par exemple) reste visible dans le journal. */
    ht_log_free(seq, ptr);

    errno = entry_errno; /* la vraie free voit le même errno qu'en l'absence de traceur */
    ht_real_free(ptr);
    int saved_errno = errno;
    g_in_hook = 0;
    errno = saved_errno;
}
