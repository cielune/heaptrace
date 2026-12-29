/*
 * resolve.h : résolution des vraies fonctions d'allocation et amorçage.
 *
 * Le traceur définit malloc, calloc, realloc et free. Pour appeler
 * l'allocateur testé, il le cherche avec dlsym(RTLD_NEXT, ...). Or dlsym peut
 * lui-même demander de la mémoire (typiquement calloc) avant que les vraies
 * fonctions soient connues. Pendant cette fenêtre, les demandes sont servies
 * par une petite réserve statique (voir resolve.c).
 */
#ifndef HEAPTRACE_RESOLVE_H
#define HEAPTRACE_RESOLVE_H

#include <stddef.h>

typedef void *(*ht_malloc_fn)(size_t);
typedef void *(*ht_calloc_fn)(size_t, size_t);
typedef void *(*ht_realloc_fn)(void *, size_t);
typedef void (*ht_free_fn)(void *);

/* Vraies fonctions. Valides seulement quand ht_resolved vaut 1. */
extern ht_malloc_fn ht_real_malloc;
extern ht_calloc_fn ht_real_calloc;
extern ht_realloc_fn ht_real_realloc;
extern ht_free_fn ht_real_free;

extern int ht_resolved;  /* 1 quand les quatre fonctions sont connues */
extern int ht_resolving; /* 1 pendant la résolution (amorçage en cours) */

/* Résout les quatre fonctions. Si l'une est introuvable : message sur stderr
 * puis arrêt du programme (code 127). Ne doit pas être appelée quand
 * ht_resolving vaut déjà 1. */
void ht_resolve_all(void);

/* Réserve d'amorçage, utilisée uniquement tant que ht_resolving vaut 1.
 * La mémoire rendue est toujours à zéro. Renvoie NULL (errno = ENOMEM) si la
 * demande est trop grande ou si la réserve est épuisée. */
void *ht_boot_malloc(size_t size);
void *ht_boot_calloc(size_t nmemb, size_t size);
void *ht_boot_realloc(void *ptr, size_t size);

/* Vrai si ptr appartient à la réserve d'amorçage. Un tel pointeur ne doit
 * jamais être transmis à l'allocateur testé, ni être journalisé. */
int ht_is_boot_ptr(const void *ptr);

/* Taille utile d'un bloc de la réserve (ptr doit vérifier ht_is_boot_ptr). */
size_t ht_boot_size(const void *ptr);

#endif
