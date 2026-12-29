/*
 * logfmt.h : écriture du journal heaptrace, sans aucune allocation.
 *
 * Tout ce module n'utilise que des tampons sur la pile et l'appel système
 * write(2) : pas de printf, pas de fopen, pas de malloc (exigence 2.2).
 *
 * Format d'une ligne (voir le document de conception) :
 *   M <seq> <taille> <ptr>
 *   C <seq> <nmemb> <taille> <ptr>
 *   R <seq> <ancien_ptr> <taille> <ptr>
 *   F <seq> <ptr>
 */
#ifndef HEAPTRACE_LOGFMT_H
#define HEAPTRACE_LOGFMT_H

#include <stddef.h>
#include <stdint.h>

#define HT_LOG_FORMAT_VERSION 1
#define HT_LOG_DEFAULT_PATH "heaptrace.log"
#define HT_LOG_ENV "HEAPTRACE_OUT"

/* Primitives de conversion (tâche 3.1). Elles écrivent dans dst, sans
 * terminateur nul, et renvoient le nombre d'octets écrits.
 *   ht_fmt_u64 : 20 octets au plus ("18446744073709551615")
 *   ht_fmt_ptr : 18 octets au plus ("0x" + 16 chiffres) ; NULL donne "0x0" */
size_t ht_fmt_u64(char *dst, uint64_t value);
size_t ht_fmt_ptr(char *dst, const void *ptr);

/* Écriture complète sur un descripteur : boucle sur les écritures
 * partielles et sur EINTR. Renvoie 0 en cas de succès, -1 sinon. */
int ht_write_all(int fd, const char *buf, size_t len);

/* Message sur stderr (chaîne terminée par un nul, sans allocation). */
void ht_err(const char *msg);

/* Journal (tâche 3.2). L'ouverture est paresseuse : elle a lieu au premier
 * événement. Si le fichier ne peut pas être ouvert, un message est écrit une
 * fois sur stderr et le traçage est désactivé (le programme continue). */
void ht_log_malloc(uint64_t seq, size_t size, const void *ret);
void ht_log_calloc(uint64_t seq, size_t nmemb, size_t size, const void *ret);
void ht_log_realloc(uint64_t seq, const void *old, size_t size, const void *ret);
void ht_log_free(uint64_t seq, const void *ptr);

#endif
