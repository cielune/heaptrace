/*
 * logfmt.h : heaptrace log writer, with no allocation at all.
 *
 * This whole module uses only stack buffers and the write(2) system call:
 * no printf, no fopen, no malloc (requirement 2.2).
 *
 * Line format (see the design document):
 *   M <seq> <size> <ptr>
 *   C <seq> <nmemb> <size> <ptr>
 *   R <seq> <old_ptr> <size> <ptr>
 *   F <seq> <ptr>
 */
#ifndef HEAPTRACE_LOGFMT_H
#define HEAPTRACE_LOGFMT_H

#include <stddef.h>
#include <stdint.h>

#define HT_LOG_FORMAT_VERSION 1
#define HT_LOG_DEFAULT_PATH "heaptrace.log"
#define HT_LOG_ENV "HEAPTRACE_OUT"

/* Conversion primitives (task 3.1). They write into dst, without a
 * terminating NUL, and return the number of bytes written.
 *   ht_fmt_u64: at most 20 bytes ("18446744073709551615")
 *   ht_fmt_ptr: at most 18 bytes ("0x" + 16 digits); NULL gives "0x0" */
size_t ht_fmt_u64(char *dst, uint64_t value);
size_t ht_fmt_ptr(char *dst, const void *ptr);

/* Complete write to a descriptor: loops on partial writes and on EINTR.
 * Returns 0 on success, -1 otherwise. */
int ht_write_all(int fd, const char *buf, size_t len);

/* Message on stderr (NUL-terminated string, no allocation). */
void ht_err(const char *msg);

/* Log (task 3.2). Opened on first use, or when the library is loaded by
 * ht_log_init (so that a program that makes no allocation call still leaves
 * a log with its header). If the file cannot be opened, a message is written
 * once on stderr and tracing is disabled (the program keeps running). */
void ht_log_init(void);
void ht_log_malloc(uint64_t seq, size_t size, const void *ret);
void ht_log_calloc(uint64_t seq, size_t nmemb, size_t size, const void *ret);
void ht_log_realloc(uint64_t seq, const void *old, size_t size, const void *ret);
void ht_log_free(uint64_t seq, const void *ptr);

#endif
