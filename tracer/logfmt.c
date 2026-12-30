/*
 * logfmt.c: see logfmt.h. No allocation in this file.
 */
#include "logfmt.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h> /* getenv */
#include <string.h> /* strlen */
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* Integer / address to text conversions (task 3.1)                    */
/* ------------------------------------------------------------------ */

size_t ht_fmt_u64(char *dst, uint64_t value)
{
    char tmp[20];
    size_t n = 0;

    do {
        tmp[n++] = (char)('0' + (value % 10));
        value /= 10;
    } while (value != 0);

    for (size_t i = 0; i < n; i++)
        dst[i] = tmp[n - 1 - i];
    return n;
}

size_t ht_fmt_ptr(char *dst, const void *ptr)
{
    static const char digits[] = "0123456789abcdef";
    uintptr_t value = (uintptr_t)ptr;
    char tmp[16];
    size_t n = 0;

    do {
        tmp[n++] = digits[value & 0xf];
        value >>= 4;
    } while (value != 0);

    dst[0] = '0';
    dst[1] = 'x';
    for (size_t i = 0; i < n; i++)
        dst[2 + i] = tmp[n - 1 - i];
    return 2 + n;
}

/* ------------------------------------------------------------------ */
/* Writing                                                            */
/* ------------------------------------------------------------------ */

int ht_write_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t w = write(fd, buf, len);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        buf += w;
        len -= (size_t)w;
    }
    return 0;
}

void ht_err(const char *msg)
{
    (void)ht_write_all(STDERR_FILENO, msg, strlen(msg));
}

/* ------------------------------------------------------------------ */
/* Opening the log (task 3.2)                                         */
/* ------------------------------------------------------------------ */

/* The log descriptor is moved above this value so that it does not take a
 * low number the traced program might expect (requirement 2.1: do not
 * disturb the program). */
#define HT_MIN_LOG_FD 900

#define LOG_UNOPENED (-2)
#define LOG_DISABLED (-1)

static int g_log_fd = LOG_UNOPENED;

static void log_open(void)
{
    const char *path = getenv(HT_LOG_ENV);
    char hdr[64];
    size_t n = 0;
    int fd;

    if (path == NULL || path[0] == '\0')
        path = HT_LOG_DEFAULT_PATH;

    /* O_TRUNC: a new run replaces the previous log.
     * O_APPEND: each write(2) is added at the end, in one piece. */
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) {
        ht_err("heaptrace: cannot open log file '");
        ht_err(path);
        ht_err("' (variable " HT_LOG_ENV "), the program continues without a log\n");
        g_log_fd = LOG_DISABLED;
        return;
    }

    /* Move the descriptor to a high number; on failure (low descriptor
     * limit), keep the number we got. */
    int high = fcntl(fd, F_DUPFD_CLOEXEC, HT_MIN_LOG_FD);
    if (high >= 0) {
        close(fd);
        fd = high;
    }
    g_log_fd = fd;

    /* Header: "# heaptrace v1 pid=12345" */
    static const char prefix[] = "# heaptrace v" ;
    memcpy(hdr, prefix, sizeof prefix - 1);
    n = sizeof prefix - 1;
    n += ht_fmt_u64(hdr + n, HT_LOG_FORMAT_VERSION);
    memcpy(hdr + n, " pid=", 5);
    n += 5;
    n += ht_fmt_u64(hdr + n, (uint64_t)getpid());
    hdr[n++] = '\n';
    if (ht_write_all(g_log_fd, hdr, n) < 0)
        g_log_fd = LOG_DISABLED;
}

/* Returns the log descriptor, or -1 if tracing is disabled. */
static int log_fd(void)
{
    if (g_log_fd == LOG_UNOPENED)
        log_open();
    return g_log_fd;
}

void ht_log_init(void)
{
    (void)log_fd();
}

/* ------------------------------------------------------------------ */
/* Building and writing a line                                        */
/* ------------------------------------------------------------------ */

/* Maximum line length: "R " + 4 fields of at most 20 characters
 * + separators + '\n', i.e. fewer than 120 bytes. */
#define LINE_MAX_LEN 160

struct line {
    char buf[LINE_MAX_LEN];
    size_t len;
};

static void line_start(struct line *l, char kind, uint64_t seq)
{
    l->buf[0] = kind;
    l->buf[1] = ' ';
    l->len = 2;
    l->len += ht_fmt_u64(l->buf + l->len, seq);
}

static void line_u64(struct line *l, uint64_t v)
{
    l->buf[l->len++] = ' ';
    l->len += ht_fmt_u64(l->buf + l->len, v);
}

static void line_ptr(struct line *l, const void *p)
{
    l->buf[l->len++] = ' ';
    l->len += ht_fmt_ptr(l->buf + l->len, p);
}

/* One write per line: the file never contains a line cut in the middle,
 * even if the program is killed right afterwards. */
static void line_flush(struct line *l, int fd)
{
    l->buf[l->len++] = '\n';
    (void)ht_write_all(fd, l->buf, l->len);
}

void ht_log_malloc(uint64_t seq, size_t size, const void *ret)
{
    int fd = log_fd();
    struct line l;

    if (fd < 0)
        return;
    line_start(&l, 'M', seq);
    line_u64(&l, size);
    line_ptr(&l, ret);
    line_flush(&l, fd);
}

void ht_log_calloc(uint64_t seq, size_t nmemb, size_t size, const void *ret)
{
    int fd = log_fd();
    struct line l;

    if (fd < 0)
        return;
    line_start(&l, 'C', seq);
    line_u64(&l, nmemb);
    line_u64(&l, size);
    line_ptr(&l, ret);
    line_flush(&l, fd);
}

void ht_log_realloc(uint64_t seq, const void *old, size_t size, const void *ret)
{
    int fd = log_fd();
    struct line l;

    if (fd < 0)
        return;
    line_start(&l, 'R', seq);
    line_ptr(&l, old);
    line_u64(&l, size);
    line_ptr(&l, ret);
    line_flush(&l, fd);
}

void ht_log_free(uint64_t seq, const void *ptr)
{
    int fd = log_fd();
    struct line l;

    if (fd < 0)
        return;
    line_start(&l, 'F', seq);
    line_ptr(&l, ptr);
    line_flush(&l, fd);
}
