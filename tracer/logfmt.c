/*
 * logfmt.c : voir logfmt.h. Aucune allocation dans ce fichier.
 */
#include "logfmt.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h> /* getenv */
#include <string.h> /* strlen */
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* Conversions entier / adresse vers texte (tâche 3.1)                 */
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
/* Écriture                                                            */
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
/* Ouverture du journal (tâche 3.2)                                    */
/* ------------------------------------------------------------------ */

/* Les descripteurs du journal sont placés au-dessus de cette valeur pour ne
 * pas prendre un numéro bas que le programme tracé pourrait attendre
 * (exigence 2.1 : ne pas perturber le programme). */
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

    /* O_TRUNC : un nouveau lancement remplace le journal précédent.
     * O_APPEND : chaque write(2) est ajouté à la fin, d'un seul bloc. */
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) {
        ht_err("heaptrace: impossible d'ouvrir le journal '");
        ht_err(path);
        ht_err("' (variable " HT_LOG_ENV "), le programme continue sans journal\n");
        g_log_fd = LOG_DISABLED;
        return;
    }

    /* Déplace le descripteur vers un numéro élevé ; en cas d'échec (limite
     * de descripteurs basse), on garde le numéro obtenu. */
    int high = fcntl(fd, F_DUPFD_CLOEXEC, HT_MIN_LOG_FD);
    if (high >= 0) {
        close(fd);
        fd = high;
    }
    g_log_fd = fd;

    /* En-tête : "# heaptrace v1 pid=12345" */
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

/* Renvoie le descripteur du journal, ou -1 si le traçage est désactivé. */
static int log_fd(void)
{
    if (g_log_fd == LOG_UNOPENED)
        log_open();
    return g_log_fd;
}

/* ------------------------------------------------------------------ */
/* Construction et écriture d'une ligne                                */
/* ------------------------------------------------------------------ */

/* Taille maximale d'une ligne : "R " + 4 champs de 20 caractères au plus
 * + séparateurs + '\n', soit moins de 120 octets. */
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

/* Une seule écriture par ligne : le fichier ne contient jamais de ligne
 * coupée au milieu, même si le programme est tué juste après. */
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
