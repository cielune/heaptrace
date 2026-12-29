/*
 * bump_alloc.c : mini-allocateur de test, utilisé seulement par `make test`
 * pour vérifier l'option --alloc et la garde de réentrance du traceur.
 *
 * Ce n'est PAS un allocateur d'étudiant. Il avance un pointeur dans une grande
 * zone statique et ne libère jamais.
 *
 * Particularité voulue : calloc et realloc appellent malloc (et free) par leur
 * nom. Quand le traceur est préchargé avant ce fichier, ces appels internes
 * retombent sur le malloc du traceur : sans garde de réentrance, un calloc
 * serait journalisé deux fois (C puis M), un realloc trois fois.
 *
 * Au démarrage de la bibliothèque, un message "bump_alloc: chargé" est écrit
 * sur stderr ; à la fin, le nombre d'appels reçus par chaque fonction.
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
    void *p = malloc(total); /* appel interne, volontairement par le nom public */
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
        return NULL; /* l'ancien bloc reste valide */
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
    put("bump_alloc: chargé\n");
}

__attribute__((destructor)) static void on_exit_report(void)
{
    put("bump_alloc: appels reçus :");
    put_count("malloc", g_calls_malloc);
    put_count("calloc", g_calls_calloc);
    put_count("realloc", g_calls_realloc);
    put_count("free", g_calls_free);
    put("\n");
}
