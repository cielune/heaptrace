/*
 * common.h : utilitaires partagés par les programmes d'essai.
 *
 * say() écrit sur la sortie standard avec write(2), sans stdio. Raison : le
 * premier printf vers un tube ou un fichier fait allouer un tampon par la
 * libc ; il apparaîtrait dans le journal comme un bloc de plus (voire une
 * fuite) et fausserait les résultats attendus. Les programmes n'affichent
 * jamais d'adresse, pour que leur sortie soit identique d'une exécution à
 * l'autre (ASLR) et comparable avec et sans traceur.
 */
#ifndef HEAPTRACE_TEST_COMMON_H
#define HEAPTRACE_TEST_COMMON_H

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static inline void say(const char *fmt, ...)
{
    char buf[256];
    va_list ap;

    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > 0) {
        ssize_t w = write(STDOUT_FILENO, buf, (size_t)n < sizeof buf ? (size_t)n : sizeof buf - 1);
        (void)w;
    }
}

#endif
