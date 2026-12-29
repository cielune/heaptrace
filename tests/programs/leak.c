/*
 * leak.c : programme fautif, fuite mémoire.
 *
 * Alloue trois blocs (32, 128 et 64 octets), n'en libère qu'un (celui de 128).
 *
 * Événements attendus dans le journal : M=3 F=1 (4 lignes).
 * Résultat attendu de l'analyse : exactement 2 anomalies LEAK (32 octets
 * alloués au seq 1, 64 octets alloués au seq 3), aucune autre.
 * Code de sortie du programme : 0 (une fuite ne fait pas échouer le programme).
 */
#include "common.h"

#include <stdlib.h>

int main(void)
{
    char *a = malloc(32);   /* seq 1, jamais libéré */
    char *b = malloc(128);  /* seq 2, libéré */
    char *c = malloc(64);   /* seq 3, jamais libéré */
    if (a == NULL || b == NULL || c == NULL)
        return 1;

    memset(a, 1, 32);
    memset(b, 2, 128);
    memset(c, 3, 64);
    say("leak: 2 blocs non libérés\n");

    free(b);                /* seq 4 */
    return 0;
}
