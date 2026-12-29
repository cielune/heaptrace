/*
 * free_disorder.c : programme sain, libérations dans le désordre.
 *
 * Alloue 64 blocs de tailles variées, les libère dans un ordre mélangé (pas de
 * 37 modulo 64, qui parcourt chaque indice une fois), réalloue 32 blocs dans
 * les trous laissés, puis les libère en ordre inverse.
 *
 * Événements attendus dans le journal : M=96 F=96 (192 lignes).
 * Résultat attendu de l'analyse : 0 anomalie, 0 fuite. Des adresses sont très
 * probablement réutilisées : elles doivent être traitées comme de nouveaux
 * blocs, sans faux DOUBLE_FREE.
 * Code de sortie du programme : 0.
 */
#include "common.h"

#include <stdlib.h>

#define N 64
#define M 32

static void *first[N];
static void *second[M];

int main(void)
{
    for (int i = 0; i < N; i++) {
        first[i] = malloc(16 + (size_t)i * 24);
        if (first[i] == NULL)
            return 1;
        memset(first[i], i, 16);
    }

    for (int k = 0; k < N; k++) {
        int i = (k * 37) % N;
        free(first[i]);
    }

    for (int i = 0; i < M; i++) {
        second[i] = malloc(32 + (size_t)i * 40);
        if (second[i] == NULL)
            return 1;
        memset(second[i], i, 32);
    }

    for (int i = M - 1; i >= 0; i--)
        free(second[i]);

    say("free_disorder: %d + %d blocs\n", N, M);
    return 0;
}
