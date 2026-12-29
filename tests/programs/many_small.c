/*
 * many_small.c : programme sain, nombreux petits blocs.
 *
 * Alloue 1000 blocs de 8 à 39 octets, les remplit, vérifie leur contenu, puis
 * les libère dans l'ordre d'allocation.
 *
 * Événements attendus dans le journal : M=1000 F=1000 (2000 lignes).
 * Résultat attendu de l'analyse : 0 anomalie, 0 fuite, pic à 1000 blocs
 * vivants.
 * Code de sortie du programme : 0.
 */
#include "common.h"

#include <stdlib.h>

#define N 1000

int main(void)
{
    static unsigned char *blocks[N]; /* static : pas dans la pile, pas d'allocation */
    int bad = 0;

    for (int i = 0; i < N; i++) {
        size_t size = 8 + (size_t)(i % 32);
        blocks[i] = malloc(size);
        if (blocks[i] == NULL)
            return 1;
        memset(blocks[i], i & 0xff, size);
    }

    for (int i = 0; i < N; i++) {
        size_t size = 8 + (size_t)(i % 32);
        for (size_t j = 0; j < size; j++)
            if (blocks[i][j] != (unsigned char)(i & 0xff))
                bad++;
    }

    for (int i = 0; i < N; i++)
        free(blocks[i]);

    say("many_small: %d blocs, %d octets corrompus\n", N, bad);
    return bad ? 1 : 0;
}
