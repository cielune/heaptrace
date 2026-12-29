/*
 * realloc_loop.c : programme sain, realloc en boucle.
 *
 * Fait grandir un bloc de 16 en 16 octets jusqu'à 1600 octets (le premier
 * appel est realloc(NULL, 16)), puis le fait rétrécir jusqu'à 16 octets, en
 * vérifiant à chaque étape que le contenu de départ est conservé. Termine par
 * un free.
 *
 * Événements attendus dans le journal : R=199 F=1 (200 lignes).
 * Résultat attendu de l'analyse : 0 anomalie, 0 fuite. Selon l'allocateur,
 * chaque realloc redimensionne sur place ou déplace le bloc ; les deux cas
 * doivent être traités.
 * Code de sortie du programme : 0.
 */
#include "common.h"

#include <stdlib.h>

#define STEP 16
#define MAX 100

int main(void)
{
    unsigned char *p = NULL;
    int bad = 0;

    for (int i = 1; i <= MAX; i++) {            /* 100 R, dont realloc(NULL) */
        p = realloc(p, (size_t)i * STEP);
        if (p == NULL)
            return 1;
        if (i == 1)
            memset(p, 0x5a, STEP);
        for (int j = 0; j < STEP; j++)
            if (p[j] != 0x5a)
                bad++;
    }

    for (int i = MAX - 1; i >= 1; i--) {        /* 99 R */
        p = realloc(p, (size_t)i * STEP);
        if (p == NULL)
            return 1;
        for (int j = 0; j < STEP; j++)
            if (p[j] != 0x5a)
                bad++;
    }

    free(p);                                    /* 1 F */
    say("realloc_loop: %d octets corrompus\n", bad);
    return bad ? 1 : 0;
}
