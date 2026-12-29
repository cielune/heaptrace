/*
 * invalid_free.c : programme fautif, free d'une adresse invalide.
 *
 * Alloue puis libère correctement un bloc de 32 octets, puis appelle free sur
 * une adresse que l'allocateur n'a jamais retournée (l'intérieur d'un tableau
 * statique, rempli de zéros et aligné sur 16 octets).
 *
 * Événements attendus dans le journal : M=1 F=2 (3 lignes).
 * Résultat attendu de l'analyse : exactement 1 anomalie INVALID_FREE (au seq 3),
 * aucune autre, aucune fuite.
 *
 * Avec glibc, l'en-tête de bloc lu avant l'adresse est nul : free détecte
 * "free(): invalid pointer" et le programme est tué par SIGABRT (code 134
 * dans un shell), avec ou sans traceur.
 */
#include "common.h"

#include <stdlib.h>

static char fake[64] __attribute__((aligned(16))); /* zéros */

int main(void)
{
    char *volatile p = malloc(32);          /* seq 1 */
    if (p == NULL)
        return 1;

    memset(p, 0x42, 32);
    free(p);                                /* seq 2 : normal */

    char *volatile bad = fake + 16;         /* jamais retourné par malloc */
    say("invalid_free: free d'une adresse inconnue...\n");
    free(bad);                              /* seq 3 : INVALID_FREE */

    say("invalid_free: atteint seulement avec un allocateur qui ne détecte rien\n");
    return 0;
}
