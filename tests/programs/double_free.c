/*
 * double_free.c : programme fautif, double free.
 *
 * Alloue un bloc de 48 octets, le libère, puis le libère une seconde fois.
 *
 * Événements attendus dans le journal : M=1 F=2 (3 lignes).
 * Résultat attendu de l'analyse : exactement 1 anomalie DOUBLE_FREE (au seq 3),
 * aucune autre, aucune fuite.
 *
 * Avec glibc, le second free est détecté ("free(): double free detected in
 * tcache 2") et le programme est tué par SIGABRT : code de sortie 134 dans un
 * shell, avec ou sans traceur. Le traceur journalise le free AVANT d'appeler
 * la vraie fonction, donc la ligne du second free est bien dans le journal.
 */
#include "common.h"

#include <stdlib.h>

int main(void)
{
    char *volatile p = malloc(48);  /* seq 1 ; volatile : pas de diagnostic du compilateur */
    if (p == NULL)
        return 1;

    memset(p, 0x42, 48);
    free(p);                        /* seq 2 */
    say("double_free: second free...\n");
    free(p);                        /* seq 3 : DOUBLE_FREE */

    say("double_free: atteint seulement avec un allocateur qui ne détecte rien\n");
    return 0;
}
