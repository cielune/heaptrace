/*
 * edge_cases.c : programme sain, cas limites des quatre fonctions.
 *
 * Couvre : free(NULL), malloc et calloc qui échouent (adresse nulle journalisée),
 * realloc(NULL, n), realloc qui échoue (l'ancien bloc reste vivant) et
 * préservation d'errno par le traceur.
 *
 * Événements attendus dans le journal : M=2 C=1 R=2 F=3 (8 lignes), dont
 * 3 échecs (M, C et R avec une adresse retournée nulle).
 * Résultat attendu de l'analyse : 0 anomalie, 0 fuite (les échecs ne sont pas
 * des blocs ; free(NULL) n'est pas une erreur).
 * Code de sortie du programme : 0.
 */
#include "common.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>

int main(void)
{
    /* Tailles passées par des variables volatiles : le compilateur ne peut ni
     * deviner qu'elles échouent, ni supprimer les appels. */
    volatile size_t huge = SIZE_MAX / 2;
    volatile size_t max = SIZE_MAX;
    int errors = 0;

    free(NULL);                                     /* F 0x0 */

    errno = 0;
    void *p = malloc(huge);                         /* M échec */
    if (p != NULL || errno != ENOMEM) {
        say("edge_cases: malloc(huge) devait échouer avec ENOMEM\n");
        errors++;
    }

    errno = 0;
    p = calloc(max, 2);                             /* C échec (dépassement) */
    if (p != NULL || errno != ENOMEM) {
        say("edge_cases: calloc(max, 2) devait échouer avec ENOMEM\n");
        errors++;
    }

    p = realloc(NULL, 64);                          /* R ancien nul = malloc */
    if (p == NULL)
        return 1;
    memset(p, 7, 64);

    errno = 0;
    void *q = realloc(p, huge);                     /* R échec : p reste vivant */
    if (q != NULL || errno != ENOMEM) {
        say("edge_cases: realloc(p, huge) devait échouer avec ENOMEM\n");
        errors++;
    } else if (((unsigned char *)p)[63] != 7) {
        say("edge_cases: l'ancien bloc a été modifié\n");
        errors++;
    }
    free(p);                                        /* F : p était resté vivant */

    errno = 1234;
    void *r = malloc(32);                           /* M */
    if (errno != 1234) {
        say("edge_cases: errno modifié par un malloc réussi\n");
        errors++;
    }
    errno = 4321;
    free(r);                                        /* F */
    if (errno != 4321) {
        say("edge_cases: errno modifié par free\n");
        errors++;
    }

    say("edge_cases: %d erreur(s)\n", errors);
    return errors ? 1 : 0;
}
