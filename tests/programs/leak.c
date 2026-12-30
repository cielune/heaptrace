/*
 * leak.c: faulty program, memory leak.
 *
 * Allocates three blocks (32, 128 and 64 bytes), frees only one (the 128).
 *
 * Expected events in the log: M=3 F=1 (4 lines).
 * Expected analysis result: exactly 2 LEAK anomalies (32 bytes allocated at
 * seq 1, 64 bytes allocated at seq 3), no other anomaly.
 * Program exit code: 0 (a leak does not make the program fail).
 */
#include "common.h"

#include <stdlib.h>

int main(void)
{
    char *a = malloc(32);   /* seq 1, never freed */
    char *b = malloc(128);  /* seq 2, freed */
    char *c = malloc(64);   /* seq 3, never freed */
    if (a == NULL || b == NULL || c == NULL)
        return 1;

    memset(a, 1, 32);
    memset(b, 2, 128);
    memset(c, 3, 64);
    say("leak: 2 blocks not freed\n");

    free(b);                /* seq 4 */
    return 0;
}
