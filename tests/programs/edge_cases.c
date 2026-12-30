/*
 * edge_cases.c: healthy program, edge cases of the four functions.
 *
 * Covers: free(NULL), malloc and calloc failing (null address logged),
 * realloc(NULL, n), realloc failing (the old block stays alive) and
 * preservation of errno by the tracer.
 *
 * Expected events in the log: M=2 C=1 R=2 F=3 (8 lines), including
 * 3 failures (M, C and R with a null returned address).
 * Expected analysis result: 0 anomalies, 0 leaks (failures are not blocks;
 * free(NULL) is not an error).
 * Program exit code: 0.
 */
#include "common.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>

int main(void)
{
    /* Sizes passed through volatile variables: the compiler can neither
     * guess that the calls fail nor remove them. */
    volatile size_t huge = SIZE_MAX / 2;
    volatile size_t max = SIZE_MAX;
    int errors = 0;

    free(NULL);                                     /* F 0x0 */

    errno = 0;
    void *p = malloc(huge);                         /* M failure */
    if (p != NULL || errno != ENOMEM) {
        say("edge_cases: malloc(huge) should have failed with ENOMEM\n");
        errors++;
    }

    errno = 0;
    p = calloc(max, 2);                             /* C failure (overflow) */
    if (p != NULL || errno != ENOMEM) {
        say("edge_cases: calloc(max, 2) should have failed with ENOMEM\n");
        errors++;
    }

    p = realloc(NULL, 64);                          /* R null old = malloc */
    if (p == NULL)
        return 1;
    memset(p, 7, 64);

    errno = 0;
    void *q = realloc(p, huge);                     /* R failure: p stays alive */
    if (q != NULL || errno != ENOMEM) {
        say("edge_cases: realloc(p, huge) should have failed with ENOMEM\n");
        errors++;
    } else if (((unsigned char *)p)[63] != 7) {
        say("edge_cases: the old block was modified\n");
        errors++;
    }
    free(p);                                        /* F: p had stayed alive */

    errno = 1234;
    void *r = malloc(32);                           /* M */
    if (errno != 1234) {
        say("edge_cases: errno modified by a successful malloc\n");
        errors++;
    }
    errno = 4321;
    free(r);                                        /* F */
    if (errno != 4321) {
        say("edge_cases: errno modified by free\n");
        errors++;
    }

    say("edge_cases: %d error(s)\n", errors);
    return errors ? 1 : 0;
}
