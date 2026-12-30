/*
 * double_free.c: faulty program, double free.
 *
 * Allocates a 48-byte block, frees it, then frees it a second time.
 *
 * Expected events in the log: M=1 F=2 (3 lines).
 * Expected analysis result: exactly 1 DOUBLE_FREE anomaly (at seq 3),
 * no other anomaly, no leak.
 *
 * With glibc, the second free is detected ("free(): double free detected in
 * tcache 2") and the program is killed by SIGABRT: exit code 134 in a
 * shell, with or without the tracer. The tracer logs the free BEFORE calling
 * the real function, so the line of the second free is in the log.
 */
#include "common.h"

#include <stdlib.h>

int main(void)
{
    char *volatile p = malloc(48);  /* seq 1; volatile: no compiler diagnostic */
    if (p == NULL)
        return 1;

    memset(p, 0x42, 48);
    free(p);                        /* seq 2 */
    say("double_free: second free...\n");
    free(p);                        /* seq 3 : DOUBLE_FREE */

    say("double_free: reached only with an allocator that detects nothing\n");
    return 0;
}
