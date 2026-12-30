/*
 * invalid_free.c: faulty program, free of an invalid address.
 *
 * Allocates then correctly frees a 32-byte block, then calls free on an
 * address the allocator never returned (the inside of a static array,
 * zero-filled and aligned on 16 bytes).
 *
 * Expected events in the log: M=1 F=2 (3 lines).
 * Expected analysis result: exactly 1 INVALID_FREE anomaly (at seq 3),
 * no other anomaly, no leak.
 *
 * With glibc, the block header read before the address is zero: free detects
 * "free(): invalid pointer" and the program is killed by SIGABRT (code 134
 * in a shell), with or without the tracer.
 */
#include "common.h"

#include <stdlib.h>

static char fake[64] __attribute__((aligned(16))); /* zeros */

int main(void)
{
    char *volatile p = malloc(32);          /* seq 1 */
    if (p == NULL)
        return 1;

    memset(p, 0x42, 32);
    free(p);                                /* seq 2: normal */

    char *volatile bad = fake + 16;         /* never returned by malloc */
    say("invalid_free: free of an unknown address...\n");
    free(bad);                              /* seq 3: INVALID_FREE */

    say("invalid_free: reached only with an allocator that detects nothing\n");
    return 0;
}
