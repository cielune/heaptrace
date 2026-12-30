/*
 * realloc_loop.c: healthy program, realloc in a loop.
 *
 * Grows a block 16 bytes at a time up to 1600 bytes (the first call is
 * realloc(NULL, 16)), then shrinks it down to 16 bytes, checking at each
 * step that the initial content is preserved. Ends with a free.
 *
 * Expected events in the log: R=199 F=1 (200 lines).
 * Expected analysis result: 0 anomalies, 0 leaks. Depending on the
 * allocator, each realloc resizes in place or moves the block; both cases
 * must be handled.
 * Program exit code: 0.
 */
#include "common.h"

#include <stdlib.h>

#define STEP 16
#define MAX 100

int main(void)
{
    unsigned char *p = NULL;
    int bad = 0;

    for (int i = 1; i <= MAX; i++) {            /* 100 R, including realloc(NULL) */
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
    say("realloc_loop: %d corrupted bytes\n", bad);
    return bad ? 1 : 0;
}
