/*
 * many_small.c: healthy program, many small blocks.
 *
 * Allocates 1000 blocks of 8 to 39 bytes, fills them, checks their content,
 * then frees them in allocation order.
 *
 * Expected events in the log: M=1000 F=1000 (2000 lines).
 * Expected analysis result: 0 anomalies, 0 leaks, peak of 1000 live blocks.
 * Program exit code: 0.
 */
#include "common.h"

#include <stdlib.h>

#define N 1000

int main(void)
{
    static unsigned char *blocks[N]; /* static: not on the stack, no allocation */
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

    say("many_small: %d blocks, %d corrupted bytes\n", N, bad);
    return bad ? 1 : 0;
}
