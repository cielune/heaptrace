/*
 * free_disorder.c: healthy program, frees in scrambled order.
 *
 * Allocates 64 blocks of varied sizes, frees them in a shuffled order (step
 * of 37 modulo 64, which visits each index once), allocates 32 blocks again
 * in the holes left behind, then frees them in reverse order.
 *
 * Expected events in the log: M=96 F=96 (192 lines).
 * Expected analysis result: 0 anomalies, 0 leaks. Addresses are very
 * likely reused: they must be treated as new blocks, with no false
 * DOUBLE_FREE.
 * Program exit code: 0.
 */
#include "common.h"

#include <stdlib.h>

#define N 64
#define M 32

static void *first[N];
static void *second[M];

int main(void)
{
    for (int i = 0; i < N; i++) {
        first[i] = malloc(16 + (size_t)i * 24);
        if (first[i] == NULL)
            return 1;
        memset(first[i], i, 16);
    }

    for (int k = 0; k < N; k++) {
        int i = (k * 37) % N;
        free(first[i]);
    }

    for (int i = 0; i < M; i++) {
        second[i] = malloc(32 + (size_t)i * 40);
        if (second[i] == NULL)
            return 1;
        memset(second[i], i, 32);
    }

    for (int i = M - 1; i >= 0; i--)
        free(second[i]);

    say("free_disorder: %d + %d blocks\n", N, M);
    return 0;
}
