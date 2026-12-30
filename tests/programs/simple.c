/*
 * simple.c: healthy program, simple allocations.
 *
 * Expected events in the log: M=2 C=1 R=1 F=3 (7 lines).
 * Expected analysis result: 0 anomalies, 0 leaks, peak of 100 + 24 + 160 =
 * 284 live bytes after the realloc.
 * Program exit code: 0.
 */
#include "common.h"

#include <stdlib.h>

int main(void)
{
    char *a = malloc(100);          /* M 100 */
    long *b = calloc(10, 8);        /* C 10 8 */
    char *c = malloc(24);           /* M 24 */
    if (a == NULL || b == NULL || c == NULL)
        return 1;

    memset(a, 'a', 100);
    for (int i = 0; i < 10; i++)
        b[i] = i * i;

    b = realloc(b, 160);            /* R: grows the calloc block */
    if (b == NULL)
        return 1;
    for (int i = 10; i < 20; i++)
        b[i] = i * i;

    long sum = 0;
    for (int i = 0; i < 20; i++)
        sum += b[i];
    say("simple: sum=%ld a[99]=%c\n", sum, a[99]);

    free(a);                        /* F */
    free(b);                        /* F */
    free(c);                        /* F */
    return 0;
}
