/*
 * common.h: utilities shared by the test programs.
 *
 * say() writes to standard output with write(2), without stdio. Reason: the
 * first printf to a pipe or a file makes libc allocate a buffer; it would
 * show up in the log as one more block (or even a leak) and would skew the
 * expected results. The programs never print an address, so that their
 * output is identical from one run to the next (ASLR) and comparable with
 * and without the tracer.
 */
#ifndef HEAPTRACE_TEST_COMMON_H
#define HEAPTRACE_TEST_COMMON_H

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static inline void say(const char *fmt, ...)
{
    char buf[256];
    va_list ap;

    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > 0) {
        ssize_t w = write(STDOUT_FILENO, buf, (size_t)n < sizeof buf ? (size_t)n : sizeof buf - 1);
        (void)w;
    }
}

#endif
