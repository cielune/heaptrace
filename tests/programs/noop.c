/*
 * noop.c: empty program, with no allocation call at all.
 *
 * Serves as a baseline: any event it produces in a log comes from the
 * process itself and not from the program (for example the UBSan runtime,
 * which allocates once at startup in the "test-ubsan" build of the tracer).
 * tests/run_tracer_tests.sh subtracts this number of events from the
 * expected results.
 *
 * Expected events in the log with the normal tracer: none (header only).
 * Expected analysis result: empty log, 0 anomalies, 0 leaks.
 * Program exit code: 0.
 */
int main(void)
{
    return 0;
}
