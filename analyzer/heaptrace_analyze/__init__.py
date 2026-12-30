"""heaptrace_analyze : heaptrace log analyzer.

Replays a log produced by the C tracer, rebuilds the heap state, detects
anomalies and computes metrics. No external dependencies.
"""

__version__ = "0.2.0"

# Log format version this analyzer can read ("# heaptrace v1 ...").
LOG_FORMAT_VERSION = 1
