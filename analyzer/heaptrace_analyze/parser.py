"""Reading of the log produced by the tracer.

Format (see the design document):

    # heaptrace v1 pid=12345
    M <seq> <size> <ptr>                malloc(size) returned ptr
    C <seq> <nmemb> <size> <ptr>        calloc(nmemb, size) returned ptr
    R <seq> <old_ptr> <size> <ptr>      realloc(old_ptr, size) returned ptr
    F <seq> <ptr>                        free(ptr)

Reading rules:
  - the first line must be the header, and the version must be 1 (otherwise
    LogFormatError, even without --strict: the rest cannot be read);
  - a 0-byte file is an empty log, without error;
  - empty lines and lines starting with '#' after the header are
    ignored (comments, useful in hand-written logs);
  - a malformed line gives a warning with its number and is
    ignored; with strict=True, it raises LogFormatError;
  - a last line without a newline is considered truncated (the
    tracer always terminates its lines): warning, line ignored, even
    with strict=True (a program killed in the middle of a write is a normal case);
  - a seq that does not strictly increase gives a warning (error with
    strict=True); the event is kept, in file order.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Optional

from . import LOG_FORMAT_VERSION

_U64_MAX = (1 << 64) - 1
_HEADER_RE = re.compile(r"^# heaptrace v(\d+)(?: pid=(\d+))?$")
_PTR_RE = re.compile(r"^0x[0-9a-fA-F]{1,16}$")

# Number of fields of each line type, type included.
_FIELD_COUNT = {"M": 4, "C": 5, "R": 5, "F": 3}


class LogFormatError(Exception):
    """Unreadable log (invalid header, unknown version, malformed line in strict mode)."""

    def __init__(self, message: str, line_no: Optional[int] = None):
        super().__init__(message)
        self.message = message
        self.line_no = line_no

    def __str__(self) -> str:
        if self.line_no is None:
            return self.message
        return f"line {self.line_no}: {self.message}"


@dataclass(frozen=True)
class Header:
    version: int
    pid: Optional[int]


@dataclass(frozen=True)
class LogWarning:
    line_no: int
    message: str

    def __str__(self) -> str:
        return f"line {self.line_no}: {self.message}"


@dataclass
class Event:
    """An allocation call. Fields unused by a type are None.

    kind    'M', 'C', 'R' or 'F'
    seq     sequence number
    ptr     returned (M, C, R) or freed (F) address; 0 represents NULL
    size    requested size (M, R) or size of one element (C)
    nmemb   number of elements (C)
    old_ptr old pointer (R)
    """

    kind: str
    seq: int
    ptr: int
    size: Optional[int] = None
    nmemb: Optional[int] = None
    old_ptr: Optional[int] = None
    line_no: int = 0

    @property
    def alloc_size(self) -> Optional[int]:
        """Bytes requested by the call (nmemb * size for calloc), None for free."""
        if self.kind == "C":
            return self.nmemb * self.size
        return self.size


@dataclass
class ParseResult:
    header: Optional[Header]
    events: List[Event]
    warnings: List[LogWarning]


def _uint(token: str, name: str) -> int:
    if not (token.isascii() and token.isdigit()):
        raise ValueError(f"invalid {name}: {token!r} (decimal integer expected)")
    value = int(token)
    if value > _U64_MAX:
        raise ValueError(f"{name} out of range: {token}")
    return value


def _ptr(token: str) -> int:
    if not _PTR_RE.match(token):
        raise ValueError(f"invalid address: {token!r} (expected 0x followed by hexadecimal digits)")
    return int(token, 16)


def parse_line(line: str, line_no: int = 0) -> Event:
    """Parses an event line. Raises ValueError if it is malformed."""
    parts = line.split()
    if not parts:
        raise ValueError("empty line")
    kind = parts[0]
    count = _FIELD_COUNT.get(kind)
    if count is None:
        raise ValueError(f"unknown event type: {kind!r} (expected M, C, R or F)")
    if len(parts) != count:
        raise ValueError(
            f"{kind} expects {count - 1} field(s) after the type, {len(parts) - 1} found"
        )

    seq = _uint(parts[1], "seq")
    if kind == "M":
        return Event("M", seq, ptr=_ptr(parts[3]), size=_uint(parts[2], "size"), line_no=line_no)
    if kind == "C":
        return Event(
            "C",
            seq,
            ptr=_ptr(parts[4]),
            nmemb=_uint(parts[2], "nmemb"),
            size=_uint(parts[3], "size"),
            line_no=line_no,
        )
    if kind == "R":
        return Event(
            "R",
            seq,
            ptr=_ptr(parts[4]),
            old_ptr=_ptr(parts[2]),
            size=_uint(parts[3], "size"),
            line_no=line_no,
        )
    return Event("F", seq, ptr=_ptr(parts[2]), line_no=line_no)


def parse_lines(lines: Iterable[str], strict: bool = False) -> ParseResult:
    """Parses a log given line by line (lines keep their '\\n')."""
    header: Optional[Header] = None
    events: List[Event] = []
    warnings: List[LogWarning] = []
    last_seq: Optional[int] = None

    for line_no, raw in enumerate(lines, start=1):
        text = raw.rstrip("\r\n")

        if not raw.endswith("\n"):
            # Only the last line may lack a terminating newline.
            if text.strip():
                warnings.append(
                    LogWarning(line_no, "last line truncated (no newline), ignored")
                )
            continue

        stripped = text.strip()

        if line_no == 1:
            match = _HEADER_RE.match(stripped)
            if not match:
                raise LogFormatError(
                    "missing or invalid header (expected '# heaptrace v1 pid=<n>' on the first line)",
                    1,
                )
            version = int(match.group(1))
            if version != LOG_FORMAT_VERSION:
                raise LogFormatError(
                    f"unsupported format version: v{version} "
                    f"(this analyzer reads v{LOG_FORMAT_VERSION})",
                    1,
                )
            pid = int(match.group(2)) if match.group(2) is not None else None
            header = Header(version, pid)
            continue

        if not stripped or stripped.startswith("#"):
            continue

        try:
            event = parse_line(stripped, line_no)
        except ValueError as exc:
            if strict:
                raise LogFormatError(str(exc), line_no) from None
            warnings.append(LogWarning(line_no, f"malformed line ignored: {exc}"))
            continue

        if last_seq is not None and event.seq <= last_seq:
            message = f"seq {event.seq} not increasing (previous: {last_seq})"
            if strict:
                raise LogFormatError(message, line_no)
            warnings.append(LogWarning(line_no, message))
        last_seq = event.seq
        events.append(event)

    return ParseResult(header, events, warnings)


def parse_text(text: str, strict: bool = False) -> ParseResult:
    """Parses a log contained in a string (handy for tests)."""
    return parse_lines(text.splitlines(keepends=True), strict=strict)


def parse_file(path: str, strict: bool = False) -> ParseResult:
    """Parses a log file. Raises OSError if the file is unreadable."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return parse_lines(handle, strict=strict)
