"""Lecture du journal produit par le traceur.

Format (voir le document de conception) :

    # heaptrace v1 pid=12345
    M <seq> <taille> <ptr>               malloc(taille) a retourné ptr
    C <seq> <nmemb> <taille> <ptr>       calloc(nmemb, taille) a retourné ptr
    R <seq> <ancien_ptr> <taille> <ptr>  realloc(ancien_ptr, taille) a retourné ptr
    F <seq> <ptr>                        free(ptr)

Règles de lecture :
  - la première ligne doit être l'en-tête, et la version doit être 1 (sinon
    LogFormatError, même sans --strict : on ne sait pas lire la suite) ;
  - un fichier de 0 octet est un journal vide, sans erreur ;
  - les lignes vides et les lignes commençant par '#' après l'en-tête sont
    ignorées (commentaires, utiles dans les journaux écrits à la main) ;
  - une ligne mal formée donne un avertissement avec son numéro et est
    ignorée ; avec strict=True, elle lève LogFormatError ;
  - une dernière ligne sans saut de ligne est considérée comme tronquée (le
    traceur termine toujours ses lignes) : avertissement, ligne ignorée, même
    avec strict=True (un programme tué en plein écriture est un cas normal) ;
  - un seq qui ne croît pas strictement donne un avertissement (erreur avec
    strict=True) ; l'événement est conservé, dans l'ordre du fichier.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Optional

from . import LOG_FORMAT_VERSION

_U64_MAX = (1 << 64) - 1
_HEADER_RE = re.compile(r"^# heaptrace v(\d+)(?: pid=(\d+))?$")
_PTR_RE = re.compile(r"^0x[0-9a-fA-F]{1,16}$")

# Nombre de champs de chaque type de ligne, type compris.
_FIELD_COUNT = {"M": 4, "C": 5, "R": 5, "F": 3}


class LogFormatError(Exception):
    """Journal illisible (en-tête invalide, version inconnue, ligne mal formée en mode strict)."""

    def __init__(self, message: str, line_no: Optional[int] = None):
        super().__init__(message)
        self.message = message
        self.line_no = line_no

    def __str__(self) -> str:
        if self.line_no is None:
            return self.message
        return f"ligne {self.line_no} : {self.message}"


@dataclass(frozen=True)
class Header:
    version: int
    pid: Optional[int]


@dataclass(frozen=True)
class LogWarning:
    line_no: int
    message: str

    def __str__(self) -> str:
        return f"ligne {self.line_no} : {self.message}"


@dataclass
class Event:
    """Un appel d'allocation. Les champs inutilisés par un type valent None.

    kind    'M', 'C', 'R' ou 'F'
    seq     numéro de séquence
    ptr     adresse retournée (M, C, R) ou libérée (F) ; 0 représente NULL
    size    taille demandée (M, R) ou taille d'un élément (C)
    nmemb   nombre d'éléments (C)
    old_ptr ancien pointeur (R)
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
        """Octets demandés par l'appel (nmemb * taille pour calloc), None pour free."""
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
        raise ValueError(f"{name} invalide : {token!r} (entier décimal attendu)")
    value = int(token)
    if value > _U64_MAX:
        raise ValueError(f"{name} hors limites : {token}")
    return value


def _ptr(token: str) -> int:
    if not _PTR_RE.match(token):
        raise ValueError(f"adresse invalide : {token!r} (attendu 0x suivi de chiffres hexadécimaux)")
    return int(token, 16)


def parse_line(line: str, line_no: int = 0) -> Event:
    """Analyse une ligne d'événement. Lève ValueError (message en français) si elle est mal formée."""
    parts = line.split()
    if not parts:
        raise ValueError("ligne vide")
    kind = parts[0]
    count = _FIELD_COUNT.get(kind)
    if count is None:
        raise ValueError(f"type d'événement inconnu : {kind!r} (attendu M, C, R ou F)")
    if len(parts) != count:
        raise ValueError(
            f"{kind} attend {count - 1} champ(s) après le type, {len(parts) - 1} trouvé(s)"
        )

    seq = _uint(parts[1], "seq")
    if kind == "M":
        return Event("M", seq, ptr=_ptr(parts[3]), size=_uint(parts[2], "taille"), line_no=line_no)
    if kind == "C":
        return Event(
            "C",
            seq,
            ptr=_ptr(parts[4]),
            nmemb=_uint(parts[2], "nmemb"),
            size=_uint(parts[3], "taille"),
            line_no=line_no,
        )
    if kind == "R":
        return Event(
            "R",
            seq,
            ptr=_ptr(parts[4]),
            old_ptr=_ptr(parts[2]),
            size=_uint(parts[3], "taille"),
            line_no=line_no,
        )
    return Event("F", seq, ptr=_ptr(parts[2]), line_no=line_no)


def parse_lines(lines: Iterable[str], strict: bool = False) -> ParseResult:
    """Analyse un journal donné ligne par ligne (les lignes gardent leur '\\n')."""
    header: Optional[Header] = None
    events: List[Event] = []
    warnings: List[LogWarning] = []
    last_seq: Optional[int] = None

    for line_no, raw in enumerate(lines, start=1):
        text = raw.rstrip("\r\n")

        if not raw.endswith("\n"):
            # Seule la dernière ligne peut ne pas se terminer par un saut de ligne.
            if text.strip():
                warnings.append(
                    LogWarning(line_no, "dernière ligne tronquée (sans saut de ligne), ignorée")
                )
            continue

        stripped = text.strip()

        if line_no == 1:
            match = _HEADER_RE.match(stripped)
            if not match:
                raise LogFormatError(
                    "en-tête absent ou invalide (attendu '# heaptrace v1 pid=<n>' en première ligne)",
                    1,
                )
            version = int(match.group(1))
            if version != LOG_FORMAT_VERSION:
                raise LogFormatError(
                    f"version de format non prise en charge : v{version} "
                    f"(cet analyseur lit la v{LOG_FORMAT_VERSION})",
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
            warnings.append(LogWarning(line_no, f"ligne mal formée ignorée : {exc}"))
            continue

        if last_seq is not None and event.seq <= last_seq:
            message = f"seq {event.seq} non croissant (précédent : {last_seq})"
            if strict:
                raise LogFormatError(message, line_no)
            warnings.append(LogWarning(line_no, message))
        last_seq = event.seq
        events.append(event)

    return ParseResult(header, events, warnings)


def parse_text(text: str, strict: bool = False) -> ParseResult:
    """Analyse un journal contenu dans une chaîne (pratique pour les tests)."""
    return parse_lines(text.splitlines(keepends=True), strict=strict)


def parse_file(path: str, strict: bool = False) -> ParseResult:
    """Analyse un fichier journal. Lève OSError si le fichier est illisible."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return parse_lines(handle, strict=strict)
