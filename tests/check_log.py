#!/usr/bin/env python3
"""Contrôle de cohérence d'un journal heaptrace (tests du traceur, jour 1).

Ce n'est PAS l'analyseur : il vérifie seulement que le journal est complet et
bien formé. L'analyseur Python (jour 2) fait le vrai travail.

Usage :
    check_log.py JOURNAL --expect M=2 C=1 R=1 F=3 [--live N] [--bad-frees N]
    check_log.py JOURNAL --lenient        (format et seq seulement)

Contrôles :
  - la première ligne est l'en-tête "# heaptrace v1 pid=<n>" ;
  - chaque ligne suit le format du document de conception, y compris la
    dernière (terminée par un saut de ligne) ;
  - les seq sont 1, 2, 3, ... sans trou ;
  - le nombre de lignes de chaque type vaut --expect (types non cités : 0) ;
  - le nombre de blocs encore vivants à la fin vaut --live (défaut 0) ;
  - le nombre de free sur une adresse non vivante (hors NULL) vaut --bad-frees
    (défaut 0).
"""
import argparse
import re
import sys

HEX = r"0x[0-9a-f]+"
PATTERNS = {
    "M": re.compile(rf"^M (\d+) (\d+) ({HEX})$"),
    "C": re.compile(rf"^C (\d+) (\d+) (\d+) ({HEX})$"),
    "R": re.compile(rf"^R (\d+) ({HEX}) (\d+) ({HEX})$"),
    "F": re.compile(rf"^F (\d+) ({HEX})$"),
}
HEADER = re.compile(r"^# heaptrace v1 pid=\d+$")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--expect", nargs="*", default=[], metavar="T=N")
    ap.add_argument("--live", type=int, default=0)
    ap.add_argument("--bad-frees", type=int, default=0)
    ap.add_argument("--lenient", action="store_true",
                    help="ne contrôle que le format et les seq (pas les nombres)")
    args = ap.parse_args()

    expected = {"M": 0, "C": 0, "R": 0, "F": 0}
    for item in args.expect:
        kind, _, n = item.partition("=")
        expected[kind] = int(n)

    with open(args.log, "rb") as f:
        raw = f.read()
    errors = []
    if raw and not raw.endswith(b"\n"):
        errors.append("la dernière ligne n'est pas terminée par un saut de ligne")
    lines = raw.decode("utf-8", "replace").splitlines()

    if not lines or not HEADER.match(lines[0]):
        errors.append(f"en-tête absent ou invalide : {lines[0] if lines else '(vide)'!r}")
        lines = lines[1:]
    else:
        lines = lines[1:]

    counts = {"M": 0, "C": 0, "R": 0, "F": 0}
    live = set()
    bad_frees = 0
    expected_seq = 1

    for lineno, line in enumerate(lines, start=2):
        kind = line[:1]
        m = PATTERNS.get(kind) and PATTERNS[kind].match(line)
        if not m:
            errors.append(f"ligne {lineno} mal formée : {line!r}")
            continue
        counts[kind] += 1
        g = m.groups()
        if int(g[0]) != expected_seq:
            errors.append(f"ligne {lineno} : seq {g[0]} au lieu de {expected_seq}")
        expected_seq = int(g[0]) + 1

        if kind in ("M", "C"):
            ptr = int(g[-1], 16)
            if ptr:
                live.add(ptr)
        elif kind == "R":
            old, size, ptr = int(g[1], 16), int(g[2]), int(g[3], 16)
            if old and old not in live:
                bad_frees += 1  # realloc d'un pointeur inconnu : même catégorie
            if ptr:
                live.discard(old)  # déplacement ou redimensionnement sur place
                live.add(ptr)
            elif size == 0:
                live.discard(old)  # realloc(p, 0) qui libère
            # sinon : échec, l'ancien bloc reste vivant
        else:  # F
            ptr = int(g[1], 16)
            if ptr:
                if ptr in live:
                    live.remove(ptr)
                else:
                    bad_frees += 1

    if not args.lenient:
        if counts != expected:
            errors.append(f"types d'événements : obtenu {counts}, attendu {expected}")
        if len(live) != args.live:
            errors.append(f"blocs vivants à la fin : {len(live)}, attendu {args.live}")
        if bad_frees != args.bad_frees:
            errors.append(f"free sur adresse inconnue : {bad_frees}, attendu {args.bad_frees}")

    for e in errors:
        print(f"check_log: {args.log}: {e}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
