"""Ligne de commande : heaptrace analyze <journal> [options]."""
from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from .analysis import analyze
from .invariants import DEFAULT_ALIGN
from .parser import LogFormatError, parse_file
from .report import DEFAULT_LIMIT, EXIT_ERROR, exit_code, render_report


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"entier attendu, reçu {text!r}") from None
    if value < 1:
        raise argparse.ArgumentTypeError(f"doit être au moins 1, reçu {value}")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="heaptrace analyze",
        description="Rejoue un journal heaptrace, détecte les anomalies de l'allocateur "
        "et calcule des métriques d'utilisation de la mémoire.",
        epilog="Code de sortie : 0 ni anomalie ni fuite, 1 anomalie ou fuite, 2 erreur d'usage "
        "ou journal illisible.",
    )
    parser.add_argument("journal", help="fichier journal produit par 'heaptrace run'")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="s'arrêter (code 2) à la première ligne mal formée au lieu de l'ignorer",
    )
    parser.add_argument(
        "--align",
        type=_positive_int,
        default=DEFAULT_ALIGN,
        metavar="N",
        help=f"alignement attendu des adresses retournées, en octets (défaut : {DEFAULT_ALIGN})",
    )
    parser.add_argument(
        "--html",
        metavar="FICHIER",
        help="écrire la page de visualisation dans FICHIER (disponible au jour 3)",
    )
    parser.add_argument(
        "--limit",
        type=_positive_int,
        default=DEFAULT_LIMIT,
        metavar="N",
        help=f"nombre maximal d'anomalies, de fuites et d'avertissements affichés (défaut : {DEFAULT_LIMIT})",
    )
    return parser


def _error(message: str) -> int:
    print(f"heaptrace: erreur : {message}", file=sys.stderr)
    return EXIT_ERROR


def main(argv: Optional[List[str]] = None) -> int:
    # argparse quitte avec le code 2 sur une erreur d'usage, ce que l'on veut.
    args = build_parser().parse_args(argv)

    try:
        parsed = parse_file(args.journal, strict=args.strict)
    except LogFormatError as exc:
        return _error(f"{args.journal} : {exc}")
    except OSError as exc:
        return _error(f"impossible de lire '{args.journal}' : {exc.strerror or exc}")

    for warning in parsed.warnings[: args.limit]:
        print(f"heaptrace: avertissement : {warning}", file=sys.stderr)
    hidden = len(parsed.warnings) - args.limit
    if hidden > 0:
        print(f"heaptrace: avertissement : ... et {hidden} autre(s) avertissement(s)", file=sys.stderr)

    analysis = analyze(parsed, align=args.align)
    sys.stdout.write(render_report(analysis, args.journal, args.limit))

    if args.html:
        print(
            f"heaptrace: --html : la génération de la page est prévue au jour 3, "
            f"'{args.html}' n'a pas été écrit",
            file=sys.stderr,
        )
    return exit_code(analysis)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
