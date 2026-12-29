"""Rapport texte et code de sortie.

Le rapport est déterministe (aucune date, aucun chemin absolu ajouté) pour
pouvoir être comparé à des fichiers de référence.

Codes de sortie de la commande :
  0  ni anomalie ni fuite (les informations et les lignes ignorées ne comptent pas)
  1  au moins une anomalie ou une fuite
  2  erreur d'usage, fichier illisible ou journal invalide (décidé par cli.py)
"""
from __future__ import annotations

from typing import List, Optional

from .analysis import Analysis
from .invariants import Anomaly, fmt_addr

DEFAULT_LIMIT = 20

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

LIMITATIONS = (
    "Limites : les métadonnées internes de l'allocateur (en-têtes, pointeurs, remplissage) ne sont\n"
    "  pas visibles du programme : elles se trouvent dans les trous et y sont comptées. Les tailles\n"
    "  sont celles demandées, pas celles réservées. Ces métriques décrivent l'espace d'adressage vu\n"
    "  du programme, pas la mémoire réellement consommée par l'allocateur."
)


def exit_code(analysis: Analysis) -> int:
    s = analysis.summary
    return EXIT_FINDINGS if (s.anomaly_count or s.leak_count) else EXIT_OK


def _n(count: int, singular: str, plural: Optional[str] = None) -> str:
    """« 0 bloc », « 1 bloc », « 2 blocs » (le pluriel commence à 2 en français)."""
    if count >= 2:
        return f"{count} {plural or singular + 's'}"
    return f"{count} {singular}"


def _listing(items: List[Anomaly], limit: int, noun_rest: str) -> List[str]:
    lines = [f"  seq {a.seq} : {a.type} à {fmt_addr(a.addr)} : {a.message}" for a in items[:limit]]
    rest = len(items) - limit
    if rest > 0:
        lines.append(f"  ... et {rest} autre(s) {noun_rest} (voir --limit pour en afficher davantage)")
    return lines


def render_report(analysis: Analysis, name: str, limit: int = DEFAULT_LIMIT) -> str:
    """Construit le rapport texte. `name` est le nom du journal tel qu'on veut l'afficher."""
    s = analysis.summary
    out: List[str] = []

    out.append("heaptrace : rapport d'analyse")
    if analysis.header is None:
        out.append(f"Journal : {name} (en-tête absent)")
    else:
        pid = f", pid {analysis.header.pid}" if analysis.header.pid is not None else ""
        out.append(f"Journal : {name} (format v{analysis.header.version}{pid})")
    counts = " ".join(f"{k}={s.counts[k]}" for k in ("M", "C", "R", "F"))
    out.append(f"Événements : {s.event_count} ({counts})")

    hs = s.heap_stats
    realloc_parts = [
        (hs.realloc_in_place, "sur place"),
        (hs.realloc_moved, "déplacés"),
        (hs.realloc_as_malloc, "ancien pointeur nul"),
        (hs.realloc_as_free, "taille 0 libérant le bloc"),
        (hs.realloc_failed, "échoués (bloc conservé)"),
    ]
    shown = [f"{label} {n}" for n, label in realloc_parts if n]
    if shown:
        out.append("  realloc : " + ", ".join(shown))
    if hs.failed_allocs:
        out.append(f"  allocations échouées (adresse nulle) : {hs.failed_allocs}")
    if hs.free_null:
        out.append(f"  free(NULL) : {hs.free_null}")
    if analysis.warnings:
        out.append(f"Lignes ignorées : {len(analysis.warnings)} (voir les avertissements sur stderr)")

    out.append("")
    out.append("Mémoire (tailles demandées, vues du programme) :")
    if s.event_count == 0:
        out.append("  aucun événement dans le journal")
    else:
        if s.peak_seq is None:
            out.append("  pic d'octets vivants : 0 octet")
        else:
            out.append(
                f"  pic d'octets vivants : {_n(s.peak_bytes, 'octet')} au seq {s.peak_seq}, "
                f"dans {_n(s.peak_blocks, 'bloc')}"
            )
        out.append(
            f"  blocs vivants à la fin du journal : {s.final_live_blocks} "
            f"({_n(s.final_live_bytes, 'octet')})"
        )
        st = s.series_stats
        if st is None:
            out.append("  utilisation et fragmentation : sans objet (aucun bloc vivant échantillonné)")
        else:
            out.append(
                f"  utilisation de l'étendue : moyenne {st.utilization_mean * 100:.1f} %, "
                f"minimum {st.utilization_min * 100:.1f} %"
            )
            out.append(
                f"  fragmentation externe : moyenne {st.fragmentation_mean:.3f}, "
                f"maximum {st.fragmentation_max:.3f} (au seq {st.fragmentation_max_seq})"
            )
        if s.sample_step > 1:
            out.append(f"  (métriques calculées tous les {s.sample_step} événements)")

    out.append("")
    leaks = analysis.leaks
    if not leaks:
        out.append("Fuites : aucune")
    else:
        out.append(f"Fuites : {_n(s.leak_count, 'bloc')}, {_n(s.leak_bytes, 'octet')} non libérés")
        out.extend(_listing(leaks, limit, "fuite(s)"))

    errors = analysis.errors
    if not errors:
        out.append("Anomalies : aucune")
    else:
        out.append(f"Anomalies : {len(errors)}")
        out.extend(_listing(errors, limit, "anomalie(s)"))

    infos = analysis.infos
    if infos:
        out.append(f"Informations : {len(infos)}")
        out.extend(_listing(infos, limit, "information(s)"))

    out.append("")
    if not (s.anomaly_count or s.leak_count):
        out.append("Résultat : aucune anomalie ni fuite (code de sortie 0)")
    else:
        out.append(
            f"Résultat : {_n(s.anomaly_count, 'anomalie')} et {_n(s.leak_count, 'fuite')} "
            f"(code de sortie 1)"
        )
    out.append("")
    out.append(LIMITATIONS)
    return "\n".join(out) + "\n"
