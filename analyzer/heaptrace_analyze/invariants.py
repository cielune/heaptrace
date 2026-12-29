"""Invariants d'un allocateur et format commun des anomalies.

Ce module contient les conditions de détection, sous forme de fonctions qui ne
modifient rien. Le modèle du tas (model.py) les appelle à chaque événement.

| Type            | Condition                                                          |
|-----------------|--------------------------------------------------------------------|
| OVERLAP         | un bloc nouveau (ou agrandi) recouvre un bloc vivant voisin         |
| DOUBLE_FREE     | free d'une adresse déjà libérée et non réallouée depuis             |
| INVALID_FREE    | free d'une adresse jamais retournée, ou à l'intérieur d'un bloc     |
| MISALIGNED      | adresse retournée non multiple de l'alignement configuré            |
| LEAK            | bloc encore vivant à la fin du journal                              |
| INFO_ZERO_SIZE  | malloc(0), calloc avec un produit nul, realloc(p, 0) : information  |

Un realloc dont l'ancien pointeur n'est pas un bloc vivant est signalé comme
DOUBLE_FREE ou INVALID_FREE (le message précise "realloc") : le realloc libère
l'ancien bloc, donc la faute est la même.

Le champ seq d'une anomalie est le seq de l'événement qui la révèle. Pour LEAK,
c'est le seq d'allocation du bloc qui fuit (c'est là que la page de
visualisation saute).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Iterable, List, Optional

if TYPE_CHECKING:  # pragma: no cover
    from .model import Block

OVERLAP = "OVERLAP"
DOUBLE_FREE = "DOUBLE_FREE"
INVALID_FREE = "INVALID_FREE"
MISALIGNED = "MISALIGNED"
LEAK = "LEAK"
INFO_ZERO_SIZE = "INFO_ZERO_SIZE"

#: Types qui sont de simples informations : ils n'influencent pas le code de sortie.
INFO_TYPES = frozenset({INFO_ZERO_SIZE})

DEFAULT_ALIGN = 16


@dataclass(frozen=True)
class Anomaly:
    """Format commun : type, seq, adresse, message lisible."""

    type: str
    seq: int
    addr: int
    message: str

    @property
    def is_info(self) -> bool:
        return self.type in INFO_TYPES


def fmt_addr(addr: int) -> str:
    return f"0x{addr:x}"


def effective_size(size: int) -> int:
    """Taille utilisée pour détecter les chevauchements : un bloc de taille 0
    occupe quand même son adresse (un pointeur renvoyé doit être unique)."""
    return size if size > 0 else 1


def describe(block: "Block") -> str:
    return (
        f"bloc {fmt_addr(block.addr)} (taille {block.size}, alloué au seq {block.alloc_seq})"
    )


def check_misaligned(seq: int, addr: int, align: int) -> Optional[Anomaly]:
    if addr % align == 0:
        return None
    return Anomaly(
        MISALIGNED,
        seq,
        addr,
        f"adresse {fmt_addr(addr)} non alignée sur {align} octets (reste {addr % align})",
    )


def check_overlap(
    seq: int, new: "Block", prev: Optional["Block"], nxt: Optional["Block"]
) -> List[Anomaly]:
    """Compare le bloc `new` avec ses deux voisins vivants dans l'ordre des adresses.

    `prev` est le dernier bloc vivant d'adresse <= new.addr, `nxt` le premier
    d'adresse > new.addr (new n'est pas encore dans la liste).
    """
    found: List[Anomaly] = []
    new_end = new.addr + effective_size(new.size)
    if prev is not None and prev.addr + effective_size(prev.size) > new.addr:
        found.append(
            Anomaly(
                OVERLAP,
                seq,
                new.addr,
                f"{describe(new)} recouvre le {describe(prev)}",
            )
        )
    if nxt is not None and nxt.addr < new_end:
        found.append(
            Anomaly(
                OVERLAP,
                seq,
                new.addr,
                f"{describe(new)} recouvre le {describe(nxt)}",
            )
        )
    return found


def classify_bad_free(
    seq: int,
    addr: int,
    what: str,
    freed_seq: Optional[int],
    container: Optional["Block"],
) -> Anomaly:
    """Décide si `what` (« free » ou « realloc ») appliqué à une adresse qui
    n'est pas le début d'un bloc vivant est un DOUBLE_FREE ou un INVALID_FREE.

    freed_seq   seq de la dernière libération de cette adresse si elle fait
                partie des adresses récemment libérées, sinon None
    container   bloc vivant qui contient l'adresse sans en être le début
    """
    if freed_seq is not None:
        return Anomaly(
            DOUBLE_FREE,
            seq,
            addr,
            f"{what} de {fmt_addr(addr)}, déjà libérée au seq {freed_seq} et non réallouée depuis",
        )
    if container is not None:
        return Anomaly(
            INVALID_FREE,
            seq,
            addr,
            f"{what} de {fmt_addr(addr)}, adresse à l'intérieur du {describe(container)} "
            f"sans en être le début",
        )
    return Anomaly(
        INVALID_FREE,
        seq,
        addr,
        f"{what} de {fmt_addr(addr)}, adresse jamais retournée par l'allocateur",
    )


def zero_size_info(seq: int, call: str, addr: int) -> Anomaly:
    return Anomaly(
        INFO_ZERO_SIZE,
        seq,
        addr,
        f"{call} : comportement dépendant de l'implémentation "
        f"(NULL ou pointeur unique), pas une erreur",
    )


def leaks(live_blocks: Iterable["Block"]) -> List[Anomaly]:
    """Un LEAK par bloc encore vivant à la fin du journal, par seq d'allocation croissant."""
    found = [
        Anomaly(
            LEAK,
            block.alloc_seq,
            block.addr,
            f"bloc {fmt_addr(block.addr)} de {block.size} octets alloué au seq {block.alloc_seq} "
            f"jamais libéré",
        )
        for block in live_blocks
    ]
    found.sort(key=lambda a: a.seq)
    return found
