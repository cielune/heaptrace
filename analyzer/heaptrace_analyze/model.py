"""Modèle du tas : rejoue les événements et maintient l'état.

État conservé :
  - la liste des blocs vivants, triée par adresse (deux listes parallèles pour
    chercher les voisins d'une adresse par dichotomie) ;
  - l'historique de tous les blocs, avec leur seq d'allocation et de libération ;
  - le dictionnaire des adresses récemment libérées (adresse -> seq de la
    dernière libération). Une nouvelle allocation à cette adresse l'en retire,
    donc une adresse réutilisée puis libérée normalement ne donne pas de faux
    DOUBLE_FREE.

Un realloc est traité comme la libération de l'ancien bloc suivie de
l'allocation du nouveau (exigence 4.2) : l'ancien bloc reçoit un seq de
libération, un nouveau bloc est créé au seq du realloc. Pour le redimensionnement
sur place, le nouveau bloc a la même adresse (champ `resize` = "in_place") ; pour
un déplacement, une adresse différente (`resize` = "moved"). `resize_of` donne
l'identifiant de l'ancien bloc.

Un bloc est vivant à l'instant t si alloc_seq <= t < free_seq.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Dict, List, Optional

from . import invariants
from .invariants import Anomaly, DEFAULT_ALIGN
from .parser import Event


@dataclass
class Block:
    id: int
    addr: int
    size: int  # taille demandée, en octets
    alloc_seq: int
    free_seq: Optional[int] = None
    kind: str = "M"  # type de l'événement qui l'a créé : M, C ou R
    resize_of: Optional[int] = None  # id du bloc précédent (realloc)
    resize: Optional[str] = None  # "in_place" ou "moved" (realloc d'un bloc vivant)

    @property
    def end(self) -> int:
        return self.addr + self.size


@dataclass
class HeapStats:
    """Compteurs d'événements particuliers."""

    realloc_as_malloc: int = 0  # realloc(NULL, n)
    realloc_as_free: int = 0  # realloc(p, 0) qui retourne NULL
    realloc_failed: int = 0  # realloc(p, n) qui retourne NULL, n > 0
    realloc_in_place: int = 0
    realloc_moved: int = 0
    failed_allocs: int = 0  # malloc, calloc ou realloc qui retourne NULL avec une taille > 0
    free_null: int = 0  # free(NULL)


class Heap:
    def __init__(self, align: int = DEFAULT_ALIGN):
        if align < 1:
            raise ValueError("l'alignement doit être au moins 1")
        self.align = align
        self.blocks: List[Block] = []  # historique, dans l'ordre de création
        self.anomalies: List[Anomaly] = []
        self.stats = HeapStats()
        self.live_bytes = 0
        self.peak_bytes = 0
        self.peak_seq: Optional[int] = None
        self.peak_blocks = 0
        self._addrs: List[int] = []  # adresses des blocs vivants, triées
        self._live: List[Block] = []  # blocs vivants, dans le même ordre
        self._freed: Dict[int, int] = {}  # adresse -> seq de la dernière libération

    # ----------------------------------------------------------------- lecture

    @property
    def live(self) -> List[Block]:
        """Blocs vivants triés par adresse (ne pas modifier)."""
        return self._live

    @property
    def live_count(self) -> int:
        return len(self._live)

    def _find_live(self, addr: int) -> int:
        """Indice du bloc vivant qui commence à `addr`, ou -1. S'il y en a
        plusieurs (après un OVERLAP à la même adresse), le plus récent."""
        i = bisect_right(self._addrs, addr) - 1
        if i >= 0 and self._addrs[i] == addr:
            return i
        return -1

    def _container(self, addr: int) -> Optional[Block]:
        """Bloc vivant qui contient `addr` sans en être le début."""
        i = bisect_right(self._addrs, addr) - 1
        if i < 0:
            return None
        block = self._live[i]
        if block.addr < addr < block.addr + invariants.effective_size(block.size):
            return block
        return None

    # ------------------------------------------------------------ modification

    def _insert(self, seq: int, kind: str, addr: int, size: int, *,
                resize_of: Optional[int] = None, resize: Optional[str] = None) -> Block:
        """Crée un bloc vivant, vérifie le chevauchement avec ses deux voisins."""
        block = Block(len(self.blocks), addr, size, seq, None, kind, resize_of, resize)
        i = bisect_right(self._addrs, addr)
        prev = self._live[i - 1] if i > 0 else None
        nxt = self._live[i] if i < len(self._live) else None
        self.anomalies.extend(invariants.check_overlap(seq, block, prev, nxt))
        self._addrs.insert(i, addr)
        self._live.insert(i, block)
        self.blocks.append(block)
        self.live_bytes += size
        return block

    def _close(self, index: int, seq: int) -> Block:
        """Retire le bloc vivant d'indice `index` et note son seq de libération."""
        block = self._live.pop(index)
        self._addrs.pop(index)
        block.free_seq = seq
        self.live_bytes -= block.size
        return block

    def _report(self, anomaly: Optional[Anomaly]) -> None:
        if anomaly is not None:
            self.anomalies.append(anomaly)

    # ------------------------------------------------------------ événements

    def apply(self, event: Event) -> None:
        """Rejoue un événement. Les anomalies détectées s'ajoutent à self.anomalies."""
        kind = event.kind
        if kind == "M" or kind == "C":
            self._allocate(event, event.alloc_size)
        elif kind == "F":
            self._free(event)
        else:
            self._realloc(event)

        if self.live_bytes > self.peak_bytes:
            self.peak_bytes = self.live_bytes
            self.peak_seq = event.seq
            self.peak_blocks = len(self._live)

    def _allocate(self, event: Event, size: int, call: Optional[str] = None, *, info: bool = True,
                  resize_of: Optional[int] = None, resize: Optional[str] = None) -> None:
        """M, C, ou la partie « allocation » d'un realloc."""
        if size == 0 and info:
            self._report(invariants.zero_size_info(event.seq, call or call_name(event), event.ptr))
        if event.ptr == 0:
            if size > 0:
                self.stats.failed_allocs += 1  # échec d'allocation : rien à faire
            return
        self._report(invariants.check_misaligned(event.seq, event.ptr, self.align))
        self._freed.pop(event.ptr, None)  # adresse réutilisée : nouveau bloc sans lien
        self._insert(event.seq, event.kind, event.ptr, size, resize_of=resize_of, resize=resize)

    def _bad_free(self, seq: int, addr: int, what: str) -> None:
        self.anomalies.append(
            invariants.classify_bad_free(seq, addr, what, self._freed.get(addr), self._container(addr))
        )

    def _free(self, event: Event) -> None:
        if event.ptr == 0:
            self.stats.free_null += 1  # free(NULL) : permis, pas une erreur
            return
        self._release(event.seq, event.ptr, "free")

    def _release(self, seq: int, addr: int, what: str) -> None:
        """Libère le bloc qui commence à addr ; sinon signale DOUBLE_FREE ou INVALID_FREE."""
        index = self._find_live(addr)
        if index < 0:
            self._bad_free(seq, addr, what)
            return
        self._close(index, seq)
        self._freed[addr] = seq

    def _realloc(self, event: Event) -> None:
        old, size, new = event.old_ptr, event.size, event.ptr

        # 1. ancien pointeur nul : c'est un malloc
        if old == 0:
            self.stats.realloc_as_malloc += 1
            self._allocate(event, size, "realloc(NULL, 0)")
            return

        # 2. taille nulle : information, puis free de l'ancien pointeur si le résultat est NULL
        if size == 0:
            self._report(invariants.zero_size_info(event.seq, "realloc(p, 0)", new or old))
            if new == 0:
                self.stats.realloc_as_free += 1
                self._release(event.seq, old, "realloc")
                return
            # résultat non nul : la suite le traite comme un redimensionnement

        index = self._find_live(old)
        if index < 0:
            # Ancien pointeur invalide : signalé, puis le résultat éventuel est
            # traité comme une allocation neuve.
            self._bad_free(event.seq, old, "realloc")
            if new == 0:
                if size > 0:
                    self.stats.failed_allocs += 1
                return
            self._allocate(event, size, "realloc", info=False)
            return

        # 3. échec (résultat nul, taille non nulle) : l'ancien bloc reste vivant
        if new == 0:
            self.stats.realloc_failed += 1
            self.stats.failed_allocs += 1
            return

        previous = self._close(index, event.seq)
        if new == old:
            # 4. redimensionnement sur place : même adresse, on revérifie les voisins
            self.stats.realloc_in_place += 1
            self._insert(event.seq, "R", new, size, resize_of=previous.id, resize="in_place")
            return

        # 5. déplacement : l'ancien bloc est libéré, le nouveau est une allocation
        self.stats.realloc_moved += 1
        self._freed[old] = event.seq
        self._report(invariants.check_misaligned(event.seq, new, self.align))
        self._freed.pop(new, None)
        self._insert(event.seq, "R", new, size, resize_of=previous.id, resize="moved")


def call_name(event: Event) -> str:
    """Appel d'origine sous forme lisible, pour les messages."""
    if event.kind == "M":
        return f"malloc({event.size})"
    if event.kind == "C":
        return f"calloc({event.nmemb}, {event.size})"
    return "realloc"
