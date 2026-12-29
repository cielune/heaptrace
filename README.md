# heaptrace

Outil de débogage pour allocateurs mémoire écrits en C : il enregistre les appels à `malloc`, `free`, `calloc` et `realloc` d'un programme (par `LD_PRELOAD`), puis rejoue ce journal pour détecter les erreurs classiques d'un allocateur et visualiser l'évolution du tas.

*Projet en cours de développement : le traceur (`heaptrace run`) et l'analyse en ligne de commande (`heaptrace analyze`) sont disponibles ; la page de visualisation (`--html`) arrive ensuite.*

## Démarrage rapide

```sh
make                                          # construit build/libheaptrace.so et les programmes d'essai
bin/heaptrace run -- ./tests/programs/leak    # écrit heaptrace.log
bin/heaptrace analyze heaptrace.log           # rapport texte ; code de sortie 0, 1 ou 2
```

L'analyseur demande Python 3.10 ou plus, sans dépendance. Les tests se lancent avec `make test` ; ils demandent `pytest` :

```sh
python3 -m venv .venv && .venv/bin/pip install pytest
make test
```
