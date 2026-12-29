#!/usr/bin/env bash
# Tests du traceur et du script `heaptrace run` (jour 1).
# Lancé par `make test`. Suppose que `make all` et les variantes de test ont
# été construits (la cible `test-tracer` du Makefile s'en charge).
#
# Pour chaque programme d'essai :
#   - lancé sans traceur puis avec (via bin/heaptrace run) : même sortie
#     standard, même sortie d'erreur (hors lignes "heaptrace:"), même code de
#     sortie, égal au code attendu ;
#   - le journal produit est complet et contient les nombres d'événements
#     attendus (tests/check_log.py).

set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
HT="$ROOT/bin/heaptrace"
LIB="$ROOT/build/libheaptrace.so"
BOOT_LIB="$ROOT/build/libheaptrace_bootstrap_test.so"
MISSING_LIB="$ROOT/build/libheaptrace_missing_test.so"
BUMP="$ROOT/build/bump_alloc.so"
PROG="$ROOT/tests/programs"
CHECK="$ROOT/tests/check_log.py"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
ulimit -c 0 # pas de fichier core pour les programmes qui s'abandonnent (SIGABRT)

passed=0
failed=0

ok()   { passed=$((passed + 1)); echo "  ok    $*"; }
fail() { failed=$((failed + 1)); echo "  ECHEC $*"; }

# check "description" commande...   (succès si la commande réussit)
check() {
    local what="$1"; shift
    if "$@" >/dev/null 2>&1; then ok "$what"; else fail "$what"; fi
}

# run_to out err cmd... : lance cmd, écrit stdout/stderr, renvoie son code.
# Le sous-shell empêche bash d'afficher "Aborted (core dumped)" sur notre sortie.
run_to() {
    local out="$1" err="$2"; shift 2
    ( "$@" >"$out" 2>"$err"; exit $? ) 2>/dev/null
}

# Retire les lignes ajoutées par heaptrace (message du script, bump_alloc).
strip_ht() { grep -v -e '^heaptrace:' -e '^bump_alloc:' "$1"; }

# ---------------------------------------------------------------------------
echo "== Programmes d'essai : avec et sans traceur =="

# nom  code-attendu  "comptes"  vivants-à-la-fin  free-invalides
programs=(
    "simple        0   M=2,C=1,R=1,F=3     0 0"
    "many_small    0   M=1000,F=1000       0 0"
    "free_disorder 0   M=96,F=96           0 0"
    "realloc_loop  0   R=199,F=1          0 0"
    "edge_cases    0   M=2,C=1,R=2,F=3     0 0"
    "leak          0   M=3,F=1             2 0"
    "double_free   134 M=1,F=2             0 1"
    "invalid_free  134 M=1,F=2             0 1"
)

for entry in "${programs[@]}"; do
    read -r name want_rc counts live bad <<<"$entry"
    prog="$PROG/$name"
    log="$TMP/$name.log"

    run_to "$TMP/$name.out0" "$TMP/$name.err0" "$prog"; rc0=$?
    run_to "$TMP/$name.out1" "$TMP/$name.err1" "$HT" run --out "$log" -- "$prog"; rc1=$?

    [ "$rc0" -eq "$want_rc" ] && [ "$rc1" -eq "$want_rc" ] \
        && ok "$name : code de sortie $want_rc avec et sans traceur" \
        || fail "$name : codes $rc0 (sans) / $rc1 (avec), attendu $want_rc"

    cmp -s "$TMP/$name.out0" "$TMP/$name.out1" \
        && ok "$name : sortie standard identique" \
        || fail "$name : sortie standard différente"

    if diff <(strip_ht "$TMP/$name.err0") <(strip_ht "$TMP/$name.err1") >/dev/null; then
        ok "$name : sortie d'erreur identique"
    else
        fail "$name : sortie d'erreur différente"
    fi

    # shellcheck disable=SC2086
    python3 "$CHECK" "$log" --expect ${counts//,/ } --live "$live" --bad-frees "$bad" \
        && ok "$name : journal complet ($counts, $live vivant(s), $bad free invalide(s))" \
        || fail "$name : journal incorrect"
done

# ---------------------------------------------------------------------------
echo "== Allocateur de test via --alloc (garde de réentrance) =="
# bump_alloc.c fait appeler malloc/free par calloc et realloc. Sans garde, le
# journal contiendrait des lignes en plus (un calloc deviendrait C puis M).

for entry in "simple M=2,C=1,R=1,F=3" "realloc_loop R=199,F=1" "many_small M=1000,F=1000"; do
    read -r name counts <<<"$entry"
    log="$TMP/bump_$name.log"
    run_to "$TMP/bump_$name.out" "$TMP/bump_$name.err" "$HT" run --alloc "$BUMP" --out "$log" -- "$PROG/$name"; rc=$?
    [ "$rc" -eq 0 ] && cmp -s "$TMP/$name.out0" "$TMP/bump_$name.out" \
        && ok "$name avec --alloc : même résultat qu'avec glibc" \
        || fail "$name avec --alloc : résultat différent (code $rc)"
    grep -q '^bump_alloc: chargé' "$TMP/bump_$name.err" \
        && ok "$name avec --alloc : l'allocateur de test est bien chargé" \
        || fail "$name avec --alloc : bump_alloc non chargé"
    # shellcheck disable=SC2086
    python3 "$CHECK" "$log" --expect ${counts//,/ } \
        && ok "$name avec --alloc : mêmes événements qu'avec glibc ($counts)" \
        || fail "$name avec --alloc : événements en trop ou en moins"
done

# Les appels reçus par l'allocateur de test : le calloc et le realloc de simple
# lui arrivent bien (le traceur les transmet).
grep -q 'calloc=1 realloc=1' "$TMP/bump_simple.err" \
    && ok "simple avec --alloc : l'allocateur reçoit calloc=1 et realloc=1" \
    || fail "simple avec --alloc : appels reçus inattendus ($(grep appels "$TMP/bump_simple.err"))"

# L'ordre de LD_PRELOAD : le traceur d'abord, l'allocateur ensuite.
preload_seen="$("$HT" run --out "$TMP/env.log" --alloc "$BUMP" -- /usr/bin/env 2>/dev/null | grep '^LD_PRELOAD=')"
case "$preload_seen" in
    "LD_PRELOAD=$LIB:$BUMP") ok "LD_PRELOAD = traceur puis allocateur" ;;
    *) fail "LD_PRELOAD inattendu : $preload_seen" ;;
esac

# ---------------------------------------------------------------------------
echo "== Amorçage : un dlsym qui alloue =="
# La variante de test fait appeler malloc, calloc, realloc et free pendant la
# résolution. Le programme ne doit voir aucune différence ; le journal ne
# contient que 2 événements en plus (realloc d'un bloc de la réserve, puis son
# free), jamais les appels faits pendant la résolution.

log="$TMP/boot.log"
run_to "$TMP/boot.out" "$TMP/boot.err" env HEAPTRACE_LIB="$BOOT_LIB" "$HT" run --out "$log" -- "$PROG/simple"; rc=$?
[ "$rc" -eq 0 ] && cmp -s "$TMP/simple.out0" "$TMP/boot.out" \
    && ok "amorçage : sortie et code identiques" \
    || fail "amorçage : programme perturbé (code $rc)"
python3 "$CHECK" "$log" --expect M=2 C=1 R=2 F=4 \
    && ok "amorçage : aucun appel de la résolution n'est journalisé comme appel du programme" \
    || fail "amorçage : journal incorrect"
grep -q '^R 1 0x0 200 ' "$log" \
    && ok "amorçage : le realloc d'un bloc de la réserve est journalisé comme allocation neuve" \
    || fail "amorçage : ligne R 0x0 attendue en tête du journal"

# ---------------------------------------------------------------------------
echo "== Erreurs : bibliothèque manquante, symbole introuvable, journal illisible =="

run_to "$TMP/m.out" "$TMP/m.err" env HEAPTRACE_LIB="$MISSING_LIB" "$HT" run --out "$TMP/m.log" -- "$PROG/simple"; rc=$?
[ "$rc" -eq 127 ] && grep -q "impossible de résoudre" "$TMP/m.err" && [ ! -s "$TMP/m.out" ] \
    && ok "symbole introuvable : message sur stderr, programme arrêté (code 127), rien exécuté" \
    || fail "symbole introuvable : code $rc, stderr : $(cat "$TMP/m.err")"

run_to "$TMP/n.out" "$TMP/n.err" env HEAPTRACE_LIB="$TMP/inexistante.so" "$HT" run -- "$PROG/simple"; rc=$?
[ "$rc" -eq 2 ] && grep -q "make" "$TMP/n.err" \
    && ok "traceur non construit : code 2 et commande 'make' indiquée" \
    || fail "traceur non construit : code $rc, stderr : $(cat "$TMP/n.err")"

run_to "$TMP/u.out" "$TMP/u.err" env LD_PRELOAD="$LIB" HEAPTRACE_OUT="$TMP/inexistant/x.log" "$PROG/simple"; rc=$?
[ "$rc" -eq 0 ] && cmp -s "$TMP/simple.out0" "$TMP/u.out" && grep -q "impossible d'ouvrir le journal" "$TMP/u.err" \
    && ok "HEAPTRACE_OUT illisible : message sur stderr, le programme continue" \
    || fail "HEAPTRACE_OUT illisible : code $rc, stderr : $(cat "$TMP/u.err")"

# ---------------------------------------------------------------------------
echo "== Script heaptrace : usage, code de sortie, journal par défaut =="

run_to "$TMP/x.out" "$TMP/x.err" "$HT" run --out "$TMP/x.log" -- sh -c 'exit 7'; rc=$?
[ "$rc" -eq 7 ] && ok "le code de sortie du programme (7) est propagé" || fail "code propagé : $rc au lieu de 7"
python3 "$CHECK" "$TMP/x.log" --lenient \
    && ok "un programme réel (sh) est tracé sans casser le journal" \
    || fail "journal de sh invalide"

run_to "$TMP/y.out" "$TMP/y.err" "$HT" run --out "$TMP/y.log" -- /nonexistent/prog; rc=$?
[ "$rc" -eq 127 ] && ok "programme introuvable : code 127" || fail "programme introuvable : code $rc"

run_to "$TMP/z.out" "$TMP/z.err" "$HT" run; rc=$?
[ "$rc" -eq 2 ] && ok "sans programme : erreur d'usage (code 2)" || fail "sans programme : code $rc"

run_to "$TMP/z.out" "$TMP/z.err" "$HT" run --alloc "$TMP/absente.so" -- "$PROG/simple"; rc=$?
[ "$rc" -eq 2 ] && ok "--alloc inexistant : code 2" || fail "--alloc inexistant : code $rc"

run_to "$TMP/z.out" "$TMP/z.err" "$HT" run --bogus -- "$PROG/simple"; rc=$?
[ "$rc" -eq 2 ] && ok "option inconnue : code 2" || fail "option inconnue : code $rc"

mkdir "$TMP/cwd"
( cd "$TMP/cwd" && "$HT" run -- "$PROG/simple" >/dev/null 2>&1 )
[ -f "$TMP/cwd/heaptrace.log" ] \
    && ok "sans --out : journal heaptrace.log dans le répertoire courant" \
    || fail "sans --out : heaptrace.log absent"

# Relancer écrase le journal précédent (pas de lignes en double).
( cd "$TMP/cwd" && "$HT" run -- "$PROG/simple" >/dev/null 2>&1 )
python3 "$CHECK" "$TMP/cwd/heaptrace.log" --expect M=2 C=1 R=1 F=3 \
    && ok "un second lancement remplace le journal" \
    || fail "le second lancement n'a pas remplacé le journal"

# ---------------------------------------------------------------------------
echo
echo "Tests du traceur : $passed réussi(s), $failed en échec"
[ "$failed" -eq 0 ]
