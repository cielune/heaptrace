#!/usr/bin/env bash
# Generates the visualization pages used to test viewer/:
#   - one page per synthetic log in tests/traces/;
#   - one page per test program actually traced (prefix real_);
#   - one page for a 30,000-event log (big.html: subsampling banner and
#     responsiveness measurement).
#
# Usage: tests/viewer/make_pages.sh <output-dir>
# Then:  node tests/viewer/check_page.js <output-dir>  (see check_page.js)
set -eu

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${1:?usage: make_pages.sh <output-dir>}"
HT="$ROOT/bin/heaptrace"
mkdir -p "$OUT"

make -C "$ROOT" all >/dev/null

# analyze returns 1 when it finds an anomaly: that is not an error here
page() { "$HT" analyze "$1" --html "$2" >/dev/null 2>&1 || [ $? -eq 1 ]; }

for trace in "$ROOT"/tests/traces/*.log; do
    page "$trace" "$OUT/$(basename "${trace%.log}").html"
done

for program in simple leak double_free invalid_free free_disorder realloc_loop; do
    "$HT" run --out "$OUT/$program.log" -- "$ROOT/tests/programs/$program" >/dev/null 2>&1 || true
    page "$OUT/$program.log" "$OUT/real_$program.html"
done

python3 - "$OUT/big.log" <<'EOF'
import random, sys
random.seed(1)
lines, live, seq, addr = ["# heaptrace v1 pid=9"], [], 0, 0x55550000
for _ in range(30000):
    seq += 1
    if live and (random.random() < 0.5 or len(live) > 400):
        lines.append(f"F {seq} 0x{live.pop(random.randrange(len(live))):x}")
    else:
        size = random.choice([16, 24, 48, 100, 512, 4096, 70000])
        addr += (size + 32 + 15) // 16 * 16
        live.append(addr)
        lines.append(f"M {seq} {size} 0x{addr:x}")
lines.append(f"F {seq + 1} 0x1234")  # a late INVALID_FREE, to be found in the reduced view
open(sys.argv[1], "w").write("\n".join(lines) + "\n")
EOF
page "$OUT/big.log" "$OUT/big.html"

echo "pages written to $OUT:"
ls "$OUT"/*.html
