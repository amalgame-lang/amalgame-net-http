#!/bin/bash
# ─────────────────────────────────────────────────────────────────
#  amalgame-net-http — fuzzing (gcc + ASan/UBSan + amfuzz.c)
#
#  Usage: tests/fuzz/fuzz.sh [path-to-amc] [seconds-per-target]
#
#  Builds the three harnesses, replays every regression input and seed
#  (none may crash), then fuzzes each target for N seconds (default 90,
#  0 = replay only), the three in parallel. Exit 1 on any crash; the
#  crashing inputs are left in $FUZZ_OUT (default: a temp dir) and
#  listed. Targets:
#    h1  amalgame_h1_parse_request (C, over a socketpair)
#    ws  WebSocket upgrade + frame parser (C, over a socketpair)
#    hp  HttpParser (pure Amalgame: ParseFull / ParseResponse / DeChunk…)
#  Environment: AMC_RUNTIME (Amalgame runtime headers), as run_tests.sh.
#  A long local run: FUZZ_OUT=~/fz tests/fuzz/fuzz.sh amc 14400
# ─────────────────────────────────────────────────────────────────
set -u
FZ="$(cd "$(dirname "$0")" && pwd)"
PKG_DIR="$(cd "$FZ/../.." && pwd)"
AMC="${1:-${AMC:-amc}}"
SECS="${2:-90}"

RUNTIME_DIR="${AMC_RUNTIME:-}"
[ -z "$RUNTIME_DIR" ] && [ -d "$PKG_DIR/../Amalgame/runtime" ] && RUNTIME_DIR="$PKG_DIR/../Amalgame/runtime"
[ -z "$RUNTIME_DIR" ] && [ -d "$HOME/.amalgame/runtime" ] && RUNTIME_DIR="$HOME/.amalgame/runtime"
pick_dep() {   # sibling checkout first, then the package cache
    if [ -d "$PKG_DIR/../$1/runtime" ]; then echo "$PKG_DIR/../$1/runtime"; return; fi
    ls -d "$HOME"/.amalgame/packages/github.com/amalgame-lang/$1/*/runtime 2>/dev/null | tail -n1
}
ASYNC_RT="$(pick_dep amalgame-async)"
TLS_RT="$(pick_dep amalgame-tls)"
for d in "$RUNTIME_DIR" "$ASYNC_RT" "$TLS_RT"; do
    [ -n "$d" ] && [ -d "$d" ] || { echo "error: runtime dirs not found (AMC_RUNTIME, amalgame-async, amalgame-tls)"; exit 2; }
done

OUT="${FUZZ_OUT:-$(mktemp -d -t nethttp-fuzz-XXXXXX)}"
mkdir -p "$OUT"
B="$OUT/build"; mkdir -p "$B"
SAN="-fsanitize=address,undefined -fno-sanitize-recover=all"
COV="-fsanitize-coverage=trace-pc,trace-cmp"
INC="-I$FZ/gcshim -I$PKG_DIR/runtime -I$RUNTIME_DIR -I$ASYNC_RT -I$TLS_RT"
LIBS="-lgc -lssl -lcrypto -lnghttp2 -lz -lpthread -lm -ldl"
CF="-g -O1 -fno-omit-frame-pointer -DAMFUZZ_GC_ARENA -w"

echo "── building harnesses ($B) ──"
set -e
gcc -g -O2 $SAN -c "$FZ/amfuzz.c" -o "$B/amfuzz.o"
gcc -g -O2 $SAN -c "$FZ/gcarena.c" -o "$B/gcarena.o"
gcc $CF $INC $SAN $COV -c "$FZ/fuzz_h1.c" -o "$B/fuzz_h1.o"
gcc $SAN "$B/fuzz_h1.o" "$B/amfuzz.o" "$B/gcarena.o" $LIBS -o "$B/fuzz_h1"
gcc $CF $INC $SAN $COV -c "$FZ/fuzz_ws.c" -o "$B/fuzz_ws.o"
gcc $SAN "$B/fuzz_ws.o" "$B/amfuzz.o" "$B/gcarena.o" $LIBS -o "$B/fuzz_ws"
# HttpParser: amc emits C for the package sources + the target (no main);
# the harness #includes it.
SRCS="facade.am cookie.am http_request.am http_response.am http_parser.am http_server.am http_client.am multipart.am sse.am"
(cd "$PKG_DIR" && "$AMC" --lib -o "$B/gen" $SRCS "$FZ/fuzz_http_parser.am" > "$B/amc.log" 2>&1) \
    || { cat "$B/amc.log"; exit 1; }
gcc $CF $INC -I"$B" $SAN $COV -c "$FZ/fuzz_http_parser.c" -o "$B/fuzz_hp.o"
gcc $SAN "$B/fuzz_hp.o" "$B/amfuzz.o" "$B/gcarena.o" $LIBS -o "$B/fuzz_hp"
set +e

fail=0
echo "── replaying regressions + seeds ──"
for t in h1 ws hp; do
    files=$(ls "$FZ/regressions/$t"/* "$FZ/seeds/$t"/* 2>/dev/null)
    if "$B/fuzz_$t" $files > "$OUT/replay_$t.log" 2>&1; then
        echo "PASS replay $t ($(echo $files | wc -w) inputs)"
    else
        echo "FAIL replay $t"; tail -40 "$OUT/replay_$t.log"; fail=1
    fi
done

if [ "$SECS" -gt 0 ] && [ $fail -eq 0 ]; then
    echo "── fuzzing ${SECS}s per target (in parallel) ──"
    declare -A MAXLEN=( [h1]=80000 [ws]=16384 [hp]=4096 )
    for t in h1 ws hp; do
        mkdir -p "$OUT/corpus_$t" "$OUT/art_$t"
        "$B/fuzz_$t" -max_len=${MAXLEN[$t]} -max_total_time=$SECS -timeout=10 -rss_limit_mb=3072 \
            -dict="$FZ/dict/$t.dict" -artifact_prefix="$OUT/art_$t/" \
            "$OUT/corpus_$t" "$FZ/seeds/$t" "$FZ/regressions/$t" > "$OUT/fuzz_$t.log" 2>&1 &
    done
    wait
    for t in h1 ws hp; do
        if [ -n "$(ls "$OUT/art_$t")" ]; then
            echo "FAIL fuzz $t: $(ls "$OUT/art_$t" | tr '\n' ' ')"
            grep -E "ERROR|runtime error|ORACLE|TIMEOUT|OUT OF MEMORY|SUMMARY" "$OUT/fuzz_$t.log" | head -5
            tail -40 "$OUT/fuzz_$t.log"
            fail=1
        else
            echo "PASS fuzz $t: $(grep -o 'amfuzz-stat done execs=[0-9]*' "$OUT/fuzz_$t.log" | sed 's/.*=//') execs, $(grep '^#DONE' "$OUT/fuzz_$t.log" | cut -f2)"
        fi
    done
fi
[ $fail -eq 0 ] && echo "fuzz: all targets clean" || echo "fuzz: FAILED (inputs in $OUT)"
exit $fail
