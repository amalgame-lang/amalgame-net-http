#!/bin/bash
# tests/shared_stop_test.sh <amc runtime dir> <async runtime dir> <tls runtime dir> [port]
#
# v0.36.0: one stop flag per process. The header is compiled into the
# program and into every package object, each with its own copy of its
# static functions. Builds two such objects (and one against the v0.35.0
# header when it can be fetched) and checks that SIGTERM and
# Http1.RequestShutdown stop the servers of all of them whatever the
# order of installation, that a handler installed by someone else keeps
# running, the deferred stop, and Http1.SetReusePort(false).
# Ports: port (default 18960) and the next one.
set -u
RT="$1"; ART="$2"; TRT="$3"; PORT="${4:-18960}"
PKG_DIR="$(cd "$(dirname "$0")/.." && pwd)"
B="$(mktemp -d -t nh-shared-stop-XXXXXX)"
trap 'rm -rf "$B"' EXIT
CC="${CC:-gcc}"
INC="-I$RT -I$ART -I$TRT"
LIBS="-lgc -lpthread -lssl -lcrypto -lnghttp2"
cc_unit() {   # cc_unit <name> <runtime dir> [extra flags]
    $CC -O2 -c -DU="$1" ${3:-} -I"$2" $INC "$PKG_DIR/tests/shared_stop_unit.c" -o "$B/unit_$1.o" > "$B/cc_$1.log" 2>&1 \
        || { echo "build of unit $1 failed:"; grep -E "error" "$B/cc_$1.log" | head -10; exit 1; }
}
cc_unit a "$PKG_DIR/runtime"
cc_unit b "$PKG_DIR/runtime"
OLD=""
mkdir -p "$B/old"
for f in Amalgame_Net_Http.h Amalgame_Net_Http_WsSession.h; do
    git -C "$PKG_DIR" show "v0.35.0:runtime/$f" > "$B/old/$f" 2>/dev/null \
        || curl -fsSL --max-time 30 "https://raw.githubusercontent.com/amalgame-lang/amalgame-net-http/v0.35.0/runtime/$f" -o "$B/old/$f" 2>/dev/null \
        || rm -f "$B/old/$f"
done
if [ -s "$B/old/Amalgame_Net_Http.h" ] && [ -s "$B/old/Amalgame_Net_Http_WsSession.h" ]; then
    cc_unit old "$B/old" -DOLD_HEADER && OLD="-DWITH_OLD $B/unit_old.o"
fi
$CC -O2 $OLD "$PKG_DIR/tests/shared_stop_main.c" "$B/unit_a.o" "$B/unit_b.o" $LIBS -o "$B/shared_stop" > "$B/link.log" 2>&1 \
    || { echo "link failed:"; head -20 "$B/link.log"; exit 1; }
FAIL=0
CASES="ab ba foreign-before foreign-between defer defer-twice request reuseport"
[ -n "$OLD" ] && CASES="$CASES old" || echo "  (v0.35.0 header not available: compatibility case not run)"
for c in $CASES; do
    out="$(timeout 20 "$B/shared_stop" "$c" "$PORT" 2>&1)"; rc=$?
    echo "$out" | grep -E '^\[(PASS|FAIL)\]' | sed 's/^/  /'
    if [ $rc -ne 0 ]; then
        FAIL=1; [ $rc -eq 124 ] && echo "  [FAIL] case $c: process still running after 20 s"
    fi
done
exit $FAIL
