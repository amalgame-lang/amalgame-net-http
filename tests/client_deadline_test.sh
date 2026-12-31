#!/usr/bin/env bash
# client_deadline_test.sh — HttpClient on fibers, and Deadline(ms) (v0.37.0, #36).
#
# Until v0.36 the client blocked the OS thread : called from a fiber
# (Mosaic ServeAsync, WsSessions.ServeAsync) it froze every other fiber of
# the process for the length of the call. And Timeout(ms) is a silence
# timeout : a server that sends a byte now and then never triggers it.
#
#   1-4. Deadline(ms) bounds the whole request, HTTP and HTTPS : a server
#        dripping one byte every 200 ms, a silent server ; Timeout(ms)
#        still fires first when it is the shorter
#   5-7. the request runs in a fiber while another fiber ticks every 20 ms :
#        the ticker keeps running during a 1 s request (HTTP, HTTPS), and
#        during a request cut by its deadline
#   8.   the same slow request on the main thread : unchanged
#   9.   Deadline bounds the TCP connect too (an address that never answers)
#
# Built like client_verify_test.sh : tests/client_deadline.am against this
# package's sources, linked with FACADE_O (built by run_tests.sh).
set -uo pipefail
cd "$(dirname "$0")/.."
PKG="$(pwd)"

AMC="${AMC:-$(command -v amc)}"
RT="${AMC_RUNTIME:-$HOME/.local/share/amalgame/runtime}"
ASYNC_RT="${ASYNC_RT:-$(ls -d "$HOME/.amalgame/packages/github.com/amalgame-lang/amalgame-async"/*/runtime 2>/dev/null | sort -V | tail -1)}"
TLS_RT="${TLS_RT:-$(ls -d "$HOME/.amalgame/packages/github.com/amalgame-lang/amalgame-tls"/*/runtime 2>/dev/null | sort -V | tail -1)}"
[ -d "$RT" ] || { echo "AMC_RUNTIME not found"; exit 1; }
[ -x "$AMC" ] || { echo "amc not found"; exit 1; }
[ -s "${FACADE_O:-}" ] || { echo "FACADE_O not found"; exit 1; }
command -v openssl >/dev/null 2>&1 || { echo "[SKIP] no openssl CLI"; exit 0; }
command -v python3 >/dev/null 2>&1 || { echo "[SKIP] no python3"; exit 0; }
case "$(uname -s)" in Linux) ;; *) echo "[SKIP] fibers park on Linux only (epoll)"; exit 0 ;; esac

B="$(mktemp -d)"
PIDS=""
trap 'for p in $PIDS; do kill "$p" 2>/dev/null || true; done; rm -rf "$B"' EXIT

for p in 18471 18472 18473 18474 18475; do
    if (echo > "/dev/tcp/127.0.0.1/$p") 2>/dev/null; then echo "[FAIL] port $p already in use"; exit 1; fi
done

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout "$B/ca.key" -out "$B/ca.crt" \
    -subj "/CN=Test CA" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$B/localhost.key" -out "$B/localhost.csr" -subj "/CN=localhost" >/dev/null 2>&1
printf "subjectAltName=DNS:localhost\n" > "$B/localhost.ext"
openssl x509 -req -in "$B/localhost.csr" -CA "$B/ca.crt" -CAkey "$B/ca.key" -CAcreateserial \
    -days 1 -extfile "$B/localhost.ext" -out "$B/localhost.crt" >/dev/null 2>&1
export SSL_CERT_FILE="$B/ca.crt"
unset AMALGAME_TLS_INSECURE || true

# kind port [tls] : slow = answers after 1 s ; drip = status line, then one
# byte every 200 ms for ever ; silent = accepts, never answers.
cat > "$B/srv.py" <<'PY'
import socket, ssl, sys, threading, time
kind, port, tls = sys.argv[1], int(sys.argv[2]), len(sys.argv) > 3
ctx = None
if tls:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(sys.argv[3], sys.argv[4])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(16)
held = []
def serve(c):
    try:
        if ctx: c = ctx.wrap_socket(c, server_side=True)
        c.settimeout(10)
        try: c.recv(4096)
        except Exception: pass
        if kind == "slow":
            time.sleep(1.0)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow")
            c.close()
        elif kind == "drip":
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
            while True:
                time.sleep(0.2); c.sendall(b".")
        else:
            held.append(c)
    except Exception:
        pass
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
srv() { python3 "$B/srv.py" "$@" >/dev/null 2>&1 & PIDS="$PIDS $!"; }
srv slow 18471
srv drip 18472
srv silent 18473
srv slow 18474 "$B/localhost.crt" "$B/localhost.key"
srv drip 18475 "$B/localhost.crt" "$B/localhost.key"
sleep 1

SRC="facade.am cookie.am http_request.am http_response.am http_parser.am http_server.am http_client.am multipart.am sse.am"
ext=""
for s in $SRC; do ext="$ext --external $PKG/$s"; done
"$AMC" -o "$B/cli" "$PKG/tests/client_deadline.am" $ext > "$B/amc.log" 2>&1 || { tail -5 "$B/amc.log"; exit 1; }
gcc -O2 -I"$PKG/runtime" -I"$RT" -I"$ASYNC_RT" -I"$TLS_RT" "$B/cli.c" "$FACADE_O" \
    -lgc -lm -lpthread -lssl -lcrypto -lnghttp2 -lz -o "$B/cli" > "$B/cc.log" 2>&1 \
    || { grep -E "error" "$B/cc.log" | head -10; exit 1; }

FAILS=0
run() {  # mode url timeout deadline
    CD_MODE="$1" CD_URL="$2" CD_TIMEOUT="$3" CD_DEADLINE="$4" timeout 20 "$B/cli" 2>&1 | grep "^status=" || echo "status=none"
}
field() { echo "$2" | sed -n "s/.*$1=\([0-9]*\).*/\1/p"; }
check() {  # label ok out
    if [ "$2" = 1 ]; then echo "[PASS] $1 : $3"; else echo "[FAIL] $1 : $3"; FAILS=$((FAILS+1)); fi
}
between() { [ -n "$1" ] && [ "$1" -ge "$2" ] && [ "$1" -le "$3" ] && echo 1 || echo 0; }

out=$(run plain http://127.0.0.1:18472/ 1000 1500)
ok=$(echo "$out" | grep -q "^status=0 .*text=deadline" && between "$(field ms "$out")" 1400 2500)
check "1. HTTP server dripping a byte every 200 ms, Timeout(1000).Deadline(1500) : deadline" "$ok" "$out"
out=$(run plain http://127.0.0.1:18473/ 5000 800)
ok=$(echo "$out" | grep -q "^status=0 .*text=deadline" && between "$(field ms "$out")" 700 1600)
check "2. silent HTTP server, Timeout(5000).Deadline(800) : deadline" "$ok" "$out"
out=$(run plain http://127.0.0.1:18473/ 600 5000)
ok=$(echo "$out" | grep -q "^status=0 .*text=timeout" && between "$(field ms "$out")" 500 1400)
check "3. silent HTTP server, Timeout(600).Deadline(5000) : timeout first" "$ok" "$out"
out=$(run plain https://localhost:18475/ 1000 1500)
ok=$(echo "$out" | grep -q "^status=0 .*text=deadline" && between "$(field ms "$out")" 1400 2500)
check "4. HTTPS server dripping, Deadline(1500) : deadline" "$ok" "$out"

out=$(run fiber http://127.0.0.1:18471/ 5000 0)
ok=$(echo "$out" | grep -q "^status=200 .*text=slow" && between "$(field ticks "$out")" 30 1000)
check "5. 1 s HTTP request in a fiber : the other fiber kept ticking" "$ok" "$out"
out=$(run fiber https://localhost:18474/ 5000 0)
ok=$(echo "$out" | grep -q "^status=200 .*text=slow" && between "$(field ticks "$out")" 30 1000)
check "6. 1 s HTTPS request in a fiber (handshake + verification) : the other fiber kept ticking" "$ok" "$out"
out=$(run fiber http://127.0.0.1:18472/ 5000 1000)
ok=$(echo "$out" | grep -q "^status=0 .*text=deadline" && between "$(field ticks "$out")" 25 1000)
check "7. dripping server in a fiber, Deadline(1000) : deadline, the other fiber kept ticking" "$ok" "$out"
out=$(run plain http://127.0.0.1:18471/ 5000 0)
ok=$(echo "$out" | grep -q "^status=200 .*text=slow" && between "$(field ms "$out")" 900 3000)
check "8. the same 1 s request on the main thread : unchanged" "$ok" "$out"
out=$(run plain http://10.255.255.1:81/ 30000 700)
ok=$(echo "$out" | grep -q "^status=0 " && between "$(field ms "$out")" 0 2000)
check "9. connect to an address that never answers, Deadline(700) : given up in time" "$ok" "$out"

[ "$FAILS" = 0 ]
