#!/usr/bin/env bash
# pool_stop_test.sh — ServePool must return soon after SIGTERM (v0.38.1).
# The calling thread used to be one of the workers, and the keep-alive
# loops never looked at the stop flag : a client that kept sending requests
# on the caller's connection, or did not read its response, held the whole
# process (in production : 90 s, until systemd killed it).
#   busy  : every worker holds a keep-alive client that keeps sending
#   slow  : a request inside its handler is finished, with Connection: close
#   stuck : peers that never read a large response do not hold the stop
#           longer than the drain time (AMALGAME_POOL_DRAIN_MS, 5 s)
# Each over HTTP and HTTPS.
set -euo pipefail
cd "$(dirname "$0")/.."

RT="${AMC_RUNTIME:-$HOME/.local/share/amalgame/runtime}"
ASYNC_RT="${ASYNC_RT:-$(ls -d "$HOME/.amalgame/packages/github.com/amalgame-lang/amalgame-async"/*/runtime 2>/dev/null | sort -V | tail -1)}"
TLS_RT="${TLS_RT:-$(ls -d "$HOME/.amalgame/packages/github.com/amalgame-lang/amalgame-tls"/*/runtime 2>/dev/null | sort -V | tail -1)}"
NH_RT="${NH_RT:-runtime}"     # point it at an older runtime/ to see the test fail
[ -d "$RT" ] || { echo "AMC_RUNTIME introuvable"; exit 1; }
command -v openssl >/dev/null 2>&1 || { echo "[SKIP] openssl CLI absent"; exit 0; }
command -v python3 >/dev/null 2>&1 || { echo "[SKIP] python3 absent"; exit 0; }

B="$(mktemp -d)"; trap 'kill -KILL $(cat "$B"/*.pid 2>/dev/null) 2>/dev/null || true; rm -rf "$B"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout "$B/k.pem" -out "$B/c.pem" \
    -subj "/CN=localhost" >/dev/null 2>&1

cat > "$B/srv.c" <<EOF
#include "Amalgame_Net_Http.h"
#include <poll.h>
#include <stdio.h>
static char* big;
static void* handler(void* env, void* p) {
    (void)env;
    AmalgameH1Conn* c = (AmalgameH1Conn*) p;
    if (strstr(c->raw_target, "slow")) { for (int i = 0; i < 15; i++) poll(NULL, 0, 100); }
    Amalgame_Net_Http_H1Conn_Respond(c, 200, "text/plain",
        strstr(c->raw_target, "big") ? big : "ok");
    return NULL;
}
int main(int argc, char** argv) {
    GC_INIT();
    int port = atoi(argv[1]), tls = atoi(argv[2]);
    size_t n = 64u << 20; big = (char*) GC_MALLOC_ATOMIC(n + 1); memset(big, 'x', n); big[n] = 0;
    AmalgameClosure* h = AmalgameClosure_new((void*) handler, NULL);
    if (tls) {
        SSL_library_init();
        AmalgameHttpsH1Server* s = Amalgame_Net_Http_HttpsH1Server_Listen(port, "$B/c.pem", "$B/k.pem", 0);
        if (!s || !Amalgame_Net_Http_HttpsH1Server_IsListening(s)) return 2;
        Amalgame_Net_Http_HttpsH1Server_ServePool(s, h, 5, 4);
    } else {
        AmalgameNetHttpServerConfig* cfg = Amalgame_Net_Http_HttpServerConfig_Default();
        cfg->idle_timeout_sec = 5;
        if (Amalgame_Net_Http_Http1_ServePool(port, cfg, h, 4) < 0) return 2;
    }
    _exit(0);
}
EOF
cat > "$B/cas.py" <<'EOF'
import os, signal, socket, ssl, subprocess, sys, threading, time
exe, cas, port, tls, maxi = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4] == "1", float(sys.argv[5])
srv = subprocess.Popen([exe, str(port), "1" if tls else "0"], stdout=subprocess.DEVNULL)
open(f"{os.path.dirname(exe)}/{port}.pid", "w").write(str(srv.pid))
ctx = ssl._create_unverified_context()
def conn():
    s = socket.create_connection(("127.0.0.1", port), 10); s.settimeout(15)
    return ctx.wrap_socket(s, server_hostname="localhost") if tls else s
def req(path): return f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()
def answer(s):
    b = b""
    while not b.endswith(b"\r\n\r\nok"):
        r = s.recv(4096)
        if not r: break
        b += r
    return b
for _ in range(100):
    try: s = conn(); s.sendall(req("/")); assert b"200" in answer(s); s.close(); break
    except OSError: time.sleep(0.1)
else: sys.exit("[FAIL] server not ready")
time.sleep(0.3)
served, got = [0] * 4, []
def busy(i):
    try:
        s = conn()
        while True:
            s.sendall(req("/"))
            if b"200" not in answer(s): return
            served[i] += 1; time.sleep(0.02)
    except OSError: pass
def slow():
    try: s = conn(); s.sendall(req("/slow")); got.append(answer(s))
    except OSError as e: got.append(repr(e).encode())
keep = []
if cas == "busy":
    th = [threading.Thread(target=busy, args=(i,), daemon=True) for i in range(4)]
    [t.start() for t in th]; time.sleep(1)
    assert all(n > 3 for n in served), f"[FAIL] clients not served: {served}"
elif cas == "slow":
    th = [threading.Thread(target=slow) for _ in range(4)]
    [t.start() for t in th]; time.sleep(0.5)
else:
    for _ in range(4): s = conn(); s.sendall(req("/big")); keep.append(s)
    time.sleep(1)
t0 = time.time(); srv.send_signal(signal.SIGTERM)
nom = f"{cas}/{'https' if tls else 'http'}"
try: rc = srv.wait(maxi)
except subprocess.TimeoutExpired:
    srv.kill(); sys.exit(f"[FAIL] {nom}: still running {maxi:g} s after SIGTERM")
dt = time.time() - t0
if rc != 0: sys.exit(f"[FAIL] {nom}: exit code {rc}")
if cas == "slow":
    [t.join() for t in th]
    bad = [g[:80] for g in got if not (g.endswith(b"\r\n\r\nok") and b"connection: close" in g.lower())]
    if bad or len(got) != 4: sys.exit(f"[FAIL] {nom}: requests in progress not finished: {bad}")
print(f"[PASS] {nom}: returned {dt:.2f} s after SIGTERM")
EOF

if ! gcc -O2 -I"$NH_RT" -I"$RT" -I"$ASYNC_RT" -I"$TLS_RT" \
    "$B/srv.c" -lssl -lcrypto -lgc -lnghttp2 -lpthread -o "$B/srv" 2>"$B/gcc.log"; then
    echo "[FAIL] build du test:"; grep -m10 error "$B/gcc.log" || head -10 "$B/gcc.log"; exit 1
fi

pids=(); port=18460
for tls in 0 1; do
    for c in "busy 2.5" "slow 4" "stuck 8"; do
        set -- $c
        python3 "$B/cas.py" "$B/srv" "$1" "$port" "$tls" "$2" & pids+=($!); port=$((port + 1))
    done
done
rc=0; for p in "${pids[@]}"; do wait "$p" || rc=1; done
exit $rc
