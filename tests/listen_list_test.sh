#!/usr/bin/env bash
# listen_list_test.sh — a stop reaches every listener (v0.38.2).
#   1. a server that returns while the handler goes through the list (here :
#      its listener is unregistered inside the handler's first shutdown())
#      must not hide the listeners after it ;
#   2. listeners registered by several threads at once are all kept ;
#   3. a freed slot is used again : more than 8 listeners over time.
set -euo pipefail
cd "$(dirname "$0")/.."
RT="${AMC_RUNTIME:-$HOME/.local/share/amalgame/runtime}"
ASYNC_RT="${ASYNC_RT:-$(ls -d "$HOME/.amalgame/packages/github.com/amalgame-lang/amalgame-async"/*/runtime 2>/dev/null | sort -V | tail -1)}"
TLS_RT="${TLS_RT:-$(ls -d "$HOME/.amalgame/packages/github.com/amalgame-lang/amalgame-tls"/*/runtime 2>/dev/null | sort -V | tail -1)}"
NH_RT="${NH_RT:-runtime}"     # point it at an older runtime/ to see the test fail
B="$(mktemp -d)"; trap 'rm -rf "$B"' EXIT
cat > "$B/t.c" <<'EOF'
#include <sys/socket.h>
#include <pthread.h>
#include <stdio.h>
static int seen[64], nseen, during = -1;
static void hook(int fd);
static int fake_shutdown(int fd, int how) { (void) how; hook(fd); return 0; }
#define shutdown(a, b) fake_shutdown(a, b)
#include "Amalgame_Net_Http.h"
#undef shutdown
static void hook(int fd) {
    if (nseen < 64) seen[nseen++] = fd;
    if (during >= 0) { int d = during; during = -1; amalgame_net_http_unregister_listen_fd(d); }
}
static int was_seen(int fd) { for (int i = 0; i < nseen; i++) if (seen[i] == fd) return 1; return 0; }
static void stop(void) { nseen = 0; amalgame_net_http_sig_handler(0); }
static pthread_barrier_t bar;
static void* reg(void* p) {
    pthread_barrier_wait(&bar);
    amalgame_net_http_register_listen_fd((int) (intptr_t) p);
    return NULL;
}
int main(void) {
    GC_INIT();
    int bad = 0;
    for (int fd = 1001; fd <= 1003; fd++) amalgame_net_http_register_listen_fd(fd);
    during = 1001; stop();
    int ok = was_seen(1001) && was_seen(1002) && was_seen(1003);
    printf("[%s] listeners after one that closes during the stop\n", ok ? "PASS" : "FAIL"); bad |= !ok;
    for (int fd = 1001; fd <= 1003; fd++) amalgame_net_http_unregister_listen_fd(fd);
    int lost = 0;
    for (int r = 0; r < 5000; r++) {
        pthread_t t[4]; pthread_barrier_init(&bar, NULL, 4);
        for (int i = 0; i < 4; i++) pthread_create(&t[i], NULL, reg, (void*) (intptr_t) (2001 + i));
        for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
        pthread_barrier_destroy(&bar);
        stop();
        for (int i = 0; i < 4; i++) if (!was_seen(2001 + i)) { lost++; break; }
        for (int i = 0; i < 4; i++) amalgame_net_http_unregister_listen_fd(2001 + i);
        amalgame_net_http_listen_fd_count = 0;
    }
    printf("[%s] 4 listeners registered at once, 5000 times: %d with a loss\n", lost ? "FAIL" : "PASS", lost); bad |= lost != 0;
    for (int i = 0; i < 20; i++) { amalgame_net_http_register_listen_fd(3000 + i); if (i < 19) amalgame_net_http_unregister_listen_fd(3000 + i); }
    stop(); ok = was_seen(3019) && nseen == 1;
    printf("[%s] slots used again after 20 listeners\n", ok ? "PASS" : "FAIL"); bad |= !ok;
    return bad;
}
EOF
if ! gcc -O2 -I"$NH_RT" -I"$RT" -I"$ASYNC_RT" -I"$TLS_RT" "$B/t.c" \
    -lssl -lcrypto -lgc -lnghttp2 -lpthread -o "$B/t" 2>"$B/gcc.log"; then
    echo "[FAIL] build du test:"; grep -m10 error "$B/gcc.log" || head -10 "$B/gcc.log"; exit 1
fi
timeout 60 "$B/t"
