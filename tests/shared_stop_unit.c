/* One "package" for tests/shared_stop_test.sh: compiled several times
 * into separate objects (-DU=a, -DU=b; -DU=old against the v0.35.0
 * header), each with its own copy of the header's static functions,
 * as amc does for the program and each package archive. */
#include "Amalgame_Net_Http.h"
#include <pthread.h>

#define CAT2(x, y) x##_##y
#define CAT(x, y) CAT2(x, y)
#define F(name) CAT(name, U)

static volatile int served_done = 0;
static i64 served_port = 0;

static void* respond(void* env, void* arg) {
    (void) env;
    Amalgame_Net_Http_H1Conn_Respond((AmalgameH1Conn*) arg, 200, "text/plain", "ok");
    return NULL;
}
static void* serve_thread(void* u) {
    (void) u;
    Amalgame_Net_Http_Http1_ServeMt(served_port, AmalgameClosure_new((void*) respond, NULL));
    served_done = 1;
    return NULL;
}
/* Start Http1.ServeMt on its own thread; returns once it listens. */
int F(start)(int port) {
    served_port = port;
    pthread_t t;
    if (GC_pthread_create(&t, NULL, serve_thread, NULL) != 0) return -1;
    for (int i = 0; i < 200; i++) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a; memset(&a, 0, sizeof a);
        a.sin_family = AF_INET; a.sin_port = htons(port);
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        int ok = connect(s, (struct sockaddr*) &a, sizeof a) == 0;
        close(s);
        if (ok) return 0;
        usleep(10000);
    }
    return -1;
}
int F(done)(void)     { return served_done; }
int F(stopping)(void) { return Amalgame_Net_Http_Http1_IsStopping() ? 1 : 0; }
void F(request_shutdown)(void) { Amalgame_Net_Http_Http1_RequestShutdown(); }
#ifndef OLD_HEADER
int  F(signal_received)(void) { return Amalgame_Net_Http_Http1_SignalReceived() ? 1 : 0; }
void F(defer)(int on) { Amalgame_Net_Http_Http1_DeferSignalStop(on ? 1 : 0); }
void F(set_reuseport)(int on) { Amalgame_Net_Http_Http1_SetReusePort(on ? 1 : 0); }
int  F(listen)(int port) { return amalgame_net_http_listen_dual(port, 16); }
#endif
