/* tests/shared_stop_test.sh: SIGTERM / RequestShutdown across units. */
#define GC_THREADS
#include <gc.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

int start_a(int); int done_a(void); int stopping_a(void); void request_shutdown_a(void);
int signal_received_a(void); void defer_a(int); void set_reuseport_a(int); int listen_a(int);
int start_b(int); int done_b(void); int stopping_b(void); void request_shutdown_b(void);
int signal_received_b(void); void defer_b(int);
#ifdef WITH_OLD
int start_old(int); int done_old(void);
#endif

static volatile sig_atomic_t foreign_calls = 0;
static void foreign(int sig) { (void) sig; foreign_calls++; }
static void install_foreign(void) {
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_handler = foreign; sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
}
/* wait up to ms for cond */
#define WAIT(cond, ms) do { for (int _i = 0; _i < (ms) / 10 && !(cond); _i++) usleep(10000); } while (0)
static int fails = 0;
#define CHECK(cond, what) do { if (cond) printf("[PASS] %s\n", what); else { printf("[FAIL] %s\n", what); fails++; } } while (0)

static int port_open(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    int ok = connect(s, (struct sockaddr*) &a, sizeof a) == 0;
    close(s);
    return ok;
}

int main(int argc, char** argv) {
    GC_INIT();
    const char* c = argc > 1 ? argv[1] : "";
    int p = argc > 2 ? atoi(argv[2]) : 18960;
    if (!strcmp(c, "ab") || !strcmp(c, "ba")) {
        if (c[0] == 'a') { start_a(p); start_b(p + 1); } else { start_b(p + 1); start_a(p); }
        kill(getpid(), SIGTERM);
        WAIT(done_a() && done_b(), 3000);
        CHECK(done_a() && done_b(), c[0] == 'a' ? "SIGTERM stops servers of both units (a installed first)"
                                                : "SIGTERM stops servers of both units (b installed first)");
        CHECK(stopping_a() && stopping_b(), "IsStopping() true in both units");
        CHECK(!port_open(p) && !port_open(p + 1), "both ports closed");
    } else if (!strcmp(c, "foreign-before")) {
        install_foreign();
        start_a(p); start_b(p + 1);
        kill(getpid(), SIGTERM);
        WAIT(done_a() && done_b(), 3000);
        CHECK(done_a() && done_b(), "handler installed before net-http: servers stop");
        CHECK(foreign_calls == 1, "handler installed before net-http still called once");
    } else if (!strcmp(c, "foreign-between")) {
        start_a(p);
        install_foreign();          /* replaces net-http's handler */
        start_b(p + 1);             /* net-http installs again, chaining */
        kill(getpid(), SIGTERM);
        WAIT(done_a() && done_b(), 3000);
        CHECK(done_a() && done_b(), "handler installed between two servers: both stop");
        CHECK(foreign_calls == 1, "that handler still called once");
    } else if (!strcmp(c, "defer")) {
        start_a(p);
        defer_b(1);
        kill(getpid(), SIGTERM);
        usleep(400000);
        CHECK(!done_a() && !stopping_a(), "deferred: SIGTERM does not stop the server");
        CHECK(signal_received_a() && signal_received_b(), "deferred: SignalReceived() true in both units");
        request_shutdown_b();
        WAIT(done_a(), 3000);
        CHECK(done_a() && !port_open(p), "RequestShutdown from another unit stops the server and closes its port");
    } else if (!strcmp(c, "defer-twice")) {
        start_a(p);
        defer_a(1);
        kill(getpid(), SIGTERM);
        usleep(300000);
        CHECK(!done_a(), "deferred: first SIGTERM does not stop");
        kill(getpid(), SIGTERM);
        WAIT(done_a(), 3000);
        CHECK(done_a(), "deferred: second SIGTERM stops at once");
    } else if (!strcmp(c, "request")) {
        start_a(p); start_b(p + 1);
        request_shutdown_b();
        WAIT(done_a() && done_b(), 3000);
        CHECK(done_a() && done_b(), "RequestShutdown in one unit stops the servers of both");
    } else if (!strcmp(c, "reuseport")) {
        int f1 = listen_a(p), f2 = listen_a(p);
        CHECK(f1 >= 0 && f2 >= 0, "default: SO_REUSEPORT, a second listener on the port binds");
        close(f1); close(f2);
        set_reuseport_a(0);
        f1 = listen_a(p + 1); f2 = listen_a(p + 1);
        CHECK(f1 >= 0 && f2 < 0, "SetReusePort(false): a second listener on the port fails");
#ifdef WITH_OLD
    } else if (!strcmp(c, "old")) {
        start_old(p);               /* object built against v0.35.0 */
        start_a(p + 1);
        kill(getpid(), SIGTERM);
        WAIT(done_a() && done_old(), 3000);
        CHECK(done_a() && done_old(), "object built against the v0.35.0 header links; its server and the new one both stop");
#endif
    } else {
        fprintf(stderr, "unknown case %s\n", c);
        return 2;
    }
    return fails ? 1 : 0;
}
