# amalgame-net-http

HTTP/1.1 client + server primitives for [Amalgame](https://github.com/amalgame-lang/Amalgame). Pure-Amalgame parser, socket I/O via [`amalgame-net`](https://github.com/amalgame-lang/Amalgame), HTTPS via [`amalgame-tls`](https://github.com/amalgame-lang/amalgame-tls).

This is the middle layer of the Amalgame web stack:

```
amalgame-tls          (OpenSSL binding — TLS 1.2/1.3)
   └── amalgame-net-http   (HTTP/1.1 + HTTP/2 — this package)
          └── amalgame-web    (Mosaic framework)
```

## Install

```bash
amc package add tls         # required for HTTPS
amc package add net-http
```

System libraries: OpenSSL (`-lssl -lcrypto`, through `amalgame-tls`) and
**libnghttp2** (`-lnghttp2`, the HTTP/2 side — linked even for an HTTP/1.1-only
server). Debian/Ubuntu: `sudo apt install libgc-dev libssl-dev libnghttp2-dev`;
macOS: `brew install bdw-gc openssl@3 libnghttp2`; MSYS2:
`pacman -S mingw-w64-ucrt-x86_64-{gc,openssl,nghttp2}`.

## API at a glance

### Server

```amalgame
import Amalgame.Net.Http

public class Program {
    public static void Main(string[] args) {
        let srv = HttpServer.Listen(":3000", null)   // null = no TLS
        srv.Serve(fn(req) {
            if (req.Path == "/") {
                return HttpResponse.New().Html("<h1>Hello!</h1>")
            }
            if (req.Path == "/api/echo" && req.Method == "POST") {
                return HttpResponse.New().Json(req.BodyText())
            }
            return HttpResponse.New().Status(404).Text("Not found")
        })
    }
}
```

**Files** (v0.38.5): `HttpResponse.New().File(path)` and
`.FileRange(path, off, len)` stream the file from disk in 256 KiB slices
(`AMALGAME_H1_FILE_CHUNK`), so serving a large video costs a fixed buffer,
not its size in memory. `FileRange` takes its status and extra headers
(`Content-Range`, `ETag`, …) from the response; `len <= 0` means to the end
of the file. A client that sends `Expect: 100-continue` gets the interim
`100 Continue` before it uploads the body.

### HTTPS server (HTTP/1.1 over TLS, since v0.10.0)

```amalgame
import Amalgame.Net.Http

// Hand the cert + key paths to Https.H1Serve — it opens an OpenSSL
// context with ALPN http/1.1, terminates TLS in-process, parses each
// request as HTTP/1.1, and invokes your handler with an H1Conn whose
// .ssl is set (recv/send dispatch through SSL_read/write).
let handler = (conn: int) {
    let req = HttpRequest.FromH1Conn(conn)
    let resp = HttpResponse.New().Text("Hello over HTTPS")
    resp.WriteToH1Conn(conn)
}
Https.H1Serve(443, "/etc/letsencrypt/live/example.com/fullchain.pem",
                   "/etc/letsencrypt/live/example.com/privkey.pem",
                   handler)
```

The multi-thread variant (`Https.H1ServeMt`) accepts the same args
and spawns one pthread per accepted TLS connection.

Pair this with [`amalgame-tls`](https://github.com/amalgame-lang/amalgame-tls)
(`AcmeNative.EnsureCert` + `AutoRenewTimer`) for a fully in-process
HTTPS deployment — no reverse proxy needed.

The older `Https.Serve` (HTTP/2-only, requires the client to negotiate
h2 via ALPN) is still available for browsers that prefer h2.

### Client

```amalgame
let resp: HttpResponse = HttpClient.Get("http://example.com/")
Console.WriteLine("Status: " + String_FromInt(resp.StatusCode))
Console.WriteLine("Body:   " + resp.BodyText)

let post: HttpResponse = HttpClient.Post(
    "http://api.example.com/users",
    "{\"name\":\"Alice\"}",
    "application/json")

// Fluent builder for complex requests.
let custom = HttpClient.Request("PATCH", "http://api.example.com/users/42")
    .Header("Authorization", "Bearer ...")
    .BodyJson("{\"name\":\"Bob\"}")
    .Timeout(120000)          // ms of silence before giving up (default 30000)
    .Deadline(300000)         // ms for the whole request, whatever the server does (v0.37.0)
    .Send()
```

**Timeout and deadline** (v0.37.0): `Timeout(ms)` bounds each silence (no
byte from the server for that long), so a large slow download still comes
through, but a server sending one byte now and then never triggers it.
`Deadline(ms)` bounds the whole request: connect, TLS handshake, write and
read together; past it the request stops with `StatusCode` 0 and
`BodyText` `deadline`. The default is no deadline, as before. Both apply;
the first to run out wins.

**On fibers** (v0.37.0): called from an amalgame-async fiber (Mosaic
`ServeAsync` / `ServeAsyncWorkers`, `WsSessions.ServeAsync`, Linux), a
request parks its fiber on the socket while it connects, handshakes,
writes and reads, so the other requests of the process keep being served.
Until v0.36 it blocked the whole worker for the length of the call (a
handler calling a slow API froze every other connection of that process).
Only name resolution (`getaddrinfo`) still blocks the thread. Elsewhere
(threads, the main thread, macOS, Windows) the thread waits, as before.

Over `https://` the server is checked twice (v0.29.9): its certificate
must chain to a CA of the system store **and** be issued for the host in
the URL (DNS name, or an IP address in the certificate's SAN for an IP
URL). A certificate valid for another name is refused: `StatusCode` 0,
`BodyText` `tls error -3 (handshake failed or certificate not valid for
<host>)`. A request that times out gives `StatusCode` 0 and `BodyText`
`timeout`, never a truncated body. To trust a private CA (a site PKI, a
test CA), point OpenSSL at it: `SSL_CERT_FILE=/path/ca.pem`.

**Through a proxy** (v0.30.0): the environment's `HTTPS_PROXY` (for
`https://`) or `HTTP_PROXY` (for `http://`), either case, unless `NO_PROXY`
names the host (`a.com,.b.org,*`); or per request with
`.Proxy("http://[user:password@]host:port")`, and `.Proxy("none")` to go
direct whatever the environment says. `https://` goes through a `CONNECT`
tunnel and TLS stays end to end inside it: the proxy only carries
ciphertext, and the server's certificate and name are checked exactly as
when direct (a proxy that tries to terminate TLS is refused). `http://`
uses the absolute form. Proxy credentials go as `Proxy-Authorization:
Basic`; a refusal is reported (`proxy refused the tunnel (407)`). Only
`http://` proxies are supported: `socks5://` or `https://` is reported as
such, never silently ignored. `DownloadToFile` follows the same proxy.

### WebSocket sessions (v0.35.0)

For servers that keep many long-lived WebSocket connections (device
gateways, chargers, IoT, chat): `WsOptions` + `WsSessions`, one fiber per
connection on one OS thread (Linux, epoll), or one thread per connection.

```amalgame
import Amalgame.Net.Http
import Amalgame.Async

let acceptor = (h: AmalgameWsHandshake) => {
    // runs BEFORE the 101: path, query, any header, Basic credentials,
    // client certificate, offered subprotocols
    let id: string = WsHandshake.LastPathSegment(h)          // /ocpp/CP001 -> CP001
    if (WsHandshake.BasicUser(h) != id || WsHandshake.BasicPassword(h) != "s3cret") {
        return 401                                           // + WWW-Authenticate
    }
    return 0                                                 // accept
}

let handler = (s: AmalgameWsSession) => {
    while (!WsSession.IsClosed(s)) {
        let msg: string = WsSession.ReceiveText(s, 30000)    // timeout in ms
        if (WsSession.TimedOut(s)) { WsSession.Ping(s, ""); continue }
        if (WsSession.LastStatus(s) != 0) { break }           // closed / protocol error
        WsSession.SendText(s, msg)
    }
    return 0
}

let opts = WsOptions.New(9000)
WsOptions.WithProtocols(opts, "ocpp2.1,ocpp2.0.1,ocpp1.6")  // server preference order
WsOptions.WithRequireProtocol(opts, true)                   // none in common -> 400
WsOptions.WithAcceptor(opts, acceptor)
// WsOptions.WithTls(opts, "cert.pem", "key.pem")           // wss://
// WsOptions.WithClientCa(opts, "ca.pem", 2)                // client certificates required
WsSessions.ServeAsync(opts, handler)
```

- **Before the upgrade** (`WsHandshake`): `Path`, `Query`, `Target`,
  `Header(name)`, `RemoteAddr`, `BasicUser` / `BasicPassword`,
  `LastPathSegment`, `OfferedProtocols`, `Offers(p)`, `SelectProtocol(p)`
  (overrides the default choice: the first protocol of the server list the
  client offers), `AddResponseHeader(name, value)`, `IsTls`,
  `PeerCertSubject` / `PeerCertCommonName` / `PeerCertVerified`. The
  acceptor returns `0` to accept or an HTTP status (400, 401, 403, 404,
  429, 503...) to refuse. Without an acceptor every well-formed upgrade is
  accepted. The server itself answers 400 to a malformed upgrade, 405 to
  a non-GET, 426 to a `Sec-WebSocket-Version` other than 13, 403 to an
  Origin outside `WithOrigins`, 503 past `WithMaxConnections`.
- **After it** (`WsSession`): `ReceiveText(s, timeoutMs)` returns the next
  text message or `""` with `LastStatus` 1 (timeout: a frame received in
  part is kept, the next call resumes it), 2 (closed: `CloseCode()` has
  the peer's code) or 3 (protocol error, answered with Close 1002 / 1007 /
  1009); PINGs are answered; binary messages are skipped. `SendText` can
  be called from several fibers or threads at once: frames never
  interleave. `Ping`, `Close(code, reason)`, `Id`, `Subprotocol`, `Path`,
  `RemoteAddr`, `PeerCertCommonName`, `MillisSinceLastReceive`,
  `ReceivedMessages` / `SentMessages`, `Sleep(ms)` (a fiber sleep in
  async mode, a thread sleep otherwise), `Handshake` (all the upgrade
  data), `Conn` (the `WsConn` of the older API).
- **Servers** (`WsSessions`): `ServeAsync(opts, handler)` serves until
  SIGTERM / SIGINT / `Http1.RequestShutdown()` (then wakes every
  connection fiber); `SpawnAsync(opts, handler)` only starts the accept
  fiber and returns, so the same scheduler can run other fibers, such as
  an HTTP API started with **`Http1.SpawnAsync(port, cfg, handler)`**;
  run `Async.SchedulerRun()` yourself. `ServeThreads(opts, handler)`
  serves with one thread per connection (any POSIX system).
  `ActiveCount()` and `Find(id)` (reach an open session from elsewhere to
  push a message).
- Async mode reads park the fiber on epoll; a writer never registers the
  socket with epoll (amalgame-async keeps one waiter per descriptor, owned
  by the reading fiber): on a full socket buffer it polls and sleeps
  1-2 ms. Each connection costs a 64 KiB fiber stack plus its buffers.
  The TLS handshake runs inside the connection's fiber or thread, bounded
  by `WithHandshakeTimeoutMs` (10 s default).
- Options: `WithProtocols`, `WithRequireProtocol`, `WithOrigins`,
  `WithTls`, `WithClientCa(caFile, mode)` (0 off, 1 optional, 2
  required), `WithTlsMinVersion(12|13)`, `WithHandshakeTimeoutMs`,
  `WithWriteTimeoutMs`, `WithMaxConnections`, `WithMaxMessageBytes`,
  `WithBacklog` (1024 default), `WithAcceptor`, `WithQuiet`.
- Not on Windows yet (the functions exist and return an error).

**On the HTTP port** (v0.38.0): `WsSessions.UpgradeH1(conn, opts, extraHeaders, handler)`
turns a request the HTTP/1.1 server has already read into a session, so a
WebSocket endpoint lives on the same port, in the same worker, next to the
HTTP routes (no second server, no second port):

```amalgame
let opts = WsOptions.New(0)                 // the port is not used here
WsOptions.WithProtocols(opts, "chat.v2,chat.v1")
let handler = conn => {
    let req: HttpRequest = HttpRequest.FromH1Conn(conn)
    if (req.Path == "/ws") {
        WsSessions.UpgradeH1(conn, opts, "", wsHandler)   // 1 upgraded, 0 refused
        return 0
    }
    HttpResponse.New().Text("hello").WriteToH1Conn(conn)
    return 0
}
Http1.ServeAsync(8080, handler)
```

- The options that apply: subprotocols, origins, acceptor, write timeout,
  message cap, connection cap. The connection is already open, TLS
  included, so the port, TLS and backlog options are not used.
- `extraHeaders` adds header lines to the 101 or to a refusal, each ending
  with CRLF (`"Set-Cookie: sid=...\r\n"`).
- After the call the connection belongs to the session: write nothing
  more on it. The HTTP server closes it when the handler returns.
- On `Http1.ServeAsync*` the session parks the connection's fiber. On
  `ServeMt`, `ServePool` and the HTTPS servers it uses the connection's
  thread.
- Bytes the client sent right after its request are kept.
- It returns -1 (nothing sent) where sessions are not available
  (Windows, no OpenSSL).

### Stopping: SIGTERM / SIGINT (v0.36.0)

Every `Serve*` installs a SIGTERM / SIGINT handler; the first signal
stops every net-http server of the process (accept loops return,
async connections are cancelled). `Http1.RequestShutdown()` does the
same from code, `Http1.IsStopping()` tells whether it happened.

- **One flag per process.** The flag, the listener list and the
  handler are shared by the program and every package that uses
  net-http (amalgame-web, amalgame-ev-ocpp...). Before v0.36.0 each
  package had its own copy: a server started from one package did not
  stop on a signal caught by the handler of another, so an app that
  combined, say, a Mosaic server and an OCPP CSMS kept running after
  SIGTERM.
- **Other handlers keep running.** If a handler was installed before
  net-http's (by the app or another library), net-http calls it after
  its own; installing net-http's again after someone replaced it does
  the same. The order of installation no longer matters.
- **Deferred stop.** `Http1.DeferSignalStop(true)`: a signal only sets
  `Http1.SignalReceived()`; the caller runs its own graceful stop
  (refuse new work, finish or close what is in progress), then calls
  `Http1.RequestShutdown()`, which stops all servers. A second signal
  stops at once. amalgame-ev-ocpp's CSMS uses it.
- **Time to stop** (v0.38.1). Once stopping, keep-alive connections end
  after the request in progress, which is answered with
  `Connection: close`. `Http1.ServePool` and `HttpsH1Server.ServePool`
  return as soon as no request is inside its handler, at most 5 s later
  (`-DAMALGAME_POOL_DRAIN_MS=...`); idle connections do not delay them.
  Before, a client that kept sending requests, or did not read its
  response, could hold `ServePool` with no limit.
- **Several listeners** (v0.38.2). A stop closes all of them (up to 8
  open at once). Before, one could be missed when another server of the
  process returned during the stop, or when two servers were started at
  the same moment from two threads.
- **SO_REUSEPORT.** Listeners set SO_REUSEPORT (with SO_REUSEADDR) so
  that several listeners can share a port: Mosaic `ServeAsyncWorkers`
  (one process per core) and zero-downtime restarts rely on it. The
  flip side: a second instance started on the same port binds without
  error and the kernel splits the connections between the two. A
  server that must be alone on its port can call
  `Http1.SetReusePort(false)` before it listens (process-wide, for the
  listeners opened afterwards; do not use it with `ServeAsyncWorkers`).
- Objects compiled against an older header (a stale package cache)
  keep their own flag, as before; clear the cache to rebuild them.

## Classes

| Class | Purpose |
|---|---|
| `HttpRequest` | Parsed incoming request: Method, Path, Headers, Query, Body, helpers (Form, Cookie) |
| `HttpResponse` | Outgoing response builder (Status, Header, Text, Json, Html, Redirect, SetCookie) |
| `Cookie` | Cookie struct + serialization to `Set-Cookie:` header |
| `HttpServer` | Listen + accept loop with handler dispatch (TLS-aware) |
| `HttpClient` | `Get` / `Post` / `Request` builder |
| `HttpRequestBuilder` | Fluent client request builder |
| `HttpParser` | Static parser entry points (used internally by server + client) |

## What's in v0.1

- ✅ HTTP/1.1 request + response parsing (pure AM)
- ✅ Body parsing helpers: `Form()`, urlencoded, plain text
- ✅ Query string parsing, urldecode
- ✅ Cookie parsing + serialization
- ✅ Server: listen, accept, single-request-per-connection
- ✅ Client: GET, POST, fluent builder
- ✅ **CRLF injection guard** (v0.4.2): `HttpResponse.Header(name, value)`
  silently drops any value containing `\r` or `\n` (HTTP-response-
  splitting prevention). Power users can bypass with
  `HeaderUnsafe(name, value)` for trusted internal values.
- ✅ **HttpServerConfig** (v0.4.3): per-server tunables for the
  HTTP/1.1 server. `Http1.ServeWith(port, config, handler)` applies
  the configured `SO_RCVTIMEO` / `SO_SNDTIMEO` to every accepted
  connection (Slowloris guard). Builder + getter pattern (C-struct
  backed, like `TlsConfig`).
- ✅ **All four ServeWith variants** (v0.4.4):
  `Http2.ServeWith(port, config, handler)`,
  `Https.ServeWith(port, cert, key, config, handler)`,
  `Ws.ServeWith(port, config, handler)`,
  `Wss.ServeWith(port, cert, key, config, handler)`. Same socket-
  timeout wiring per accepted connection. **Caveat for Ws/Wss**:
  `SO_RCVTIMEO` persists for the connection lifetime — fine for the
  upgrade handshake, wrong for long-lived frame loops. Handlers
  that intend long idle waits should clear/raise the timeout
  themselves (or wait for v0.4.5's post-upgrade clearing).
- ✅ **HttpServerConfig size limits wired** (v0.4.5): the H1 parser
  now reads `max_body_bytes` / `max_header_bytes` / `max_url_bytes`
  from the per-conn config (stashed by `Http1.ServeWith`). Zero in
  any field = fall back to the library default (current
  `AMALGAME_H1_MAX_BODY` etc.). Over-limit requests close the
  connection with a parse error.
- ✅ **HTTP/1.1 keep-alive** (v0.5.0): when
  `HttpServerConfig.idle_timeout_sec > 0`, `Http1.ServeWith` keeps
  the TCP connection open across requests (HTTP/1.1 default; respects
  `Connection: close` / `Connection: keep-alive` headers).
  `SO_RCVTIMEO` is swapped to the `idle_timeout_sec` value between
  requests so a stale client gets cleaned up after that interval.
  `Http1.Serve` (no config) keeps the legacy one-request-per-conn
  behavior — opt-in via `Http1.ServeWith` + non-zero `idle_timeout_sec`.
- ✅ **HTTP/1.1 pipelining** (issue #29): requests a client sends back
  to back on a keep-alive connection (several in one TCP segment) are
  all answered, in order, by every keep-alive serve loop (`ServeWith`,
  `ServeMtWith`, `ServePool`, `ServeAsync[With]`, HTTPS `ServeConn` /
  `ServePool`).
  The bytes read past the end of a request are kept for the next one;
  they never exceed the 64 KiB head buffer, and a pipelined head over
  that size (or over `max_header_bytes`) closes the connection like
  any oversized head.
- ✅ **WebSocket frame rules (RFC 6455)**: `WsConn.ReceiveText`
  reassembles fragmented messages (PING / PONG allowed between
  fragments) and fails the connection — a Close frame with the status
  code, then `IsClosed` is true — on an unmasked client frame, RSV bits
  set, a reserved opcode, a control frame over 125 bytes or fragmented,
  a continuation frame with no message in progress or a new data frame
  inside one, a Close frame of 1 byte or with an invalid code (all
  1002); a text message or Close reason that is not valid UTF-8
  (1007); a message over the cap (1009). The cap is 1 MiB per message
  after reassembly; `Ws.SetMaxMessageBytes(n)` changes it for the
  process. A valid Close is answered with the same status code.

## Fiber-driven HTTP/1.1 server — `Http1.ServeAsync` (v0.9.1)

One OS thread, thousands of concurrent slow connections. Each
accepted connection runs in an [`amalgame-async`](https://github.com/amalgame-lang/amalgame-async)
fiber; `recv` / `send` park the fiber on `EAGAIN` via epoll instead
of blocking the OS thread. The handler signature is identical to
`Http1.Serve` — drop-in replacement for the I/O-bound case.

```amalgame
import Amalgame.Net.Http

let handler = (conn: H1Conn) => {
    if (conn.Path == "/slow") {
        // Pretend this is a downstream HTTP / DB / file
        // operation. With ServeAsync this fiber parks and the
        // scheduler advances another concurrent connection;
        // with Serve / ServeMt the OS thread blocks.
        Async.FiberSleep(2000)
    }
    conn.Respond(200, "text/plain", "hello")
    return 0
}
Http1.ServeAsync(8080, handler)
```

| | `Http1.Serve` | `Http1.ServeMt` | `Http1.ServeAsync` |
|---|---|---|---|
| Concurrency | serial | 1 thread / conn | 1 thread, N fibers |
| Memory per conn | n/a | ~8 MB pthread stack | ~64 KB fiber stack |
| Best for | dev / smoke | CPU-bound handlers | **I/O-bound handlers** |
| Platform | all | all | **Linux only (epoll)** |

### Benchmark — 100 ms I/O-bound handler

asyncio HTTP client opening N concurrent connections against a
server whose handler sleeps 100 ms (simulating downstream DB /
HTTP / file I/O). Linux x86_64, 2 cores, 4 GB RAM, gcc -O2, default
listen backlog. RSS sampled every 10 ms during the burst; peak
captured.

| N    | ServeMt           | ServeAsync       |
|------|-------------------|------------------|
| 100  | 1152 ms · 100/100 · 2.5 MB | **123 ms** · 100/100 · 9.8 MB |
| 500  | 2071 ms · 500/500 · 3.7 MB | **1374 ms** · 500/500 · 37 MB |
| 1000 | 2932 ms · 1000/1000 · 6.2 MB | **1628 ms** · 1000/1000 · 71 MB |
| 2000 | 31220 ms · **1665/2000** ⚠ | **1453 ms** · **2000/2000** ✅ |

Takeaways:
- **Throughput:** ServeAsync is 1.5× to 9× faster across the range, single-threaded.
- **Reliability under load:** At N=2000 ServeMt drops 16% of requests and the survivors take 31 s; ServeAsync handles 100% in 1.45 s.
- **Memory shape:** ServeMt's pthread stacks are 8 MB but lazy-mapped — RSS stays small as long as handlers don't touch much stack. ServeAsync's GC-allocated 64 KB stacks are eagerly resident, so RSS scales with concurrency (~70 KB / connection) but is bounded and predictable.
- **Crossover** where ServeMt collapses: somewhere between 1000 and 2000 concurrent connections on this hardware. Limit is pthread setup + kernel scheduler contention, not memory.

Bench script available at `bench/` for reproduction.

`kqueue` (BSD + macOS) backend is planned for `amalgame-async`
v0.2.1, then `Http1.ServeAsync` will work cross-platform.
Windows IOCP after `amalgame-async` v0.3.

**Not yet in v0.9.4:**
- Async H2 / Https / Ws / Wss variants (gated on amalgame-tls
  fiber-aware I/O)

### v0.9.5 — graceful shutdown cancels in-flight fibers

`Http1.ServeAsync` (and `ServeAsyncWith`) now tracks every accepted
connection's fiber in a doubly-linked list rooted on the accept-loop
context. When `amalgame_net_http_stopping` flips (SIGTERM / SIGINT
/ `Http1.RequestShutdown`), the accept loop walks that list and
calls `Async.FiberCancel` on each fiber so handlers parked on
`recv` / `send` / `FiberSleep` wake immediately rather than waiting
out the configured timeouts.

```
shutdown_to_serve_return=0ms     // v0.9.5
                       =4800ms   // v0.9.4 (waits for FiberSleep 5000)
```

A live regression test in `tests/run_tests.sh` (`Http1.ServeAsync
graceful shutdown`) spawns a server, fires one /slow request whose
handler calls `Async.FiberSleep(5000)`, then calls
`Http1.RequestShutdown` 200 ms later. With v0.9.5 + amalgame-async
v0.2.2 the server returns in **0-1 ms** (5/5 runs). Without
cancellation, it would block for the full 5 s.

Requires `amalgame-async >= 0.2.2`.

### v0.9.4 — per-phase async timeouts

`header_timeout_sec` and `body_timeout_sec` are now threaded into
the fiber-driven recv loops. Slow-client mitigation works the
same way as on sync `ServeWith`:

```amalgame
let cfg = HttpServerConfig.Default()
    .WithHeaderTimeoutSec(5)   // 5s to finish request line + headers
    .WithBodyTimeoutSec(30)    // 30s to finish the body once Content-Length is known
    .WithIdleTimeoutSec(15)    // 15s idle between keep-alive requests
Http1.ServeAsyncWith(8080, cfg, handler)
```

When the WaitFd timeout fires, `recv` returns `-1` with
`errno = ETIMEDOUT`, the parser returns `-1`, and the per-conn
fiber closes the socket. No SO_RCVTIMEO is applied (that would
conflict with the fiber's own WaitFd). 0 = library default
(currently 30 s).

### ServeAsyncWith (v0.9.3) — fiber I/O + HttpServerConfig

```amalgame
let cfg = HttpServerConfig.Default()
    .WithMaxBodyBytes(2 * 1024 * 1024)   // 2 MB
    .WithIdleTimeoutSec(15)              // HTTP/1.1 keep-alive on
    .WithListenBacklog(256)

Http1.ServeAsyncWith(8080, cfg, handler)
```

Drop-in replacement for `Http1.ServeAsync` with a per-conn config. Keep-alive policy mirrors the sync `ServeWith`: enabled iff `idle_timeout_sec > 0`, off otherwise (close per-request). The async path manages its own EAGAIN-driven WaitFd timeouts, so `SO_RCVTIMEO` / `SO_SNDTIMEO` are **not** applied — sub-30 s slow-client mitigation lands in v0.9.4 as proper per-phase WaitFd timeouts.

### Keep-alive (v0.9.2)

Each `ServeAsync` fiber now loops: `parse_request → handler →
ResetForReuse → parse next` while the request's `Connection`
header allows it (RFC 7230 defaults: HTTP/1.1 keep-alive unless
`Connection: close`, HTTP/1.0 close unless `Connection: keep-alive`).
The next parse re-uses the existing fiber + socket, so a 100-request
benchmark with `--http1.1` keep-alive amortises the TCP setup +
fiber spawn across all 100 requests.

## Low-level async I/O — drive H1 manually (v0.9.0)

`H1Server_RawFd(srv)` and `H1Conn_RawFd(conn)` expose the
underlying socket fds so user code can park fibers on them
with [`amalgame-async`](https://github.com/amalgame-lang/amalgame-async)
≥ v0.2.0 (Linux epoll backend). This lets a single OS thread
handle thousands of concurrent connections without
thread-per-connection overhead — the sweet spot for I/O-bound
handlers (downstream HTTP, DB queries, file writes).

```amalgame
import Amalgame.Net.Http
import Amalgame.Async

let srv = Http1.H1Server_Listen(8080, 0)
let listenFd: int = Http1.H1Server_RawFd(srv)
Async.MakeNonBlocking(listenFd)

let acceptLoop = (_x: int) => {
    while (true) {
        // park until a connection arrives
        let ok: bool = Async.WaitFdReadable(listenFd, -1)
        if (!ok) { break }
        let conn = Http1.H1Server_Accept(srv)
        if (conn == null) { continue }
        let connFd: int = Http1.H1Conn_RawFd(conn)
        Async.MakeNonBlocking(connFd)
        // spawn a fiber to handle this connection
        Async.FiberSpawn((fd: int) => {
            // ... non-blocking recv + WaitFdReadable loop here,
            // then parse, dispatch handler, write response
            return 0
        }, connFd)
    }
    return 0
}
Async.FiberSpawn(acceptLoop, 0)
Async.SchedulerRun()
```

**A first-class `Http1.ServeAsync(port, handler)`** that does
this dance internally — accept loop + non-blocking parse +
async-aware respond, all running inside the scheduler — is
planned for v0.9.1. v0.9.0 ships the **enablers only** so user
code can experiment with the API surface before we lock in the
high-level entry point.

## What's NOT in v0.1 (deferred to v0.1.x)

- HTTP/2 via nghttp2 (the runtime header stub is in place for the binding)
- ~~HTTPS in `HttpClient.Execute`~~ (done in v0.11.0 ; server name checked since v0.29.9)
- Keep-alive (each connection currently handles one request)
- Streaming body / chunked transfer encoding
- Multipart form parsing
- Pre-built worker pool (currently single-threaded accept loop)

These are all planned for v0.1.x releases ahead of `amalgame-web v0.1`.

## Test

```bash
./tests/run_tests.sh /path/to/amc
```

Fuzzing (gcc, ASan + UBSan; CI runs 90 s per target): the HTTP/1.1
request parser, the WebSocket handshake + frame parser and `HttpParser`.

```bash
./tests/fuzz/fuzz.sh /path/to/amc 90      # seconds per target; 0 = replay only
```

## License

Apache-2.0. See [LICENSE](./LICENSE).
