#!/usr/bin/env bash
# ws_upgrade_h1_test.sh <server binary> <port> <async|threads>
# WsSessions.UpgradeH1 (v0.38.0): HTTP routes and a WebSocket endpoint on
# the same port, the same connection loop (tests/ws_upgrade_h1_server.am).
set -u
BIN="$1"; PORT="$2"; MODE="$3"
"$BIN" "$PORT" "$MODE" > "${BIN}.$MODE.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null' EXIT
python3 - "$PORT" "$MODE" <<'PY'
import base64, os, socket, struct, sys, time
port, mode = int(sys.argv[1]), sys.argv[2]
fails = 0
def check(c, label):
    global fails
    print(("[PASS] " if c else "[FAIL] ") + mode + ": " + label)
    if not c: fails += 1

def conn():
    for _ in range(50):
        try: return socket.create_connection(("127.0.0.1", port), timeout=5)
        except OSError: time.sleep(0.1)
    raise SystemExit("server did not start")

def read_head(s):
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        b = s.recv(1)
        if not b: break
        head += b
    return head.decode(errors="replace")

def http_get(s, path):
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    head = read_head(s)
    n = 0
    for line in head.split("\r\n"):
        if line.lower().startswith("content-length:"): n = int(line.split(":")[1])
    body = b""
    while len(body) < n: body += s.recv(n - len(body))
    return head, body.decode()

def frame(text, op=1):
    p = text.encode(); m = os.urandom(4)
    h = bytes([0x80 | op])
    h += bytes([0x80 | len(p)]) if len(p) < 126 else bytes([0x80 | 126]) + struct.pack(">H", len(p))
    return h + m + bytes(b ^ m[i % 4] for i, b in enumerate(p))

def recv(s):
    h = s.recv(2)
    if len(h) < 2: return None, b""
    n = h[1] & 0x7F
    if n == 126: n = struct.unpack(">H", s.recv(2))[0]
    d = b""
    while len(d) < n: d += s.recv(n - len(d))
    return h[0] & 0x0F, d

def upgrade_req(path, token="ok", protos="chat.v1, chat.v2"):
    key = base64.b64encode(os.urandom(16)).decode()
    r = f"GET {path} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" \
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    if protos: r += f"Sec-WebSocket-Protocol: {protos}\r\n"
    if token: r += f"X-Token: {token}\r\n"
    return (r + "\r\n").encode()

s = conn()
if mode == "async":
    # Http1.ServeAsync keeps connections alive: upgrade after two requests.
    h1, b1 = http_get(s, "/a"); h2, b2 = http_get(s, "/b")
    check(b1 == "hello /a" and b2 == "hello /b", "HTTP keep-alive on the same port")
else:
    # Http1.ServeMt closes after each response: HTTP, then a new connection.
    h1, b1 = http_get(s, "/a")
    check(b1 == "hello /a", "HTTP on the same port")
    s.close(); s = conn()
s.sendall(upgrade_req("/ws?room=1"))
head = read_head(s)
check(head.startswith("HTTP/1.1 101") and "Sec-WebSocket-Protocol: chat.v2" in head
      and "X-Seen: /ws?room=1" in head and "Set-Cookie: sid=abc" in head,
      "upgrade on the HTTP port: 101, subprotocol, acceptor + extra headers")
s.sendall(frame("hi"))
check(recv(s) == (1, b"echo:hi|chat.v2|1"), "session echo, one open session")

# While that session is open and idle: HTTP on another connection.
o = conn()
t0 = time.time(); _, b = http_get(o, "/c"); dt = time.time() - t0
check(b == "hello /c" and dt < 1.0, "HTTP served while a session is open (%.0f ms)" % (dt * 1000))
o.close()

# First frame in the same packet as the request.
w = conn()
w.sendall(upgrade_req("/ws") + frame("early"))
head = read_head(w)
check(head.startswith("HTTP/1.1 101") and recv(w) == (1, b"echo:early|chat.v2|2"),
      "a frame sent with the request is kept (two open sessions)")
w.close()

r = conn(); r.sendall(upgrade_req("/ws", token=None)); head = read_head(r)
check(head.startswith("HTTP/1.1 401"), "acceptor refusal -> 401")
r.close()
r = conn(); http = http_get(r, "/ws")[0]
check(http.startswith("HTTP/1.1 400"), "plain GET on the endpoint -> 400")
r.close()

s.sendall(frame("stop"))
op, d = recv(s)
check(op == 8 and d[:2] == struct.pack(">H", 1000), "Close 1000 from the session")
s.close()
sys.exit(1 if fails else 0)
PY
rc=$?
for _ in $(seq 1 50); do kill -0 $PID 2>/dev/null || break; sleep 0.1; done
if kill -0 $PID 2>/dev/null; then echo "[FAIL] $MODE: server still running after stop"; rc=1; fi
exit $rc
