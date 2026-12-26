#!/bin/bash
# WsSessions used from Amalgame (v0.35.0). Runs tests/ws_session_server
# (built by run_tests.sh) and drives it with a small Python client.
#   ws_session_am_test.sh <server-binary> <port>
set -u
BIN="$1"; PORT="$2"
"$BIN" "$PORT" > "${BIN}.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null' EXIT
python3 - "$PORT" <<'PY'
import base64, os, socket, struct, sys, time
port = int(sys.argv[1])
fails = 0
def check(c, label):
    global fails
    print(("[PASS] " if c else "[FAIL] ") + label)
    if not c: fails += 1

def connect(path, protos, user=None, pw=None):
    for _ in range(50):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5); break
        except OSError:
            time.sleep(0.1)
    key = base64.b64encode(os.urandom(16)).decode()
    req = f"GET {path} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" \
          f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    if protos: req += f"Sec-WebSocket-Protocol: {protos}\r\n"
    if user is not None:
        req += "Authorization: Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode() + "\r\n"
    s.sendall((req + "\r\n").encode())
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        b = s.recv(1)
        if not b: break
        head += b
    return s, head.decode(errors="replace")

def send(s, text, op=1):
    p = text.encode(); m = os.urandom(4)
    h = bytes([0x80 | op])
    h += bytes([0x80 | len(p)]) if len(p) < 126 else bytes([0x80 | 126]) + struct.pack(">H", len(p))
    s.sendall(h + m + bytes(b ^ m[i % 4] for i, b in enumerate(p)))

def recv(s):
    h = s.recv(2)
    n = h[1] & 0x7F
    if n == 126: n = struct.unpack(">H", s.recv(2))[0]
    d = b""
    while len(d) < n: d += s.recv(n - len(d))
    return h[0] & 0x0F, d

s, head = connect("/ocpp/CP7", "ocpp1.6, ocpp2.0.1", "CP7", "s3cret")
check(head.startswith("HTTP/1.1 101") and "Sec-WebSocket-Protocol: ocpp2.0.1" in head, "101 + ocpp2.0.1 chosen")
send(s, "hello")
check(recv(s) == (1, b"CP7|ocpp2.0.1|hello"), "handler echo with station id + subprotocol")
check(recv(s) == (1, b"timeout"), "ReceiveText(300) timed out")
send(s, "find")
check(recv(s) == (1, b"found 1"), "WsSessions.Find(id) + ActiveCount")
s.close()
s, head = connect("/ocpp/CP7", "ocpp1.6", "CP7", "nope")
check(head.startswith("HTTP/1.1 401") and "WWW-Authenticate" in head, "bad password -> 401")
s.close()
s, head = connect("/x/CP7", "ocpp1.6", "CP7", "s3cret")
check(head.startswith("HTTP/1.1 404"), "unknown path -> 404")
s.close()
s, head = connect("/ocpp/CP7", "mqtt", "CP7", "s3cret")
check(head.startswith("HTTP/1.1 400"), "no common subprotocol -> 400")
s.close()
s, head = connect("/ocpp/CP8", "ocpp2.1", "CP8", "s3cret")
send(s, "stop")
op, d = recv(s)
check(op == 8 and d[:2] == b"\x03\xe8" and d[2:] == b"bye", "Close(1000, bye)")
s.close()
print("PASS" if fails == 0 else f"FAIL ({fails})")
sys.exit(1 if fails else 0)
PY
RC=$?
for i in $(seq 1 50); do kill -0 $PID 2>/dev/null || break; sleep 0.1; done
if kill -0 $PID 2>/dev/null; then echo "[FAIL] server still running after stop"; exit 1; fi
grep -q "server stopped rc=0" "${BIN}.log" && echo "[PASS] RequestShutdown stops ServeAsync" || { echo "[FAIL] no clean stop"; cat "${BIN}.log"; exit 1; }
exit $RC
