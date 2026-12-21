"""Reproduce + verify the WebSocket relay fix through the real MitMagick proxy.
No internet. Covers ws:// (plain) and wss:// (over the intercepted TLS tunnel),
the handshake-pipelined-frame drain, bidirectional frames, History recording
(on_ws → WS→/WS←), and the live intercept gate (ws_intercept_enabled + resolve_ws).

Run: xvfb-run -a /usr/bin/python3 verify_ws.py
"""
import os, sys, ssl, socket, threading, time, base64, hashlib, tempfile, subprocess
sys.path.insert(0, '/home/augusto/sec/mitmagick/mitmagick/tests'); import _display  # noqa
sys.path.insert(0, '/home/augusto/sec/mitmagick/mitmagick')
import mitmagick as m

PASS, FAIL = [], []
def check(name, cond, detail=''):
    (PASS if cond else FAIL).append(name)
    print(('PASS ' if cond else 'FAIL ') + name + (('  — ' + detail) if detail else ''))

GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
def accept_key(key):
    return base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()

def read_http_head(sock):
    buf = b''
    while b'\r\n\r\n' not in buf:
        d = sock.recv(1)
        if not d:
            break
        buf += d
    return buf

# ── A minimal WS echo server (text frames). Optionally TLS. Records nothing;
#    it just upgrades and echoes each client frame back as a server (unmasked)
#    text frame. ──
def ws_echo_server(tls_ctx=None):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', 0)); srv.listen(8); port = srv.getsockname()[1]
    def serve():
        while True:
            try: c, _ = srv.accept()
            except OSError: return
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    def handle(c):
        if tls_ctx:
            try: c = tls_ctx.wrap_socket(c, server_side=True)
            except Exception: return
        head = read_http_head(c)
        key = ''
        for ln in head.split(b'\r\n'):
            if ln.lower().startswith(b'sec-websocket-key:'):
                key = ln.split(b':', 1)[1].strip().decode()
        resp = ('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                'Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n' % accept_key(key))
        c.sendall(resp.encode())
        buf = b''
        while True:
            try: d = c.recv(65536)
            except Exception: break
            if not d: break
            buf += d
            while True:
                fr, used = m.ws_decode_frame(buf)
                if fr is None: break
                buf = buf[used:]
                if fr['opcode'] == 0x8:   # close
                    try: c.close()
                    except Exception: pass
                    return
                if fr['opcode'] == 0x1:   # echo text back, unmasked (server→client)
                    try: c.sendall(m.ws_encode_frame(b'echo:' + fr['payload'], opcode=0x1, mask=False))
                    except Exception: return
    threading.Thread(target=serve, daemon=True).start()
    return port, srv

def make_cert():
    d = tempfile.mkdtemp(); cert = os.path.join(d, 'c.pem'); key = os.path.join(d, 'k.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=127.0.0.1'],
                   check=True, capture_output=True)
    return cert, key

# ── Start the MitMagick proxy controller, capturing on_ws records. ──
ws_log = []
log_lock = threading.Lock()
def on_ws(meta):
    with log_lock: ws_log.append(meta)
proxy = m.InterceptProxy(port=0, on_ws=on_ws, ui_call=lambda fn: fn())
assert proxy.start_any(), 'proxy failed to start'
pport = proxy.port
print('proxy on', pport)

# ── Client helpers: drive a WS handshake + frames through the proxy. ──
def ws_client_plain(target_host, target_port, path, msg, pipeline=False):
    """ws:// through the proxy using absolute-form GET (HTTP proxy upgrade)."""
    s = socket.create_connection(('127.0.0.1', pport), timeout=10)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (f'GET http://{target_host}:{target_port}{path} HTTP/1.1\r\n'
           f'Host: {target_host}:{target_port}\r\nUpgrade: websocket\r\n'
           f'Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n'
           f'Sec-WebSocket-Version: 13\r\n\r\n')
    frame = m.ws_encode_frame(msg, opcode=0x1, mask=True)
    if pipeline:
        s.sendall(req.encode() + frame)     # frame pipelined WITH the handshake
    else:
        s.sendall(req.encode())
    head = read_http_head(s)
    ok101 = b' 101 ' in head.split(b'\r\n', 1)[0]
    if not pipeline:
        s.sendall(frame)
    return _recv_echo(s, ok101)

def ws_client_tls(target_host, target_port, path, msg, pipeline=False):
    """wss:// through the proxy: CONNECT, TLS, then the WS handshake + frame."""
    s = socket.create_connection(('127.0.0.1', pport), timeout=10)
    s.sendall(f'CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n'.encode())
    head = read_http_head(s)
    if b' 200 ' not in head.split(b'\r\n', 1)[0]:
        return False, False, '(no CONNECT 200)'
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    ts = ctx.wrap_socket(s, server_hostname=target_host)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (f'GET {path} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n'
           f'Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n'
           f'Sec-WebSocket-Version: 13\r\n\r\n')
    frame = m.ws_encode_frame(msg, opcode=0x1, mask=True)
    if pipeline:
        ts.sendall(req.encode() + frame)
    else:
        ts.sendall(req.encode())
    head = read_http_head(ts)
    ok101 = b' 101 ' in head.split(b'\r\n', 1)[0]
    if not pipeline:
        ts.sendall(frame)
    return _recv_echo(ts, ok101)

def _recv_echo(sock, ok101):
    sock.settimeout(5)
    buf = b''; echo = None
    try:
        while echo is None:
            d = sock.recv(65536)
            if not d: break
            buf += d
            while True:
                fr, used = m.ws_decode_frame(buf)
                if fr is None: break
                buf = buf[used:]
                if fr['opcode'] == 0x1:
                    echo = fr['payload']; break
    except Exception:
        pass
    try: sock.close()
    except Exception: pass
    return ok101, (echo is not None), (echo or b'').decode('utf-8', 'replace')

# ── Test 1: ws:// plain, handshake then frame ──
wsport, wssrv = ws_echo_server()
ok101, got, echo = ws_client_plain('127.0.0.1', wsport, '/chat', 'hello-plain')
check('ws:// upgrade (101)', ok101)
check('ws:// echo round-trip', got and echo == 'echo:hello-plain', echo)

# ── Test 2: ws:// plain, frame PIPELINED with handshake (drain fix) ──
ok101, got, echo = ws_client_plain('127.0.0.1', wsport, '/chat', 'piped-plain', pipeline=True)
check('ws:// pipelined-frame upgrade (101)', ok101)
check('ws:// pipelined-frame not lost (drain)', got and echo == 'echo:piped-plain', echo)

# ── Test 3: wss:// over the intercepted TLS tunnel ──
cert, key = make_cert()
tctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tctx.load_cert_chain(cert, key)
wssport, wsssrv = ws_echo_server(tls_ctx=tctx)
ok101, got, echo = ws_client_tls('127.0.0.1', wssport, '/chat', 'hello-secure')
check('wss:// upgrade (101) through TLS tunnel', ok101)
check('wss:// echo round-trip (was broken: read ciphertext off raw socket)', got and echo == 'echo:hello-secure', echo)

# ── Test 4: wss:// pipelined frame ──
ok101, got, echo = ws_client_tls('127.0.0.1', wssport, '/chat', 'piped-secure', pipeline=True)
check('wss:// pipelined-frame round-trip', got and echo == 'echo:piped-secure', echo)

# ── Test 5: History recording — on_ws saw WS→ and WS← for both schemes ──
time.sleep(0.4)
with log_lock:
    dirs = [(r['direction'], r.get('text', '')) for r in ws_log]
sent = [d for d in dirs if d[0] == '→']
recv = [d for d in dirs if d[0] == '←']
check('History: client→server frames recorded (WS→)', len(sent) >= 3, f'{len(sent)} sent')
check('History: server→client frames recorded (WS←)', len(recv) >= 3, f'{len(recv)} recv')
check('History: frame text captured', any('hello-plain' in t for _, t in sent) and any('echo:hello-secure' in t for _, t in recv))

# ── Test 6: live intercept gate — toggle ON holds a frame; resolve forwards it ──
held = {'trap': None, 'saw_outbound': False}
def on_trap(trap):
    held['trap'] = trap
proxy.on_ws_trap = on_trap
proxy.set_intercept(True); proxy.set_ws_intercept(True)
check('contract: ws_intercept_enabled set', proxy.ws_intercept_enabled is True)

# ON holds EVERY text/binary frame in BOTH directions, so resolve each surfaced
# trap: uppercase+forward the client→server (→) one, forward the echo (←) as-is.
def delayed_resolve():
    deadline = time.time() + 4
    seen = set()
    while time.time() < deadline:
        t = held['trap']
        if t is not None and id(t) not in seen:
            seen.add(id(t))
            if t.direction == '→':
                held['saw_outbound'] = True
                proxy.resolve_ws('forward', t.payload.decode().upper().encode())
            else:
                proxy.resolve_ws('forward')
        time.sleep(0.02)
threading.Thread(target=delayed_resolve, daemon=True).start()
ok101, got, echo = ws_client_plain('127.0.0.1', wsport, '/chat', 'intercept-me')
check('intercept: frame was held and surfaced (on_ws_trap)', held['saw_outbound'])
check('intercept: edited payload forwarded (upper)', got and echo == 'echo:INTERCEPT-ME', echo)
proxy.set_ws_intercept(False); proxy.set_intercept(False)
check('intercept: toggle OFF clears flag', proxy.ws_intercept_enabled is False)
time.sleep(4.3)   # let Test 6's resolver thread (4s deadline) fully exit

# ── Test 7: drop ──
held['trap'] = None
proxy.on_ws_trap = on_trap
proxy.set_intercept(True); proxy.set_ws_intercept(True)
def drop_resolve():
    for _ in range(100):
        if held['trap'] is not None: break
        time.sleep(0.02)
    if held['trap'] is not None:
        proxy.resolve_ws('drop')
threading.Thread(target=drop_resolve, daemon=True).start()
ok101, got, echo = ws_client_plain('127.0.0.1', wsport, '/chat', 'drop-me')
check('intercept: drop suppresses the frame (no echo)', ok101 and not got, f'got={got} echo={echo}')
proxy.set_ws_intercept(False); proxy.set_intercept(False)
time.sleep(0.3)

# ── Test 8: PER-STREAM forward_all — A's forward_all must not release B ──
# A stateful WS client: keep the socket open, with a background reader collecting
# received text frames, so two connections can be open at once.
class WSConn:
    def __init__(self, host, port, path):
        self.recv_texts = []
        self._buf = b''
        s = socket.create_connection(('127.0.0.1', pport), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f'GET http://{host}:{port}{path} HTTP/1.1\r\nHost: {host}:{port}\r\n'
               f'Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n'
               f'Sec-WebSocket-Version: 13\r\n\r\n')
        s.sendall(req.encode())
        head = read_http_head(s)
        self.ok101 = b' 101 ' in head.split(b'\r\n', 1)[0]
        self.sock = s
        s.settimeout(0.2)
        self._run = True
        self._t = threading.Thread(target=self._reader, daemon=True); self._t.start()
    def _reader(self):
        while self._run:
            try:
                d = self.sock.recv(65536)
            except socket.timeout:
                continue
            except Exception:
                break
            if not d:
                break
            self._buf += d
            while True:
                fr, used = m.ws_decode_frame(self._buf)
                if fr is None: break
                self._buf = self._buf[used:]
                if fr['opcode'] == 0x1:
                    self.recv_texts.append(fr['payload'].decode('utf-8', 'replace'))
    def send(self, text):
        self.sock.sendall(m.ws_encode_frame(text, opcode=0x1, mask=True))
    def wait_new(self, prev_len, timeout=2.0):
        """Wait for a NEW received text frame beyond prev_len; return it or None."""
        end = time.time() + timeout
        while time.time() < end:
            if len(self.recv_texts) > prev_len:
                return self.recv_texts[prev_len]
            time.sleep(0.02)
        return None
    def close(self):
        self._run = False
        try: self.sock.close()
        except Exception: pass

# Track held traps by connection so we can resolve A but leave B held.
traps = []
def on_trap_collect(trap):
    if trap is not None:
        traps.append(trap)
proxy.on_ws_trap = on_trap_collect
proxy.set_intercept(True); proxy.set_ws_intercept(True)

A = WSConn('127.0.0.1', wsport, '/chat')
A.send('A-first')
# A-first is held → resolve forward_all on A (suppresses A's stream only).
t0 = time.time(); a_trap = None
while time.time() - t0 < 2 and a_trap is None:
    a_trap = traps[0] if traps else None
    time.sleep(0.02)
check('per-stream: A frame was held', a_trap is not None)
proxy.resolve_ws('forward_all')          # current shown trap is A's
echo_a = A.wait_new(0, 2.0)
check('per-stream: A echo flows after forward_all', echo_a == 'echo:A-first', str(echo_a))
# A's subsequent frames should pass through WITHOUT being held.
before = len(traps); pa = len(A.recv_texts)
A.send('A-second')
echo_a2 = A.wait_new(pa, 2.0)
check('per-stream: A-second not held (passes through)',
      echo_a2 == 'echo:A-second' and len(traps) == before, f'echo={echo_a2} newtraps={len(traps)-before}')

# Now connection B — must STILL be intercepted (held), proving per-stream scope.
B = WSConn('127.0.0.1', wsport, '/chat')
B.send('B-first')
time.sleep(1.0)
b_held = len(traps) > before and any(t.direction == '→' and t.payload == b'B-first' for t in traps[before:])
echo_b_early = B.wait_new(0, 0.3)
check('per-stream: B still held (A forward_all did not release B)',
      b_held and echo_b_early is None, f'held={b_held} early_echo={echo_b_early}')
# Resolve B (forward_all so its → and the server's ← echo both flow) and confirm.
proxy.resolve_ws('forward_all')
echo_b = B.wait_new(0, 2.0)
check('per-stream: B flows once resolved', echo_b == 'echo:B-first', str(echo_b))

# OFF clears the suppressed set (a fresh ON would hold A again).
proxy.set_ws_intercept(False); proxy.set_intercept(False)
check('per-stream: suppressed set cleared on OFF', len(proxy._ws_suppressed_conns) == 0)
check('accessor: ws_held_count() public + zero at rest', proxy.ws_held_count() == 0)
A.close(); B.close()
time.sleep(0.3)

# ── Test 9: on_ws_count_change fires on queue-behind and release, WITHOUT
#    re-rendering the shown frame (no extra on_ws_trap for the held frame). ──
count_events = []
trap_events = []
def on_count(n): count_events.append(n)
def on_trap_count(trap):
    if trap is not None:
        trap_events.append(trap)
proxy.on_ws_count_change = on_count
proxy.on_ws_trap = on_trap_count
proxy.set_intercept(True); proxy.set_ws_intercept(True)

C = WSConn('127.0.0.1', wsport, '/chat')   # frame will be SHOWN
D = WSConn('127.0.0.1', wsport, '/chat')   # frame will QUEUE behind C
C.send('cc-C')
# wait for C's frame to be shown
t0 = time.time()
while time.time() - t0 < 2 and len(trap_events) < 1:
    time.sleep(0.02)
shown_after_C = len(trap_events)
counts_before_D = list(count_events)
D.send('cc-D')
# wait for the queued-behind count signal
t0 = time.time()
while time.time() - t0 < 2 and not (len(count_events) > len(counts_before_D)):
    time.sleep(0.02)
check('count: queue-behind fires on_ws_count_change with depth 2',
      count_events and count_events[-1] == 2, str(count_events))
check('count: shown frame NOT re-rendered (no extra on_ws_trap)',
      len(trap_events) == shown_after_C == 1, f'trap_events={len(trap_events)} shown_after_C={shown_after_C}')
# Drop the shown one (no echo to race); the queued frame becomes shown, depth→1.
proxy.resolve_ws('drop')
t0 = time.time()
while time.time() - t0 < 2 and 1 not in count_events[len(counts_before_D):]:
    time.sleep(0.02)
check('count: release fires on_ws_count_change with depth 1',
      1 in count_events, str(count_events))
check('count: next queued frame is shown on release (on_ws_trap advances)',
      len(trap_events) == 2)
# Bulk release via OFF fires a 0.
proxy.set_ws_intercept(False); proxy.set_intercept(False)
t0 = time.time()
while time.time() - t0 < 2 and 0 not in count_events:
    time.sleep(0.02)
check('count: OFF bulk-release fires depth 0', 0 in count_events, str(count_events))
C.close(); D.close()

proxy.stop()
print(f'\n{len(PASS)} passed, {len(FAIL)} failed' + (('  FAILED: ' + ', '.join(FAIL)) if FAIL else ''))
sys.exit(1 if FAIL else 0)
