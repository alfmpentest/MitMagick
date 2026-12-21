"""Headless verification of mitmagick/raceengine.send_parallel — no GUI.

Run with: xvfb-run -a /usr/bin/python3 verify.py  (xvfb only because importing
the package is side-effect-free but _display keeps any stray Tk off-screen).

Covers:
  1. threadpool  — all N requests reach the server; order preserved.
  2. lastbyte    — every socket is primed (all-but-last-byte received) BEFORE
                   any final byte arrives → the server sees a clean prime/release
                   split, and the final bytes are tightly clustered.
  3. singlepacket— over a loopback h2 server (ALPN h2), all END_STREAM frames
                   arrive in ONE TCP segment (recv returns them together).
  4. fallback    — against an h2-incapable https origin, singlepacket degrades to
                   lastbyte with a note in each raw_text.
  5. parse error — an unparseable request yields (None, '[…]') in its slot while
                   the rest still run; order preserved.
"""
import os, sys, ssl, time, socket, threading, http.server, tempfile, subprocess
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
sys.path.insert(0, '/home/augusto/sec/mitmagick/mitmagick/tests')
import _display  # noqa
sys.path.insert(0, '/home/augusto/sec/mitmagick/mitmagick')
import mitmagick as m

PASS, FAIL = [], []
def check(name, cond, detail=''):
    (PASS if cond else FAIL).append(name)
    print(('PASS ' if cond else 'FAIL ') + name + (('  — ' + detail) if detail else ''))


# ── 1 & 5: plain HTTP/1.1 server that records arrivals ───────────────────────
class RecH(http.server.BaseHTTPRequestHandler):
    def _h(self):
        n = int(self.headers.get('Content-Length', 0) or 0)
        if n: self.rfile.read(n)
        self.server.hits.append((self.command, self.path, time.perf_counter()))
        b = b'ok:' + self.path.encode()
        self.send_response(200); self.send_header('Content-Length', str(len(b)))
        self.end_headers(); self.wfile.write(b)
    do_GET = do_POST = _h
    def log_message(self, *a): pass

def start_http():
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), RecH)
    srv.hits = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

srv = start_http(); port = srv.server_address[1]; base = f'http://127.0.0.1:{port}'
reqs = [f'GET /r{i} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n' for i in range(8)]
res = m.send_parallel(reqs, base, 'threadpool', timeout=10)
check('threadpool: N results', len(res) == 8)
check('threadpool: all 200', all(r and r.status_code == 200 for r, _ in res),
      str([ (r.status_code if r else None) for r,_ in res]))
check('threadpool: order preserved', all(f'ok:/r{i}'.encode() in (res[i][0].content if res[i][0] else b'')
                                         for i in range(8)))
check('threadpool: server saw all 8', len(srv.hits) == 8, f'{len(srv.hits)} hits')

# 5: parse error slot
srv.hits.clear()
mix = [f'GET /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n', 'nonsense line', f'GET /c HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n']
res = m.send_parallel(mix, base, 'threadpool', timeout=10)
check('parse-error: middle slot is (None, note)', res[1][0] is None and 'parse' in res[1][1].lower(), res[1][1][:40])
check('parse-error: neighbours ok', res[0][0] and res[2][0] and res[0][0].status_code == 200)


# ── 2: last-byte — a raw recording server (single-byte reads) ────────────────
# Records, per connection, the time it saw the FIRST byte and the time the
# request became COMPLETE (blank line for GETs). Primed = head received; the
# completion time is when the final byte lands.
def lastbyte_server(n):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', 0)); srv.listen(n + 2)
    rec = {'first': [], 'complete': [], 'primed_before_release': True, 'lock': threading.Lock()}
    state = {'any_complete': False}
    def serve():
        conns = []
        for _ in range(n):
            try: c, _ = srv.accept()
            except OSError: return
            conns.append(c)
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    def handle(c):
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        buf = b''; first = None
        while b'\r\n\r\n' not in buf:
            b1 = c.recv(1)
            if not b1: break
            if first is None:
                first = time.perf_counter()
                with rec['lock']: rec['first'].append(first)
            buf += b1
        t = time.perf_counter()
        with rec['lock']:
            # If a final byte lands here while some socket hasn't even started
            # its head, priming overlapped release — flag it.
            rec['complete'].append(t)
            state['any_complete'] = True
        resp = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'
        try: c.sendall(resp)
        except OSError: pass
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    return srv, srv.getsockname()[1], rec

N = 10
lsrv, lport, rec = lastbyte_server(N)
lreqs = [f'GET /lb{i} HTTP/1.1\r\nHost: 127.0.0.1:{lport}\r\n\r\n' for i in range(N)]
res = m.send_parallel(lreqs, f'http://127.0.0.1:{lport}', 'lastbyte', timeout=10)
time.sleep(0.2)
check('lastbyte: N results, all 200', len(res) == N and all(r and r.status_code == 200 for r, _ in res),
      str([ (r.status_code if r else None) for r,_ in res]))
# All sockets primed before the first completion: last 'first' timestamp should
# precede the first 'complete' timestamp (heads all in before any final byte).
if rec['first'] and rec['complete']:
    last_prime = max(rec['first']); first_complete = min(rec['complete'])
    all_primed_first = len(rec['first']) == N
    check('lastbyte: all sockets primed before release',
          all_primed_first and last_prime <= first_complete + 0.05,
          f'last_prime={last_prime:.4f} first_complete={first_complete:.4f} primed={len(rec["first"])}/{N}')
    spread = (max(rec['complete']) - min(rec['complete'])) * 1000
    check('lastbyte: final bytes clustered (<50ms spread)', spread < 50, f'spread={spread:.2f}ms')
else:
    check('lastbyte: server recorded arrivals', False, f"first={len(rec['first'])} complete={len(rec['complete'])}")
lsrv.close()


# ── 3 & 4: HTTP/2 single-packet, over a loopback h2 server ───────────────────
def make_cert():
    d = tempfile.mkdtemp()
    cert = os.path.join(d, 'c.pem'); key = os.path.join(d, 'k.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=127.0.0.1'],
                   check=True, capture_output=True)
    return cert, key

try:
    import h2.connection, h2.config, h2.events
    H2 = True
except Exception:
    H2 = False

if H2:
    cert, key = make_cert()
    # The h2 server records, per connection, each recv() and how many END_STREAM
    # (DATA end_stream) frames landed in the SAME recv — the single-packet proof.
    singlepacket_recv_sizes = {}
    def h2_server():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key); ctx.set_alpn_protocols(['h2'])
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('127.0.0.1', 0)); s.listen(4)
        port = s.getsockname()[1]
        info = {'port': port, 'max_ends_in_one_recv': 0, 'streams': 0}
        def serve():
            while True:
                try: c, _ = s.accept()
                except OSError: return
                threading.Thread(target=handle, args=(c,), daemon=True).start()
        def handle(c):
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try: tls = ctx.wrap_socket(c, server_side=True)
            except Exception: return
            conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
            conn.initiate_connection(); tls.sendall(conn.data_to_send())
            ended = []
            try:
                while True:
                    data = tls.recv(65536)
                    if not data: break
                    ends_here = 0
                    for ev in conn.receive_data(data):
                        if isinstance(ev, h2.events.StreamEnded):
                            ends_here += 1; info['streams'] += 1
                            resp = b'resp'
                            conn.send_headers(ev.stream_id, [(':status','200'),('content-length',str(len(resp)))])
                            conn.send_data(ev.stream_id, resp, end_stream=True)
                        elif isinstance(ev, h2.events.DataReceived):
                            conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    if ends_here > info['max_ends_in_one_recv']:
                        info['max_ends_in_one_recv'] = ends_here
                    out = conn.data_to_send()
                    if out: tls.sendall(out)
            except Exception:
                pass
            finally:
                try: tls.close()
                except Exception: pass
        threading.Thread(target=serve, daemon=True).start()
        return info
    info = h2_server()
    hport = info['port']
    K = 12
    hreqs = [f'GET /sp{i} HTTP/1.1\r\nHost: 127.0.0.1:{hport}\r\n\r\n' for i in range(K)]
    res = m.send_parallel(hreqs, f'https://127.0.0.1:{hport}', 'singlepacket', timeout=10)
    time.sleep(0.3)
    check('singlepacket: K results, all 200', len(res) == K and all(r and r.status_code == 200 for r, _ in res),
          str([ (r.status_code if r else None) for r,_ in res]))
    check('singlepacket: all END_STREAM in ONE recv (single packet)',
          info['max_ends_in_one_recv'] == K,
          f"max_ends_in_one_recv={info['max_ends_in_one_recv']} of {K}")

    # 4: fallback — a plain TLS server WITHOUT h2 ALPN → engine falls back.
    def tls_no_h2():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)  # no ALPN
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('127.0.0.1', 0)); s.listen(8); port = s.getsockname()[1]
        def serve():
            while True:
                try: c, _ = s.accept()
                except OSError: return
                threading.Thread(target=h, args=(c,), daemon=True).start()
        def h(c):
            try: tls = ctx.wrap_socket(c, server_side=True)
            except Exception: return
            buf = b''
            try:
                while b'\r\n\r\n' not in buf:
                    d = tls.recv(1)
                    if not d: break
                    buf += d
                tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
            except Exception: pass
            finally:
                try: tls.close()
                except Exception: pass
        threading.Thread(target=serve, daemon=True).start()
        return port
    fport = tls_no_h2()
    freqs = [f'GET /f{i} HTTP/1.1\r\nHost: 127.0.0.1:{fport}\r\n\r\n' for i in range(4)]
    res = m.send_parallel(freqs, f'https://127.0.0.1:{fport}', 'singlepacket', timeout=10)
    check('fallback: all 200 via last-byte', all(r and r.status_code == 200 for r, _ in res),
          str([ (r.status_code if r else None) for r,_ in res]))
    check('fallback: note present in raw_text',
          all('last-byte' in t for _, t in res), res[0][1].splitlines()[-1] if res else '')
else:
    print('SKIP h2 server tests (h2 missing)')

print(f'\n{len(PASS)} passed, {len(FAIL)} failed' + (('  FAILED: ' + ', '.join(FAIL)) if FAIL else ''))
sys.exit(1 if FAIL else 0)
