"""Verify the 3 WS-intercept bug fixes end-to-end through the real proxy.
No internet. Compliant servers (plain + wss). The wss client offers
permessage-deflate like a real browser; the server compresses ONLY if the
offer survived to it — proving MitMagick strips the extension (Bugs 1+2).
Plus the gating matrix (Bug 3) and forward/edit/drop/forward_all regressions.
Run: xvfb-run -a /usr/bin/python3 verify_wsfix.py
"""
import os, sys, ssl, socket, threading, time, base64, hashlib, tempfile, subprocess, zlib
sys.path.insert(0, '/home/augusto/sec/mitmagick/mitmagick/tests'); import _display  # noqa
sys.path.insert(0, '/home/augusto/sec/mitmagick/mitmagick')
import mitmagick as m

PASS, FAIL = [], []
def check(name, cond, detail=''):
    (PASS if cond else FAIL).append(name)
    print(('PASS ' if cond else 'FAIL ') + name + (('  — ' + detail) if detail else ''))

GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
def accept_key(key): return base64.b64encode(hashlib.sha1((key+GUID).encode()).digest()).decode()
def read_http_head(sock):
    buf=b''
    while b'\r\n\r\n' not in buf:
        d=sock.recv(1)
        if not d: break
        buf+=d
    return buf
def deflate(msg):
    co=zlib.compressobj(9,zlib.DEFLATED,-15); return (co.compress(msg)+co.flush(zlib.Z_SYNC_FLUSH))[:-4]
def enc_deflate(msg, mask):
    if isinstance(msg,str): msg=msg.encode()
    comp=deflate(msg); raw=bytearray([0x80|0x40|0x1]); n=len(comp); mb=0x80 if mask else 0
    if n<126: raw.append(mb|n)
    elif n<65536: raw.append(mb|126); raw+=n.to_bytes(2,'big')
    else: raw.append(mb|127); raw+=n.to_bytes(8,'big')
    if mask:
        k=os.urandom(4); raw+=k; raw+=bytes(comp[i]^k[i%4] for i in range(n))
    else: raw+=comp
    return bytes(raw)

GREETING='welcome café ☺'
server_saw = {}   # records what the UPSTREAM server received in the handshake

def ws_server(tls_ctx=None, tag='plain'):
    srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind(('127.0.0.1',0)); srv.listen(8); port=srv.getsockname()[1]
    def serve():
        while True:
            try: c,_=srv.accept()
            except OSError: return
            threading.Thread(target=handle,args=(c,),daemon=True).start()
    def handle(c):
        if tls_ctx:
            try: c=tls_ctx.wrap_socket(c, server_side=True)
            except Exception: return
        head=read_http_head(c); key=''; offered=False; greet=True
        reqline=head.split(b'\r\n',1)[0]
        if b'/nohi' in reqline: greet=False
        for ln in head.split(b'\r\n'):
            low=ln.lower()
            if low.startswith(b'sec-websocket-key:'): key=ln.split(b':',1)[1].strip().decode()
            if low.startswith(b'sec-websocket-extensions:') and b'permessage-deflate' in low:
                offered=True
        server_saw[tag]=offered
        ext = ('Sec-WebSocket-Extensions: permessage-deflate\r\n' if offered else '')
        c.sendall((f'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                   f'Connection: Upgrade\r\nSec-WebSocket-Accept: {accept_key(key)}\r\n{ext}\r\n').encode())
        # Greet immediately (server→client) unless the path opts out; compress
        # only if negotiated.
        if greet:
            c.sendall(enc_deflate(GREETING, mask=False) if offered
                      else m.ws_encode_frame(GREETING, opcode=0x1, mask=False))
        buf=b''
        while True:
            try: d=c.recv(65536)
            except Exception: break
            if not d: break
            buf+=d
            while True:
                fr,used=m.ws_decode_frame(buf)
                if fr is None: break
                buf=buf[used:]
                if fr['opcode']==0x8: c.close(); return
                if fr['opcode']==0x1:   # echo the (plaintext) payload back
                    c.sendall(m.ws_encode_frame(b'echo:'+fr['payload'], opcode=0x1, mask=False))
    threading.Thread(target=serve,daemon=True).start()
    return port

proxy=m.InterceptProxy(port=0, on_ws=lambda meta: None, ui_call=lambda fn: fn())
assert proxy.start_any(); pport=proxy.port
print('proxy on', pport)

d=tempfile.mkdtemp(); cert=os.path.join(d,'c.pem'); key=os.path.join(d,'k.pem')
subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,
                '-out',cert,'-days','1','-subj','/CN=127.0.0.1'],check=True,capture_output=True)
tctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tctx.load_cert_chain(cert,key)
wssport=ws_server(tctx,'wss'); wsport=ws_server(None,'plain')

# Stateful wss client that offers permessage-deflate (like a browser).
class WSS:
    def __init__(self, path, offer_deflate=True):
        self.texts=[]; self._buf=b''
        s=socket.create_connection(('127.0.0.1',pport),timeout=10)
        s.sendall(f'CONNECT 127.0.0.1:{wssport} HTTP/1.1\r\nHost: x\r\n\r\n'.encode()); read_http_head(s)
        ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        ts=ctx.wrap_socket(s, server_hostname='127.0.0.1')
        k=base64.b64encode(os.urandom(16)).decode()
        ext=('Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n'
             if offer_deflate else '')
        ts.sendall((f'GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{wssport}\r\nUpgrade: websocket\r\n'
                    f'Connection: Upgrade\r\nSec-WebSocket-Key: {k}\r\nSec-WebSocket-Version: 13\r\n'
                    f'{ext}\r\n').encode())
        hh=read_http_head(ts)
        self.ok101=b' 101 ' in hh.split(b'\r\n',1)[0]
        self.resp_has_ext=b'permessage-deflate' in hh.lower()
        self.sock=ts; ts.settimeout(0.2); self._run=True
        threading.Thread(target=self._reader,daemon=True).start()
    def _reader(self):
        while self._run:
            try: dat=self.sock.recv(65536)
            except socket.timeout: continue
            except Exception: break
            if not dat: break
            self._buf+=dat
            while True:
                fr,used=m.ws_decode_frame(self._buf)
                if fr is None: break
                self._buf=self._buf[used:]
                if fr['opcode']==0x1: self.texts.append(fr['payload'].decode('utf-8','replace'))
    def send(self,text): self.sock.sendall(m.ws_encode_frame(text,opcode=0x1,mask=True))
    def wait_new(self,prev,timeout=2.0):
        end=time.time()+timeout
        while time.time()<end:
            if len(self.texts)>prev: return self.texts[prev]
            time.sleep(0.02)
        return None
    def wait_echo(self, timeout=2.0):
        """Wait for the next 'echo:' frame (ignoring the server's greeting)."""
        end=time.time()+timeout
        while time.time()<end:
            for t in self.texts:
                if t.startswith('echo:'): return t
            time.sleep(0.02)
        return None
    def close(self):
        self._run=False
        try: self.sock.close()
        except Exception: pass

# Plain ws client (absolute-form), stateful.
class WS:
    def __init__(self, path):
        self.texts=[]; self._buf=b''
        s=socket.create_connection(('127.0.0.1',pport),timeout=10)
        k=base64.b64encode(os.urandom(16)).decode()
        s.sendall((f'GET http://127.0.0.1:{wsport}{path} HTTP/1.1\r\nHost: 127.0.0.1:{wsport}\r\n'
                   f'Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {k}\r\n'
                   f'Sec-WebSocket-Version: 13\r\n\r\n').encode())
        hh=read_http_head(s); self.ok101=b' 101 ' in hh.split(b'\r\n',1)[0]
        self.sock=s; s.settimeout(0.2); self._run=True
        threading.Thread(target=self._reader,daemon=True).start()
    _reader=WSS._reader; send=WSS.send; wait_new=WSS.wait_new
    wait_echo=WSS.wait_echo; close=WSS.close

# ── Bug 2 + Bug 1: wss with browser-style deflate offer ──
traps=[]
proxy.on_ws_trap=lambda tr: traps.append(tr) if tr else None
proxy.set_intercept(True); proxy.set_ws_intercept(True)

W=WSS('/chat', offer_deflate=True)
check('wss upgrade (101)', W.ok101)
time.sleep(0.7)
check('fix: extension stripped from forwarded handshake (server saw no offer)',
      server_saw.get('wss') is False, f"server_saw={server_saw.get('wss')}")
check('fix: 101 back to client advertises no permessage-deflate',
      W.resp_has_ext is False)
greet=next((t for t in traps if str(t.direction)=='←'), None)
check('Bug2: server→client greeting held', greet is not None)
check('Bug2: greeting payload is READABLE text (not compressed mojibake)',
      greet is not None and greet.payload.decode('utf-8','replace')==GREETING,
      greet.payload.decode('utf-8','replace') if greet else '')
# forward greeting to free the queue head
proxy.resolve_ws('forward')
time.sleep(0.2)

pre=len(traps); W.send('chat-secret')
time.sleep(0.8)
out=next((t for t in traps[pre:] if str(t.direction)=='→'), None)
check('Bug1: client→server chat frame IS held', out is not None)
check('Bug1: outbound payload READABLE (unmasked, not compressed)',
      out is not None and out.payload.decode('utf-8','replace')=='chat-secret',
      out.payload.decode('utf-8','replace') if out else '')
# Edit it (inject XSS) and forward; server must receive the EDITED plaintext.
# Drain both the edited outbound and the server's echo of it (both get held).
if out is not None:
    proxy.resolve_ws('forward', b'<img src=x onerror=alert(1)>')
def drain():
    end=time.time()+3
    while time.time()<end:
        if proxy.ws_held_count()>0:
            try: proxy.resolve_ws('forward')
            except Exception: pass
        time.sleep(0.02)
threading.Thread(target=drain,daemon=True).start()
echo=W.wait_echo(2.0)
check('Bug1: edited outbound round-trips (server echoes edited text)',
      echo=='echo:<img src=x onerror=alert(1)>', str(echo))
W.close()
proxy.set_intercept(False); proxy.set_ws_intercept(False); time.sleep(0.3)

# ── Bug 3: gating matrix (plain ws, no greeting → deterministic) ──
def flush():
    proxy.set_intercept(False); proxy.set_ws_intercept(False); time.sleep(0.2)
    traps.clear()

def held_both_directions(label, intercept, ws_on, expect_hold):
    flush()
    proxy.set_intercept(intercept); proxy.set_ws_intercept(ws_on)
    cli=WS('/nohi')
    stop=[False]
    def pump():
        while not stop[0]:
            if proxy.ws_held_count()>0:
                try: proxy.resolve_ws('forward')
                except Exception: pass
            time.sleep(0.02)
    threading.Thread(target=pump,daemon=True).start()
    cli.send('probe')
    echo=cli.wait_echo(2.0)
    time.sleep(0.2)
    held = len(traps) > 0
    stop[0]=True; cli.close()
    check(f'Bug3: {label} → {"HOLD" if expect_hold else "pass-through"}',
          held==expect_hold and echo=='echo:probe', f'held={held} echo={echo}')

held_both_directions('Intercept OFF + WS ON', False, True, False)
held_both_directions('Intercept ON + WS OFF', True, False, False)
held_both_directions('Intercept ON + WS ON', True, True, True)

# ── Regression: drop + forward_all per-stream on plain ws (no greeting) ──
flush()
proxy.set_intercept(True); proxy.set_ws_intercept(True)
cli=WS('/nohi')
def drop_once():
    for _ in range(150):
        if traps: break
        time.sleep(0.02)
    if traps: proxy.resolve_ws('drop')
threading.Thread(target=drop_once,daemon=True).start()
cli.send('drop-me')
echo=cli.wait_echo(1.5)
check('regression: drop suppresses frame (no echo)', echo is None, str(echo))
cli.close()

# forward_all per-stream: A suppressed, B still held
flush()
proxy.set_intercept(True); proxy.set_ws_intercept(True)
A=WS('/nohi'); A.send('A1')
t0=time.time()
while time.time()-t0<2 and not traps: time.sleep(0.02)
check('regression: forward_all precondition (A held)', len(traps)>0)
proxy.resolve_ws('forward_all')
check('regression: A echo flows after forward_all', A.wait_echo(2.0)=='echo:A1')
before=len(traps); A.send('A2')
time.sleep(0.8)
check('regression: A2 passes through (suppressed), not held',
      'echo:A2' in A.texts and len(traps)==before,
      f'texts={A.texts} newtraps={len(traps)-before}')
B=WS('/nohi'); B.send('B1'); time.sleep(0.8)
check('regression: B still intercepted (per-stream scope)',
      len(traps)>before and B.wait_echo(0.3) is None)
proxy.resolve_ws('forward_all')
check('regression: B flows once resolved', B.wait_echo(2.0)=='echo:B1')
A.close(); B.close()
proxy.set_intercept(False); proxy.set_ws_intercept(False)
check('regression: ws_held_count() zero at rest', proxy.ws_held_count()==0)

print(f'\n{len(PASS)} passed, {len(FAIL)} failed')
if FAIL:
    print('FAILURES:', FAIL); sys.exit(1)
