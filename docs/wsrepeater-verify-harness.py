"""Verify the WebSocket Repeater engine (mitmagick.WSRepeaterSession).
Loopback WS server (plain + TLS). No internet.
Run: xvfb-run -a /usr/bin/python3 verify_wsrepeater.py
"""
import os, sys, ssl, socket, threading, time, base64, hashlib, tempfile, subprocess
sys.path.insert(0, '/home/augusto/sec/mitmagick/mitmagick/tests'); import _display  # noqa
sys.path.insert(0, '/home/augusto/sec/mitmagick/mitmagick')
import mitmagick as m

PASS, FAIL = [], []
def check(n, c, d=''):
    (PASS if c else FAIL).append(n)
    print(('PASS ' if c else 'FAIL ')+n+(('  — '+d) if d else ''))

GUID='258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
def akey(k): return base64.b64encode(hashlib.sha1((k+GUID).encode()).digest()).decode()
def head(s):
    b=b''
    while b'\r\n\r\n' not in b:
        d=s.recv(1)
        if not d: break
        b+=d
    return b

seen = {}   # tag -> captured handshake info

def server(tls_ctx=None, tag='plain', reject=False, fragment=False, ping=False):
    srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind(('127.0.0.1',0)); srv.listen(8); port=srv.getsockname()[1]
    def serve():
        while True:
            try: c,_=srv.accept()
            except OSError: return
            threading.Thread(target=h,args=(c,),daemon=True).start()
    def h(c):
        if tls_ctx:
            try: c=tls_ctx.wrap_socket(c, server_side=True)
            except Exception: return
        hd=head(c); key=''; xff=None; ext=False
        for ln in hd.split(b'\r\n'):
            low=ln.lower()
            if low.startswith(b'sec-websocket-key:'): key=ln.split(b':',1)[1].strip().decode()
            if low.startswith(b'x-forwarded-for:'): xff=ln.split(b':',1)[1].strip().decode()
            if low.startswith(b'sec-websocket-extensions:'): ext=True
        seen[tag]={'xff':xff,'ext':ext,'reqline':hd.split(b'\r\n',1)[0].decode()}
        if reject:
            c.sendall(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
            c.close(); return
        c.sendall((f'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                   f'Connection: Upgrade\r\nSec-WebSocket-Accept: {akey(key)}\r\n\r\n').encode())
        if fragment:
            c.sendall(m.ws_encode_frame('FRAG-', opcode=0x1, fin=False, mask=False))
            c.sendall(m.ws_encode_frame('PART2', opcode=0x0, fin=True, mask=False))
            time.sleep(1.0); return
        if ping:
            c.sendall(m.ws_encode_frame(b'pingpayload', opcode=0x9, fin=True, mask=False))
        buf=b''
        while True:
            try: d=c.recv(65536)
            except Exception: break
            if not d: break
            buf+=d
            while True:
                fr,u=m.ws_decode_frame(buf)
                if fr is None: break
                buf=buf[u:]
                if fr['opcode']==0x8:
                    try: c.sendall(m.ws_encode_frame(b'\x03\xe8', opcode=0x8, mask=False))
                    except Exception: pass
                    c.close(); return
                if fr['opcode']==0xA: continue
                if fr['opcode'] in (0x1,0x2):
                    # echo back, same opcode, unmasked (server→client)
                    c.sendall(m.ws_encode_frame(fr['payload'], opcode=fr['opcode'], mask=False))
    threading.Thread(target=serve,daemon=True).start()
    return port

# ── Test 1: connect with a custom handshake header; server receives it ──
p1=server(tag='t1')
s=m.WSRepeaterSession(f'ws://127.0.0.1:{p1}/chat',
                      headers={'X-Forwarded-For':'1.2.3.4','Origin':'http://evil'})
s.connect()
check('connect ok (101)', s.ok and s.status==101, f'status={s.status} err={s.error}')
time.sleep(0.1)
check('handshake header delivered to server (X-Forwarded-For)', seen['t1']['xff']=='1.2.3.4', str(seen['t1']))
check('no permessage-deflate offered to server', seen['t1']['ext'] is False)
check('request line targets the path', seen['t1']['reqline']=='GET /chat HTTP/1.1', seen['t1']['reqline'])

# ── Test 2: send text + binary, read echoes ──
check('send text ok', s.send('hello-text', 'text'))
r=s.recv(2.0)
check('recv text echo', r and r['opcode']==0x1 and r['text']=='hello-text', str(r))
check('send binary ok', s.send(b'\x00\x01\x02\xff', 'binary'))
r=s.recv(2.0)
check('recv binary echo', r and r['opcode']==0x2 and r['payload']==b'\x00\x01\x02\xff' and r['text'] is None, str(r))

# ── Test 3: recv timeout returns None (no data) ──
check('recv timeout returns None', s.recv(0.3) is None)

# ── Test 4: close → is_open False; recv after close returns WS_CLOSED ──
s.close()
check('is_open False after close', s.is_open() is False)
check('recv after close returns WS_CLOSED', s.recv(0.3) is m.WS_CLOSED)

# ── Test 5: reconnect = fresh session, connect again ──
s2=m.WSRepeaterSession(f'ws://127.0.0.1:{p1}/chat', headers={'X-Forwarded-For':'9.9.9.9'})
s2.connect()
check('reconnect ok', s2.ok)
check('reconnect sent the edited header', seen['t1']['xff']=='9.9.9.9')
s2.send('again'); r=s2.recv(2.0)
check('reconnect round-trip', r and r['text']=='again', str(r))
s2.close()

# ── Test 6: rejected handshake → ok False + HTTP status kept ──
p2=server(tag='t2', reject=True)
sr=m.WSRepeaterSession(f'ws://127.0.0.1:{p2}/chat', headers={'X-Forwarded-For':'1.1.1.1'})
sr.connect()
check('rejected handshake: ok False', sr.ok is False)
check('rejected handshake: HTTP status kept (403)', sr.status==403, f'status={sr.status}')
check('rejected handshake: result() shape', sr.result()['ok'] is False and sr.result()['status']==403)

# ── Test 7: fragmentation reassembled ──
p3=server(tag='t3', fragment=True)
sf=m.WSRepeaterSession(f'ws://127.0.0.1:{p3}/chat'); sf.connect()
r=sf.recv(2.0)
check('fragmented message reassembled', r and r['text']=='FRAG-PART2', str(r))
sf.close()

# ── Test 8: server ping → auto-pong, recv skips it and returns the echo ──
p4=server(tag='t4', ping=True)
sp=m.WSRepeaterSession(f'ws://127.0.0.1:{p4}/chat'); sp.connect()
sp.send('after-ping')
r=sp.recv(2.0)   # should skip the ping (auto-ponged) and return the echo
check('ping auto-handled; recv returns the data echo', r and r['text']=='after-ping', str(r))
sp.close()

# ── Test 9: wss over TLS ──
d=tempfile.mkdtemp(); cert=os.path.join(d,'c.pem'); key=os.path.join(d,'k.pem')
subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,
                '-out',cert,'-days','1','-subj','/CN=127.0.0.1'],check=True,capture_output=True)
tctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tctx.load_cert_chain(cert,key)
p5=server(tls_ctx=tctx, tag='t5')
sw=m.WSRepeaterSession(f'wss://127.0.0.1:{p5}/chat', headers={'X-Forwarded-For':'5.5.5.5'})
sw.connect()
check('wss connect ok (101) over TLS', sw.ok and sw.status==101, f'status={sw.status} err={sw.error}')
check('wss handshake header delivered', seen['t5']['xff']=='5.5.5.5')
sw.send('secure'); r=sw.recv(2.0)
check('wss round-trip', r and r['text']=='secure', str(r))
sw.close()

print(f'\n{len(PASS)} passed, {len(FAIL)} failed')
if FAIL:
    print('FAILURES:', FAIL); sys.exit(1)
