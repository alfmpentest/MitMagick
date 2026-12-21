"""Reproduce: forwarding a HELD server->client frame must DELIVER it to the
client (live bug: forward doesn't deliver, only Intercept-OFF does). wss over
CONNECT+TLS, concurrent bidirectional, single-forward (no drain loop).
Run: xvfb-run -a /usr/bin/python3 repro_forward.py
"""
import os, sys, ssl, socket, threading, time, base64, hashlib, tempfile, subprocess
sys.path.insert(0, '/home/augusto/sec/mitmagick/mitmagick/tests'); import _display  # noqa
sys.path.insert(0, '/home/augusto/sec/mitmagick/mitmagick')
import mitmagick as m

GUID='258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
def akey(k): return base64.b64encode(hashlib.sha1((k+GUID).encode()).digest()).decode()
def head(sock):
    b=b''
    while b'\r\n\r\n' not in b:
        d=sock.recv(1)
        if not d: break
        b+=d
    return b

def server(tls_ctx):
    srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind(('127.0.0.1',0)); srv.listen(8); port=srv.getsockname()[1]
    def serve():
        while True:
            try: c,_=srv.accept()
            except OSError: return
            threading.Thread(target=handle,args=(c,),daemon=True).start()
    def handle(c):
        c=tls_ctx.wrap_socket(c, server_side=True)
        h=head(c); key=''
        for ln in h.split(b'\r\n'):
            if ln.lower().startswith(b'sec-websocket-key:'): key=ln.split(b':',1)[1].strip().decode()
        c.sendall((f'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                   f'Connection: Upgrade\r\nSec-WebSocket-Accept: {akey(key)}\r\n\r\n').encode())
        # Greeting server->client (the frame we'll hold+forward)
        c.sendall(m.ws_encode_frame('GREETING', opcode=0x1, mask=False))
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
                if fr['opcode']==0x8: c.close(); return
                if fr['opcode']==0x1:
                    c.sendall(m.ws_encode_frame(b'echo:'+fr['payload'], opcode=0x1, mask=False))
    threading.Thread(target=serve,daemon=True).start()
    return port

d=tempfile.mkdtemp(); cert=os.path.join(d,'c.pem'); key=os.path.join(d,'k.pem')
subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,
                '-out',cert,'-days','1','-subj','/CN=127.0.0.1'],check=True,capture_output=True)
tctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tctx.load_cert_chain(cert,key)
sport=server(tctx)

proxy=m.InterceptProxy(port=0, on_ws=lambda meta: None, ui_call=lambda fn: fn())
assert proxy.start_any(); pport=proxy.port
cur={'trap':None}
proxy.on_ws_trap=lambda tr: cur.__setitem__('trap', tr)
proxy.set_intercept(True); proxy.set_ws_intercept(True)

recv=[]
s=socket.create_connection(('127.0.0.1',pport),timeout=10)
s.sendall(f'CONNECT 127.0.0.1:{sport} HTTP/1.1\r\nHost: x\r\n\r\n'.encode()); head(s)
ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
ts=ctx.wrap_socket(s, server_hostname='127.0.0.1')
k=base64.b64encode(os.urandom(16)).decode()
ts.sendall((f'GET /chat HTTP/1.1\r\nHost: 127.0.0.1:{sport}\r\nUpgrade: websocket\r\n'
            f'Connection: Upgrade\r\nSec-WebSocket-Key: {k}\r\nSec-WebSocket-Version: 13\r\n\r\n').encode())
hh=head(ts); print('101:', b' 101 ' in hh.split(b'\r\n',1)[0])
ts.settimeout(0.2)
def reader():
    buf=b''
    while True:
        try: d=ts.recv(65536)
        except socket.timeout: continue
        except Exception: break
        if not d: break
        buf+=d
        while True:
            fr,u=m.ws_decode_frame(buf)
            if fr is None: break
            buf=buf[u:]
            if fr['opcode']==0x1:
                recv.append((time.time(), fr['payload'].decode('utf-8','replace')))
threading.Thread(target=reader,daemon=True).start()

def wait_trap(direction=None, timeout=3):
    end=time.time()+timeout
    while time.time()<end:
        t=cur['trap']
        if t is not None and (direction is None or str(t.direction)==direction):
            return t
        time.sleep(0.02)
    return None
def got(text, timeout=3):
    end=time.time()+timeout
    while time.time()<end:
        if any(text==x for _,x in recv): return True
        time.sleep(0.02)
    return False

print('\n--- TEST A: hold server->client GREETING, forward ONCE, assert client receives ---')
gt=wait_trap('←', 3)
print('greeting held?', gt is not None, '| held count:', proxy.ws_held_count())
cur['trap']=None
proxy.resolve_ws('forward')
print('after single forward, client received GREETING?', got('GREETING', 3))

print('\n--- TEST B: lab sequence — send chat (held →), forward, echo (held ←), forward ---')
cur['trap']=None
ts.sendall(m.ws_encode_frame('chatmsg', opcode=0x1, mask=True))
ct=wait_trap('→', 3)
print('client->server chat held?', ct is not None)
cur['trap']=None
proxy.resolve_ws('forward')                 # forward chat to server
et=wait_trap('←', 3)
print('server->client echo held?', et is not None)
cur['trap']=None
proxy.resolve_ws('forward')                 # forward echo to client
print('client received echo:chatmsg?', got('echo:chatmsg', 3))

print('\n--- TEST C: edit case — edit chat, forward, forward echo ---')
cur['trap']=None
ts.sendall(m.ws_encode_frame('plain', opcode=0x1, mask=True))
wait_trap('→', 3); cur['trap']=None
proxy.resolve_ws('forward', b'<img src=1 onerror=alert(1)>')
wait_trap('←', 3); cur['trap']=None
proxy.resolve_ws('forward')
print('client received echo of edited?', got('echo:<img src=1 onerror=alert(1)>', 3))

print('\nrecv log:', recv)
try: ts.close()
except Exception: pass
proxy.set_intercept(False); proxy.set_ws_intercept(False)
print('DONE')
