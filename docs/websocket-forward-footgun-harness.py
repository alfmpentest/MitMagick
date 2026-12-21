"""Validate the cross-direction shutdown footgun fix on PLAIN ws (TCP half-close
is well-defined here, unlike TLS). Client half-closes its send side; a held
server->client frame must still deliver on forward.
Run: xvfb-run -a /usr/bin/python3 repro_footgun_plain.py
"""
import os, sys, socket, threading, time, base64, hashlib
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

def server(push):
    srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind(('127.0.0.1',0)); srv.listen(8); port=srv.getsockname()[1]
    def serve():
        while True:
            try: c,_=srv.accept()
            except OSError: return
            threading.Thread(target=handle,args=(c,),daemon=True).start()
    def handle(c):
        h=head(c); key=''
        for ln in h.split(b'\r\n'):
            if ln.lower().startswith(b'sec-websocket-key:'): key=ln.split(b':',1)[1].strip().decode()
        c.sendall((f'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                   f'Connection: Upgrade\r\nSec-WebSocket-Accept: {akey(key)}\r\n\r\n').encode())
        for i in range(push):
            time.sleep(0.2)
            try: c.sendall(m.ws_encode_frame(f'push{i}', opcode=0x1, mask=False))
            except Exception: return
        time.sleep(1.0)
    threading.Thread(target=serve,daemon=True).start()
    return port

proxy=m.InterceptProxy(port=0, on_ws=lambda meta: None, ui_call=lambda fn: fn())
assert proxy.start_any(); pport=proxy.port
cur={'trap':None}
proxy.on_ws_trap=lambda tr: cur.__setitem__('trap', tr)
proxy.set_intercept(True); proxy.set_ws_intercept(True)

sport=server(push=3)
recv=[]
s=socket.create_connection(('127.0.0.1',pport),timeout=10)
k=base64.b64encode(os.urandom(16)).decode()
s.sendall((f'GET http://127.0.0.1:{sport}/chat HTTP/1.1\r\nHost: 127.0.0.1:{sport}\r\n'
           f'Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {k}\r\n'
           f'Sec-WebSocket-Version: 13\r\n\r\n').encode())
head(s); s.settimeout(0.2)
def reader():
    buf=b''
    while True:
        try: d=s.recv(65536)
        except socket.timeout: continue
        except Exception: break
        if not d: break
        buf+=d
        while True:
            fr,u=m.ws_decode_frame(buf)
            if fr is None: break
            buf=buf[u:]
            if fr['opcode']==0x1: recv.append(fr['payload'].decode('utf-8','replace'))
threading.Thread(target=reader,daemon=True).start()

def wait_trap(direction='←', timeout=3):
    end=time.time()+timeout
    while time.time()<end:
        t=cur['trap']
        if t is not None and str(t.direction)==direction: return t
        time.sleep(0.02)
    return None
def got(text, timeout=3):
    end=time.time()+timeout
    while time.time()<end:
        if text in recv: return True
        time.sleep(0.02)
    return False

# Hold push0 (server->client), then half-close the client SEND side so the
# client->server relay exits (its cleanup previously shut down the shared client
# socket, dropping server->client delivery). Then forward push0.
t=wait_trap('←',3)
print('push0 held?', t is not None)
s.shutdown(socket.SHUT_WR)       # TCP half-close (well-defined on plain ws)
time.sleep(0.4)
cur['trap']=None
proxy.resolve_ws('forward')
ok = got('push0', 3)
print('FOOTGUN FIX: push0 delivered after client send-side half-close + forward?', ok)
s.close()
proxy.set_intercept(False); proxy.set_ws_intercept(False)
print('RESULT:', 'PASS' if ok else 'FAIL')
sys.exit(0 if ok else 1)
