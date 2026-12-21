"""Concurrent bidirectional wss load WITH interception ON (the live mode):
both sides blast frames, a pump forwards every held frame. Assert no loss."""
import os,sys,ssl,socket,threading,time,base64,hashlib,tempfile,subprocess
sys.path.insert(0,'/home/augusto/sec/mitmagick/mitmagick/tests'); import _display  # noqa
sys.path.insert(0,'/home/augusto/sec/mitmagick/mitmagick')
import mitmagick as m
GUID='258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
def akey(k): return base64.b64encode(hashlib.sha1((k+GUID).encode()).digest()).decode()
def head(s):
    b=b''
    while b'\r\n\r\n' not in b:
        d=s.recv(1)
        if not d: break
        b+=d
    return b
N=120
def server(tls):
    srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind(('127.0.0.1',0)); srv.listen(8); port=srv.getsockname()[1]
    got={'v':None}
    def serve():
        while True:
            try: c,_=srv.accept()
            except OSError: return
            threading.Thread(target=h,args=(c,),daemon=True).start()
    def h(c):
        c=tls.wrap_socket(c,server_side=True)
        hd=head(c); key=''
        for ln in hd.split(b'\r\n'):
            if ln.lower().startswith(b'sec-websocket-key:'): key=ln.split(b':',1)[1].strip().decode()
        c.sendall((f'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                   f'Sec-WebSocket-Accept: {akey(key)}\r\n\r\n').encode())
        def push():
            for i in range(N):
                try: c.sendall(m.ws_encode_frame(f'S{i:04d}'.encode(),opcode=0x1,mask=False))
                except Exception: return
        threading.Thread(target=push,daemon=True).start()
        buf=b''; g=[]
        while len(g)<N:
            try: d=c.recv(65536)
            except Exception: break
            if not d: break
            buf+=d
            while True:
                fr,u=m.ws_decode_frame(buf)
                if fr is None: break
                buf=buf[u:]
                if fr['opcode']==0x1: g.append(fr['payload'].decode())
        got['v']=g
    threading.Thread(target=serve,daemon=True).start()
    return port, got
d=tempfile.mkdtemp(); cert=os.path.join(d,'c.pem'); key=os.path.join(d,'k.pem')
subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,
                '-days','1','-subj','/CN=127.0.0.1'],check=True,capture_output=True)
tctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tctx.load_cert_chain(cert,key)
sport,sgot=server(tctx)
proxy=m.InterceptProxy(port=0,on_ws=lambda meta:None,ui_call=lambda fn:fn())
assert proxy.start_any(); pport=proxy.port
proxy.on_ws_trap=lambda tr: None
proxy.set_intercept(True); proxy.set_ws_intercept(True)
# pump: forward every held frame as fast as possible
stop=[False]
def pump():
    while not stop[0]:
        if proxy.ws_held_count()>0:
            try: proxy.resolve_ws('forward')
            except Exception: pass
        else: time.sleep(0.001)
threading.Thread(target=pump,daemon=True).start()
cli=[]
s=socket.create_connection(('127.0.0.1',pport),timeout=10)
s.sendall(f'CONNECT 127.0.0.1:{sport} HTTP/1.1\r\nHost: x\r\n\r\n'.encode()); head(s)
ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
ts=ctx.wrap_socket(s,server_hostname='127.0.0.1')
k=base64.b64encode(os.urandom(16)).decode()
ts.sendall((f'GET /chat HTTP/1.1\r\nHost: 127.0.0.1:{sport}\r\nUpgrade: websocket\r\n'
            f'Connection: Upgrade\r\nSec-WebSocket-Key: {k}\r\nSec-WebSocket-Version: 13\r\n\r\n').encode())
head(ts); ts.settimeout(12)
def rd():
    buf=b''
    while len(cli)<N:
        try: d=ts.recv(65536)
        except Exception: break
        if not d: break
        buf+=d
        while True:
            fr,u=m.ws_decode_frame(buf)
            if fr is None: break
            buf=buf[u:]
            if fr['opcode']==0x1: cli.append(fr['payload'].decode())
rt=threading.Thread(target=rd,daemon=True); rt.start()
for i in range(N):
    try: ts.sendall(m.ws_encode_frame(f'C{i:04d}'.encode(),opcode=0x1,mask=True))
    except Exception: break
rt.join(15); time.sleep(0.5); stop[0]=True
exp_s=[f'S{i:04d}' for i in range(N)]; exp_c=[f'C{i:04d}' for i in range(N)]
print(f'client got {len(cli)}/{N} server frames, intact&ordered: {cli==exp_s}')
print(f'server got {len(sgot["v"] or [])}/{N} client frames, intact&ordered: {sgot["v"]==exp_c}')
ok = cli==exp_s and sgot['v']==exp_c
print('RESULT:', 'PASS' if ok else 'FAIL')
proxy.set_intercept(False); proxy.set_ws_intercept(False)
sys.exit(0 if ok else 1)
