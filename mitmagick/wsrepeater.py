# ── WebSocket Repeater engine (feature: "Manipulating the WebSocket handshake") ──
# A STANDALONE outbound WebSocket client, independent of the intercepting relay and
# its controller. It opens a fresh WS connection with a fully editable handshake
# (so the dialog can spoof X-Forwarded-For, Host, Origin, cookies, etc.), then
# sends/receives frames over it. Reconnect = make a NEW WSRepeaterSession with the
# (edited) headers and call connect() again.
#
# Synchronous primitives only (connect / send / recv / close). The dialog threads
# it (a reader thread + ui_call); no callbacks here.
#
# This module is exec'd into the shared package namespace (see __init__._MODULES),
# so it reuses proxy.py's frame codec and upstream helpers by bare name at CALL
# time — ws_encode_frame / ws_decode_frame / ws_opcode_name, and tor_enabled /
# tor_settings / use_system_proxy_enabled / _HAS_SOCKS / _socks. It is registered
# before 'proxy' in _MODULES, which is fine because nothing here runs at import.

import os as _os
import ssl as _ssl
import socket as _socket
import base64 as _base64
from urllib.parse import urlparse as _urlparse


# Returned by recv() when the server closed the stream (a Close frame arrived, or
# the socket hit EOF). A unique sentinel so the dialog can tell it apart from a
# normal frame dict and from None (a plain timeout). Check with `is`.
class _WSClosed:
    __slots__ = ()
    def __repr__(self):
        return '<WS_CLOSED>'


WS_CLOSED = _WSClosed()

# Handshake headers the engine always controls itself; a user-supplied copy is
# dropped so the request stays well-formed. Sec-WebSocket-Extensions is refused on
# purpose — never negotiate permessage-deflate, so frames stay plaintext and are
# readable/editable (the same lesson as the relay fix).
_MANAGED_HEADERS = {
    'upgrade', 'connection', 'sec-websocket-key', 'sec-websocket-version',
    'sec-websocket-extensions',
}


class WSRepeaterSession:
    """One outbound WebSocket connection with an editable handshake.

    url      : 'ws://host[:port]/path' or 'wss://...'.
    headers  : the handshake REQUEST headers to send (dict, original-case keys) —
               the dialog's edited handshake, including any X-Forwarded-For / Host /
               Origin / Cookie. Sent as-is, EXCEPT the WS-control headers the engine
               owns (Upgrade, Connection, Sec-WebSocket-Key, Sec-WebSocket-Version)
               and Sec-WebSocket-Extensions, which are never taken from the user.
               Host is taken from `headers` when the user supplies one (handshake
               spoofing), else defaulted from the URL.
    timeout  : connect + default recv/handshake timeout in seconds.
    """

    def __init__(self, url, headers=None, timeout=15.0):
        self.url = url or ''
        self.headers = dict(headers or {})
        self.timeout = float(timeout)
        pu = _urlparse(self.url)
        self.scheme = (pu.scheme or 'ws').lower()
        self._secure = self.scheme in ('wss', 'https')
        self.host = pu.hostname or ''
        self.port = pu.port or (443 if self._secure else 80)
        self.path = (pu.path or '/') + (('?' + pu.query) if pu.query else '')
        # connection state
        self._sock = None
        self._buf = b''              # undecoded server→client bytes
        self._open = False
        self._close_sent = False
        # populated by connect()
        self.status = 0
        self.reason = ''
        self.resp_headers = {}
        self.error = None

    # ── connection ────────────────────────────────────────────────────────
    def _open_transport(self):
        """Open the TCP (and, for wss, TLS) transport, honouring Tor (SOCKS5) and
        the 'Use system proxy' toggle, else a direct connection. Returns the
        connected socket (TLS-wrapped for wss). TLS is intentionally lenient
        (no cert/hostname verification), matching the intercepting proxy and the
        lab targets this tool is built for."""
        raw = self._connect_raw()
        raw.settimeout(self.timeout)
        if self._secure:
            ctx = _ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = _ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=self.host)
            dbg('ws transport: TLS wrapped', cat='ws', host=self.host,
                port=self.port)
        return raw

    def _connect_raw(self):
        """A pre-TLS TCP socket to the target, via Tor's SOCKS5 or an HTTP CONNECT
        system proxy when enabled, else direct."""
        g = globals()
        # Tor (SOCKS5) takes priority when enabled and PySocks is present.
        if g.get('tor_enabled', lambda: False)() and g.get('_HAS_SOCKS'):
            socks = g.get('_socks')
            ts = g.get('tor_settings', lambda: {})()
            s = socks.socksocket()
            s.set_proxy(socks.SOCKS5, ts.get('tor_socks_host') or '127.0.0.1',
                        int(ts.get('tor_socks_port') or 9050), rdns=True)
            s.settimeout(self.timeout)
            dbg('ws transport: connecting via Tor SOCKS5', cat='ws',
                host=self.host, port=self.port)
            s.connect((self.host, self.port))
            return s
        # System HTTP proxy: CONNECT-tunnel to the target.
        if g.get('use_system_proxy_enabled', lambda: False)():
            tun = self._connect_via_http_proxy()
            if tun is not None:
                dbg('ws transport: connected via system HTTP proxy', cat='ws',
                    host=self.host, port=self.port)
                return tun
        dbg('ws transport: direct connection', cat='ws', host=self.host,
            port=self.port)
        return _socket.create_connection((self.host, self.port),
                                         timeout=self.timeout)

    def _connect_via_http_proxy(self):
        """CONNECT through the environment's HTTPS/HTTP proxy; None if none set or
        the CONNECT is refused (caller falls back to direct)."""
        try:
            import urllib.request as _u
            env = _u.getproxies_environment()
        except Exception:
            dbg_exc('ws proxy: reading environment proxies', cat='ws')
            return None
        purl = env.get('https') or env.get('http') or ''
        if not purl:
            dbg('ws proxy: no system proxy configured in environment', cat='ws')
            return None
        pp = _urlparse(purl if '://' in purl else 'http://' + purl)
        phost, pport = pp.hostname, pp.port or 8080
        if not phost:
            dbg_warn('ws proxy: proxy url has no host', cat='ws')
            return None
        try:
            s = _socket.create_connection((phost, pport), timeout=self.timeout)
            s.sendall((f'CONNECT {self.host}:{self.port} HTTP/1.1\r\n'
                       f'Host: {self.host}:{self.port}\r\n\r\n').encode('latin-1'))
            head, _extra = _recv_until(s, b'\r\n\r\n')
            line = head.split(b'\r\n', 1)[0].decode('latin-1', 'replace')
            if ' 200 ' in line:
                dbg('ws proxy: CONNECT tunnel established', cat='ws',
                    proxy_host=phost, proxy_port=pport)
                return s
            dbg_warn('ws proxy: CONNECT refused', cat='ws', proxy_host=phost,
                     proxy_port=pport)
            try:
                s.close()
            except Exception:
                dbg_exc('ws proxy: closing socket after refused CONNECT',
                        cat='ws')
        except Exception:
            dbg_exc('ws proxy: CONNECT tunnel failed', cat='ws',
                    proxy_host=phost, proxy_port=pport)
        return None

    def _handshake_request(self, key):
        """Build the raw HTTP/1.1 Upgrade request bytes from the user headers plus
        the engine-controlled WS headers (no Sec-WebSocket-Extensions)."""
        # Anonymise the identity-bearing headers of the handshake (UA / client
        # hints) when the toggle is ON, like every other request MitMagick sends.
        hdrs = dict(self.headers)
        apply_anon(hdrs)
        host_hdr = None
        for k, v in hdrs.items():
            if k.lower() == 'host':
                host_hdr = v
        if host_hdr is None:
            default_port = (443 if self._secure else 80)
            host_hdr = self.host if self.port == default_port \
                else f'{self.host}:{self.port}'
        lines = [f'GET {self.path} HTTP/1.1', f'Host: {host_hdr}']
        for k, v in hdrs.items():
            if k.lower() in _MANAGED_HEADERS or k.lower() == 'host':
                continue
            lines.append(f'{k}: {v}')
        lines += [
            'Upgrade: websocket',
            'Connection: Upgrade',
            f'Sec-WebSocket-Key: {key}',
            'Sec-WebSocket-Version: 13',
        ]
        return ('\r\n'.join(lines) + '\r\n\r\n').encode('latin-1', 'replace')

    def connect(self):
        """Perform the handshake. Returns self (also exposes .ok/.status/.reason/
        .resp_headers/.error). On a non-101 reply the server's HTTP status is kept
        so the dialog can show the rejection (e.g. a 403 from an X-Forwarded-For
        check)."""
        self.error = None
        self.status = 0
        self.reason = ''
        self.resp_headers = {}
        key = _base64.b64encode(_os.urandom(16)).decode('ascii')
        dbg_info('ws connect: starting handshake', cat='ws', host=self.host,
                 port=self.port, scheme=self.scheme, secure=self._secure,
                 header_count=len(self.headers))
        try:
            self._sock = self._open_transport()
            self._sock.sendall(self._handshake_request(key))
            head, extra = _recv_until(self._sock, b'\r\n\r\n')
            if not head:
                raise OSError('no handshake response')
        except Exception as e:
            dbg_exc('ws connect: handshake failed', cat='ws', host=self.host,
                    port=self.port)
            self.error = str(e)
            self._teardown()
            return self
        status_line = head.split(b'\r\n', 1)[0].decode('latin-1', 'replace')
        parts = status_line.split(' ', 2)
        try:
            self.status = int(parts[1]) if len(parts) >= 2 else 0
        except ValueError:
            dbg_warn('ws connect: unparseable handshake status line', cat='ws')
            self.status = 0
        self.reason = parts[2] if len(parts) >= 3 else ''
        self.resp_headers = _parse_header_lines(head)
        if self.status == 101:
            self._open = True
            self._buf = extra or b''
            dbg_ok('ws connect: handshake upgraded, stream open', cat='ws',
                   host=self.host, status=101,
                   resp_header_count=len(self.resp_headers))
        else:
            # A real HTTP rejection (status kept); tear the socket down.
            dbg_warn('ws connect: handshake rejected', cat='ws', host=self.host,
                     status=self.status)
            self.error = self.error or f'handshake rejected ({self.status})'
            self._teardown()
        return self

    @property
    def ok(self):
        """True when the handshake upgraded to 101 and the stream is open."""
        return bool(self._open)

    def result(self):
        """A plain dict snapshot of the last connect()."""
        return {'ok': self.ok, 'status': self.status, 'reason': self.reason,
                'resp_headers': dict(self.resp_headers), 'error': self.error}

    # ── frames ────────────────────────────────────────────────────────────
    def send(self, data, opcode='text'):
        """Send one data frame to the server (client→server, MASKED). `opcode` is
        'text' (0x1) or 'binary' (0x2); `data` is str or bytes. Returns True on
        success. Raises nothing — returns False if the stream isn't open or the
        write fails."""
        if not self._open or self._sock is None:
            dbg_warn('ws send: stream not open, dropping frame', cat='ws')
            return False
        code = 0x2 if str(opcode).lower() in ('binary', 'bin', '0x2', '2') else 0x1
        try:
            frame = ws_encode_frame(data, opcode=code, fin=True, mask=True)
            self._sock.sendall(frame)
            dbg('ws frame sent', cat='ws', direction='client->server',
                opcode=code, opcode_name=ws_opcode_name(code),
                payload_len=len(data) if data is not None else 0)
            return True
        except Exception as e:
            dbg_exc('ws send: frame write failed', cat='ws', opcode=code)
            self.error = str(e)
            return False

    def recv(self, timeout=None):
        """Return the next server→client DATA message, reassembled across
        fragmentation/continuation frames, as a dict:
            {direction:'server→client', opcode:int, opcode_name:str, fin:True,
             payload:bytes, text:str|None}   (text is the UTF-8 decode for 0x1,
                                              None for binary 0x2)
        Control frames are handled internally: a Ping is auto-ponged and reading
        continues; a Close (or EOF) marks the stream closed and returns the
        module sentinel WS_CLOSED. Returns None on timeout (no complete message
        within `timeout`, default self.timeout)."""
        if not self._open or self._sock is None:
            dbg_warn('ws recv: stream not open', cat='ws')
            return WS_CLOSED
        deadline_to = self.timeout if timeout is None else float(timeout)
        try:
            self._sock.settimeout(deadline_to)
        except Exception:
            dbg_exc('ws recv: settimeout failed', cat='ws')
        msg = bytearray()
        msg_opcode = None
        while True:
            frame, consumed = ws_decode_frame(self._buf)
            if frame is None:
                try:
                    chunk = self._sock.recv(65536)
                except _socket.timeout:
                    return None
                except Exception:
                    dbg_exc('ws recv: socket read failed, closing', cat='ws')
                    self._open = False
                    return WS_CLOSED
                if not chunk:
                    dbg_info('ws recv: EOF, stream closed by peer', cat='ws')
                    self._open = False
                    return WS_CLOSED
                self._buf += chunk
                continue
            self._buf = self._buf[consumed:]
            op = frame['opcode']
            if op == 0x8:                       # close
                dbg_info('ws frame received: close', cat='ws',
                         direction='server->client', opcode=0x8,
                         payload_len=len(frame['payload']))
                self._open = False
                self._send_close_ack()
                return WS_CLOSED
            if op == 0x9:                       # ping → auto-pong, keep reading
                dbg('ws frame received: ping, auto-ponging', cat='ws',
                    direction='server->client', opcode=0x9,
                    payload_len=len(frame['payload']))
                self._send_control(0xA, frame['payload'])
                continue
            if op == 0xA:                       # pong → ignore, keep reading
                dbg('ws frame received: pong', cat='ws',
                    direction='server->client', opcode=0xA,
                    payload_len=len(frame['payload']))
                continue
            # data frame (text/binary) or a continuation of one
            if op in (0x1, 0x2):
                msg_opcode = op
                msg += frame['payload']
            elif op == 0x0:                     # continuation
                if msg_opcode is None:
                    msg_opcode = 0x1            # tolerate a stray continuation
                msg += frame['payload']
            if frame['fin']:
                payload = bytes(msg)
                dbg('ws frame received', cat='ws', direction='server->client',
                    opcode=msg_opcode or 0x1,
                    opcode_name=ws_opcode_name(msg_opcode or 0x1),
                    payload_len=len(payload))
                return {
                    'direction': 'server→client',
                    'opcode': msg_opcode or 0x1,
                    'opcode_name': ws_opcode_name(msg_opcode or 0x1),
                    'fin': True,
                    'payload': payload,
                    'text': (payload.decode('utf-8', 'replace')
                             if (msg_opcode or 0x1) == 0x1 else None),
                }
            # else: not final yet — loop for the next continuation frame

    def is_open(self):
        """True while the stream is open (handshake upgraded and no close/EOF)."""
        return bool(self._open)

    def close(self):
        """Send a Close frame (status 1000) and tear down the transport. Safe to
        call more than once."""
        if self._sock is not None and self._open and not self._close_sent:
            dbg_info('ws close: sending close frame (1000)', cat='ws',
                     host=self.host)
            try:
                self._send_control(0x8, b'\x03\xe8')   # 1000 Normal Closure
            except Exception:
                dbg_exc('ws close: sending close frame', cat='ws')
        self._close_sent = True
        self._open = False
        self._teardown()

    # ── internals ─────────────────────────────────────────────────────────
    def _send_control(self, opcode, payload=b''):
        if self._sock is None:
            return
        self._sock.sendall(ws_encode_frame(payload, opcode=opcode, fin=True,
                                           mask=True))

    def _send_close_ack(self):
        if self._close_sent:
            return
        self._close_sent = True
        try:
            self._send_control(0x8, b'\x03\xe8')
        except Exception:
            dbg_exc('ws: sending close ack', cat='ws')

    def _teardown(self):
        s = self._sock
        self._sock = None
        if s is not None:
            try:
                s.shutdown(_socket.SHUT_RDWR)
            except Exception:
                dbg_exc('ws teardown: socket shutdown', cat='ws')
            try:
                s.close()
            except Exception:
                dbg_exc('ws teardown: socket close', cat='ws')


def _parse_header_lines(head_bytes):
    """Parse a raw HTTP header block (status line + headers) into a dict
    (original-case keys, later duplicates win)."""
    out = {}
    text = head_bytes.decode('latin-1', 'replace')
    for ln in text.split('\r\n')[1:]:
        if not ln or ':' not in ln:
            continue
        k, v = ln.split(':', 1)
        out[k.strip()] = v.strip()
    return out
