# ── mitmagick/oast.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, Btn, scroll_menu,
# ProxyCA, _build_req_resp_fixed, fill_body, remember_popup_geometry, …) are
# already defined when this runs; this file is NOT meant to import standalone.
#
# Servitor (OAST / out-of-band) — a self-hosted OAST server
# (like interactsh). It runs capture listeners (DNS + HTTP + HTTPS) that log every
# interaction a target makes with us, so blind/asynchronous vulnerabilities
# (blind SQLi/SSRF/XXE/RCE, DNS exfiltration) can be detected and read. Two
# deployment modes, both read LOCALLY in the Servitor popup:
#   • local (default) — listeners run on this machine; the target reaches us on
#     our LAN IP (lab/CTF, no VPS or domain needed).
#   • vps — the same listeners run on the user's own public box; the popup polls
#     it over an authenticated HTTP endpoint and shows the interactions locally.
# Minted payload hosts carry a unique token so an interaction correlates back to
# the request that caused it (see servitor_register / servitor_correlate), which is
# what the Fuzzer's §SERV§ marker uses.

import socket
import ssl
import struct
import threading
import time
import json
import secrets
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ─────────────────────────────────────────────
# Tokens, addressing
# ─────────────────────────────────────────────
_SERVITOR_ALNUM = 'abcdefghijklmnopqrstuvwxyz0123456789'
_SERVITOR_MAX = 2000              # interactions kept in the local store
_SERVITOR_REG_MAX = 4000          # correlation entries kept


def servitor_mint_token(n=12):
    """A fresh unique token for a payload host. Starts with a letter (a valid DNS
    label) so `<token>.<domain>` resolves, then alphanumerics."""
    first = secrets.choice('abcdefghijklmnopqrstuvwxyz')
    rest = ''.join(secrets.choice(_SERVITOR_ALNUM) for _ in range(max(0, n - 1)))
    return first + rest


def servitor_lan_ip():
    """This machine's primary LAN IP (the address a target on the same network
    reaches us on). Falls back to the hostname lookup, then loopback."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(('8.8.8.8', 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        dbg('lan ip via udp socket failed, trying hostname', cat='oast')
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        dbg('lan ip lookup failed, using loopback', cat='oast')
        return '127.0.0.1'


def _looks_ip_port(base):
    """True when `base` is an `ip[:port]` style address (payload goes in the PATH
    as base/token) rather than a domain (payload is a `token.` subdomain)."""
    b = (base or '').strip()
    if '/' in b:
        return True
    host = b.split(':', 1)[0]
    parts = host.split('.')
    return len(parts) == 4 and all(p.isdigit() for p in parts)


def servitor_host_for(base, token):
    """Build the full payload host for `base` and `token`: `base/token` for an
    ip:port base (HTTP OOB), else the `token.domain` subdomain (DNS + HTTP)."""
    base = (base or '').strip().rstrip('/')
    if not base:
        base = '127.0.0.1'
    if _looks_ip_port(base):
        return '%s/%s' % (base, token)
    return '%s.%s' % (token, base)


def servitor_token_of(host):
    """Recover the token embedded in a payload host: the FIRST path segment after
    the authority for an ip:port base (`ip:port/token/…`), else the first subdomain
    label (`token.domain`). Used to correlate an interaction to its payload."""
    h = (host or '').strip().lower()
    if not h:
        return ''
    if '/' in h:
        after = h.split('/', 1)[1]
        return after.split('/', 1)[0].split('?', 1)[0]
    return h.split('.', 1)[0]


# ─────────────────────────────────────────────
# Correlation registry — token → human label (e.g. which fuzzer request)
# ─────────────────────────────────────────────
_SERVITOR_REGISTRY = {}
_SERVITOR_REG_LOCK = threading.Lock()


def servitor_register(token, label):
    """Remember that payload `token` was handed to the request described by
    `label`, so an incoming interaction can name what triggered it."""
    if not token:
        return
    with _SERVITOR_REG_LOCK:
        _SERVITOR_REGISTRY[token] = label
        if len(_SERVITOR_REGISTRY) > _SERVITOR_REG_MAX:      # drop oldest
            for k in list(_SERVITOR_REGISTRY)[:len(_SERVITOR_REGISTRY) - _SERVITOR_REG_MAX]:
                _SERVITOR_REGISTRY.pop(k, None)


def servitor_correlate(text):
    """The label registered for the payload token inside `text` (a host, target or
    raw interaction), or '' when none — i.e. what request caused this interaction.
    Tries the extracted token first, then substring-scans registered tokens, so it
    works whether the token rode in a subdomain or a URL path."""
    hay = (text or '').lower()
    if not hay:
        return ''
    tok = servitor_token_of(hay)
    with _SERVITOR_REG_LOCK:
        if tok and tok in _SERVITOR_REGISTRY:
            return _SERVITOR_REGISTRY[tok]
        for k, v in _SERVITOR_REGISTRY.items():            # token as a substring
            if k and k in hay:
                return v
    return ''


# ─────────────────────────────────────────────
# Minimal DNS (parse a query, answer with an A record) — no dnspython needed
# ─────────────────────────────────────────────
def _dns_decode_name(data, offset):
    """Decode a DNS name starting at `offset`; returns (name, next_offset). Stops
    at a root label or a compression pointer (we only need the queried name)."""
    labels = []
    n = 0
    while offset < len(data) and n < 128:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:               # compression pointer — stop
            offset += 2
            break
        offset += 1
        labels.append(data[offset:offset + length].decode('latin-1', 'replace'))
        offset += length
        n += 1
    return '.'.join(labels), offset


def _dns_parse(data):
    """(qname, qtype) from a raw DNS query packet, or ('', None) when malformed."""
    if len(data) < 12:
        return '', None
    try:
        qname, off = _dns_decode_name(data, 12)
        qtype = struct.unpack('>H', data[off:off + 2])[0] if off + 2 <= len(data) else None
        return qname, qtype
    except Exception:
        dbg_exc('dns query parse failed', cat='oast')
        return '', None


def _dns_response(data, answer_ip):
    """A standard DNS response echoing the question and (for an A query) adding one
    A record pointing at `answer_ip`, so a follow-up HTTP callback can land."""
    tid = data[:2]
    qname, off = _dns_decode_name(data, 12)
    qend = off + 4                                       # qtype(2) + qclass(2)
    question = data[12:qend]
    qtype = struct.unpack('>H', data[off:off + 2])[0] if off + 2 <= len(data) else 1
    ancount = 1 if (qtype == 1 and answer_ip) else 0
    header = tid + b'\x81\x80' + struct.pack('>HHHH', 1, ancount, 0, 0)
    resp = header + question
    if ancount:
        try:
            packed = socket.inet_aton(answer_ip)
        except OSError:
            packed = b'\x7f\x00\x00\x01'
        resp += b'\xc0\x0c' + struct.pack('>HHI', 1, 1, 30) + struct.pack('>H', 4) + packed
    return resp


class _DNSCapture(threading.Thread):
    """UDP DNS server that logs every queried name (which carries the token and any
    exfiltrated subdomain data) and answers A queries with our address."""

    def __init__(self, bind, port, answer_ip, on_hit):
        super().__init__(daemon=True)
        self._on_hit = on_hit
        self._answer_ip = answer_ip
        self._running = True
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind or '0.0.0.0', port))

    def run(self):
        while self._running:
            try:
                data, addr = self.sock.recvfrom(1500)
            except OSError:
                break
            qname, qtype = _dns_parse(data)
            if qname:
                raw = 'DNS query\nName: %s\nType: %s\nFrom: %s' % (
                    qname, {1: 'A', 28: 'AAAA'}.get(qtype, qtype), addr[0])
                try:
                    self._on_hit('dns', qname, addr[0], raw=raw,
                                 reply='A %s' % self._answer_ip)
                except Exception:
                    dbg_exc('dns on_hit callback failed', cat='oast')
            try:
                self.sock.sendto(_dns_response(data, self._answer_ip), addr)
            except OSError:
                dbg('dns response send failed', cat='oast')

    def stop(self):
        self._running = False
        try:
            self.sock.close()
        except OSError:
            dbg('dns socket close failed', cat='oast')


# ─────────────────────────────────────────────
# HTTP / HTTPS capture (also serves the VPS poll endpoint)
# ─────────────────────────────────────────────
_SERVITOR_POLL_PATH = '/__servitor_poll__'


class _CaptureHandler(BaseHTTPRequestHandler):
    """Logs every inbound HTTP(S) request to the store and replies 200. The
    reserved path /__servitor_poll__?token=… instead returns the store as JSON (the
    channel the local popup uses to read a VPS-hosted server). Silent logging."""
    server_version = 'mitmagick-servitor'
    protocol_version = 'HTTP/1.1'

    def _poll_token(self):
        return getattr(self.server, '_poll_token', '')

    def _serve_poll(self):
        from urllib.parse import urlparse, parse_qs
        q = parse_qs(urlparse(self.path).query)
        token = (q.get('token') or [''])[0]
        if not self._poll_token() or token != self._poll_token():
            self.send_response(403)
            self.end_headers()
            return
        try:
            since = int((q.get('since') or ['0'])[0])
        except ValueError:
            since = 0
        items = self.server._store.since(since)
        body = json.dumps({'items': items}).encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        if self.path.split('?', 1)[0] == _SERVITOR_POLL_PATH:
            try:
                self._serve_poll()
            except Exception:
                dbg_exc('servitor poll endpoint failed', cat='oast')
                try:
                    self.send_response(500)
                    self.end_headers()
                except Exception:
                    dbg_exc('servitor poll 500 send failed', cat='oast')
            return
        length = int(self.headers.get('Content-Length', 0) or 0)
        body = self.rfile.read(length) if length else b''
        scheme = 'https' if getattr(self.server, '_is_tls', False) else 'http'
        raw = '%s %s %s\r\n%s\r\n%s' % (
            self.command, self.path, self.request_version,
            self.headers, body.decode('latin-1', 'replace'))
        host = self.headers.get('Host', '') or self.server.server_address[0]
        # Exploit Server: when enabled and the path matches, serve the attacker
        # page (status + headers + body) instead of the capture default. The hit
        # is logged either way, so the interactions table doubles as the access
        # log. Config is read live so popup edits apply without a restart.
        servitor = getattr(self.server, '_servitor', None)
        ex = None
        try:
            ex = servitor.exploit_config() if servitor is not None else None
        except Exception:
            dbg_exc('reading exploit config', cat='oast')
            ex = None
        serving = bool(ex and ex['enabled']
                       and (not ex['path']
                            or self.path.split('?', 1)[0] == ex['path']))
        reply = 'HTTP/1.1 %d (exploit)' % ex['status'] if serving \
            else 'HTTP/1.1 200 OK'
        try:
            self.server._on_hit(scheme, host + self.path, self.client_address[0],
                                raw=raw, host=host, reply=reply)
        except Exception:
            dbg_exc('http on_hit callback failed', cat='oast', scheme=scheme)
        if serving:
            self._serve_exploit(ex)
            return
        payload = b'OK'
        try:
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(payload)
        except Exception:
            dbg('http capture reply send failed', cat='oast')

    def _serve_exploit(self, ex):
        """Serve the configured Exploit Server response: user status + headers
        (one `Name: value` per line) + body. Content-Type defaults to text/html
        and Content-Length is filled in, unless the user set them."""
        body = (ex['body'] or '').encode('utf-8', 'replace')
        try:
            self.send_response(int(ex['status']) or 200)
            sent_ct = sent_cl = False
            for line in (ex['headers'] or '').splitlines():
                line = line.strip()
                if not line or ':' not in line:
                    continue
                name, val = line.split(':', 1)
                name, val = name.strip(), val.strip()
                if not name:
                    continue
                low = name.lower()
                sent_ct = sent_ct or low == 'content-type'
                sent_cl = sent_cl or low == 'content-length'
                self.send_header(name, val)
            if not sent_ct:
                self.send_header('Content-Type', 'text/html; charset=utf-8')
            if not sent_cl:
                self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(body)
        except Exception:
            dbg_exc('serving exploit response failed', cat='oast')

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _handle
    do_OPTIONS = do_PATCH = _handle

    def log_message(self, *a):
        pass


# ─────────────────────────────────────────────
# Interaction store
# ─────────────────────────────────────────────
class ServitorStore:
    """Thread-safe ring of captured interactions. Each is a dict: id, kind
    (dns/http/https), target (full host/name hit), remote (source IP), raw (the
    inbound request text), reply (what we answered), time (epoch)."""

    def __init__(self):
        self._items = []
        self._lock = threading.Lock()
        self._seq = 0

    def add(self, kind, target, remote, raw='', reply='', host='', ts=None):
        with self._lock:
            self._seq += 1
            rec = {'id': self._seq, 'kind': kind, 'target': target or host,
                   'host': host or target, 'remote': remote, 'raw': raw,
                   'reply': reply, 'time': ts if ts is not None else time.time()}
            self._items.append(rec)
            if len(self._items) > _SERVITOR_MAX:
                del self._items[:len(self._items) - _SERVITOR_MAX]
            return rec

    def snapshot(self):
        with self._lock:
            return list(self._items)

    def since(self, after_id):
        with self._lock:
            return [dict(r) for r in self._items if r['id'] > after_id]

    def clear(self):
        with self._lock:
            self._items = []


# ─────────────────────────────────────────────
# The server — owns the store, the listeners (local) or the poller (vps)
# ─────────────────────────────────────────────
class ServitorServer:
    """Runs the Servitor. Config comes live from settings on each (re)start.
    `mint()` works whether or not listeners are running (minting is just string
    building); the listeners only capture. Local mode binds DNS/HTTP/HTTPS; VPS
    mode polls the user's remote server into the same store."""

    def __init__(self):
        self.store = ServitorStore()
        self._lock = threading.Lock()
        self._http = self._https = self._dns = None
        self._poller = None
        self._poll_stop = None
        self._ca = None
        self.running = False
        self.last_error = ''
        self.notes = []

    # ---- config ----
    def _settings(self):
        src = None
        try:
            src = _live_settings(None)
        except Exception:
            dbg('live settings unavailable', cat='oast')
            src = None
        if src is None:
            try:
                src = load_settings()
            except Exception:
                dbg_exc('loading settings for servitor', cat='oast')
                src = {}
        return src or {}

    def config(self):
        s = self._settings()

        def _int(k, d):
            try:
                return int(s.get(k, d) or d)
            except (TypeError, ValueError):
                return d
        return {
            'mode': s.get('servitor_mode', 'local') or 'local',
            'bind_ip': (s.get('servitor_bind_ip', '') or '').strip() or servitor_lan_ip(),
            'http_port': _int('servitor_http_port', 8000),
            'https_port': _int('servitor_https_port', 8443),
            'dns_port': _int('servitor_dns_port', 53),
            'dns_enabled': bool(s.get('servitor_dns_enabled', True)),
            'https_enabled': bool(s.get('servitor_https_enabled', True)),
            'domains': list(s.get('servitor_domains', []) or []),
            'active': (s.get('servitor_active_domain', '') or '').strip(),
            'vps_url': (s.get('servitor_vps_url', '') or '').strip(),
            'vps_token': (s.get('servitor_vps_token', '') or '').strip(),
        }

    def exploit_config(self):
        """The Exploit Server response the HTTP(S) listener serves: when enabled,
        a request to `path` gets `status` + `headers` + `body` (attacker page)
        instead of the capture default. Read live, so popup edits take effect
        without a restart. Interactions are still logged (the access log)."""
        s = self._settings()
        try:
            status = int(s.get('servitor_exploit_status', 200) or 200)
        except (TypeError, ValueError):
            status = 200
        path = (s.get('servitor_exploit_path', '') or '').strip()
        if path and not path.startswith('/'):
            path = '/' + path
        return {
            'enabled': bool(s.get('servitor_exploit_enabled', False)),
            'path': path,
            'status': status,
            'headers': s.get('servitor_exploit_headers', '') or '',
            'body': s.get('servitor_exploit_body', '') or '',
        }

    def active_base(self, cfg=None):
        """The base domain/address new payloads are minted against."""
        cfg = cfg or self.config()
        if cfg['active']:
            return cfg['active']
        if cfg['domains']:
            return cfg['domains'][0]
        if cfg['mode'] == 'vps' and cfg['vps_url']:
            from urllib.parse import urlparse
            return urlparse(cfg['vps_url']).hostname or cfg['vps_url']
        return '%s:%d' % (cfg['bind_ip'], cfg['http_port'])

    def mint(self, base=None):
        """A fresh (token, payload_host). Does not require the server to be running."""
        token = servitor_mint_token()
        base = base if base is not None else self.active_base()
        host = servitor_host_for(base, token)
        dbg_info('servitor payload minted', cat='oast', token=token)
        return token, host

    def status_line(self):
        cfg = self.config()
        if cfg['mode'] == 'vps':
            where = cfg['vps_url'] or '(no VPS URL set)'
            run = 'polling' if self.running else 'stopped'
            return 'VPS · %s · %s' % (where, run)
        bits = []
        if self.running:
            bits.append('HTTP %s:%d' % (cfg['bind_ip'], cfg['http_port']))
            if self._https:
                bits.append('HTTPS:%d' % cfg['https_port'])
            if self._dns:
                bits.append('DNS:%d' % cfg['dns_port'])
        return 'Local · %s · %s' % (cfg['bind_ip'],
                                    (', '.join(bits) if self.running else 'stopped'))

    # ---- lifecycle ----
    def _record(self, kind, target, remote, raw='', reply='', host='', ts=None):
        dbg_info('servitor interaction captured', cat='oast', kind=kind,
                 source=remote, token=servitor_token_of(target or host or ''),
                 raw_len=len(raw or ''))
        self.store.add(kind, target, remote, raw=raw, reply=reply, host=host, ts=ts)

    def start(self):
        with self._lock:
            if self.running:
                return True
            cfg = self.config()
            self.last_error = ''
            self.notes = []
            dbg_info('servitor starting', cat='oast', mode=cfg['mode'])
            try:
                if cfg['mode'] == 'vps':
                    self._start_poller(cfg)
                else:
                    self._start_listeners(cfg)
                self.running = True
                dbg_ok('servitor started', cat='oast', mode=cfg['mode'])
                return True
            except Exception as e:
                dbg_exc('servitor start failed', cat='oast', mode=cfg['mode'])
                self.last_error = str(e)
                self._shutdown()
                return False

    def _start_listeners(self, cfg):
        # HTTP (the essential channel) — a hard failure here aborts the start.
        httpd = ThreadingHTTPServer(('0.0.0.0', cfg['http_port']), _CaptureHandler)
        httpd._on_hit = self._record
        httpd._store = self.store
        httpd._poll_token = cfg['vps_token']
        httpd._servitor = self
        httpd._is_tls = False
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self._http = httpd
        dbg_ok('servitor HTTP listener bound', cat='oast',
               port=cfg['http_port'])
        # HTTPS — best-effort (needs cryptography + the proxy CA).
        if cfg['https_enabled']:
            try:
                if self._ca is None:
                    self._ca = ProxyCA()
                if self._ca.available():
                    base = self.active_base(cfg)
                    host = base.split(':', 1)[0].split('/', 1)[0] or 'servitor.local'
                    ctx = self._ca.context_for(host)
                    tlsd = ThreadingHTTPServer(('0.0.0.0', cfg['https_port']),
                                               _CaptureHandler)
                    tlsd.socket = ctx.wrap_socket(tlsd.socket, server_side=True)
                    tlsd._on_hit = self._record
                    tlsd._store = self.store
                    tlsd._poll_token = cfg['vps_token']
                    tlsd._servitor = self
                    tlsd._is_tls = True
                    threading.Thread(target=tlsd.serve_forever, daemon=True).start()
                    self._https = tlsd
                    dbg_ok('servitor HTTPS listener bound', cat='oast',
                           port=cfg['https_port'])
                else:
                    dbg_warn('servitor HTTPS off: CA unavailable', cat='oast')
                    self.notes.append('HTTPS off: cryptography/CA unavailable.')
            except Exception as e:
                dbg_exc('servitor HTTPS listener failed', cat='oast',
                        port=cfg['https_port'])
                self.notes.append('HTTPS listener failed: %s' % e)
        # DNS — best-effort (port 53 usually needs privilege).
        if cfg['dns_enabled']:
            try:
                dns = _DNSCapture('0.0.0.0', cfg['dns_port'], cfg['bind_ip'],
                                  self._record)
                dns.start()
                self._dns = dns
                dbg_ok('servitor DNS listener bound', cat='oast',
                       port=cfg['dns_port'])
            except PermissionError:
                dbg_warn('servitor DNS off: port needs privilege', cat='oast',
                         port=cfg['dns_port'])
                self.notes.append('DNS off: port %d needs root (run with '
                                  'privilege or set a high servitor_dns_port).'
                                  % cfg['dns_port'])
            except Exception as e:
                dbg_exc('servitor DNS listener failed', cat='oast',
                        port=cfg['dns_port'])
                self.notes.append('DNS listener failed: %s' % e)

    def _start_poller(self, cfg):
        if not cfg['vps_url']:
            raise RuntimeError('VPS mode needs servitor_vps_url set.')
        stop = threading.Event()
        self._poll_stop = stop

        def loop():
            cursor = 0
            base = cfg['vps_url'].rstrip('/') + _SERVITOR_POLL_PATH
            while not stop.is_set():
                try:
                    url = '%s?token=%s&since=%d' % (
                        base, urllib.parse.quote(cfg['vps_token']), cursor)
                    with urllib.request.urlopen(url, timeout=10) as r:
                        data = json.loads(r.read().decode('utf-8'))
                    items = data.get('items', [])
                    for it in items:
                        cursor = max(cursor, int(it.get('id', 0)))
                        self.store.add(it.get('kind', 'http'), it.get('target', ''),
                                       it.get('remote', ''), raw=it.get('raw', ''),
                                       reply=it.get('reply', ''),
                                       host=it.get('host', ''), ts=it.get('time'))
                    if items:
                        dbg_ok('servitor vps poll', cat='oast', items=len(items),
                               cursor=cursor)
                except Exception as e:
                    # A urllib HTTPError 403 here = bad/absent poll token (auth
                    # failure); its type/message lands in the err= field.
                    dbg_warn('servitor vps poll failed', cat='oast', err=e)
                    self.last_error = 'poll: %s' % e
                stop.wait(3.0)
        import urllib.parse            # noqa: F401 (used above)
        dbg_info('servitor vps poller started', cat='oast')
        self._poller = threading.Thread(target=loop, daemon=True)
        self._poller.start()

    def _shutdown(self):
        for srv in (self._http, self._https):
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    dbg_exc('servitor listener shutdown failed', cat='oast')
        if self._dns is not None:
            self._dns.stop()
        if self._poll_stop is not None:
            self._poll_stop.set()
        self._http = self._https = self._dns = self._poller = self._poll_stop = None

    def stop(self):
        with self._lock:
            self._shutdown()
            self.running = False
            dbg_info('servitor stopped', cat='oast')

    def poll_once(self):
        """Nudge: in VPS mode the poller runs on its own; this is a no-op hook kept
        for the popup's 'Poll now' affordance (the background loop is 3s)."""
        return self.running


_SERVITOR_SERVER = None


def servitor_server():
    """The process-wide ServitorServer singleton (lazily created)."""
    global _SERVITOR_SERVER
    if _SERVITOR_SERVER is None:
        _SERVITOR_SERVER = ServitorServer()
    return _SERVITOR_SERVER


# ─────────────────────────────────────────────
# The Servitor popup — History-style, proxy req/resp panes
# ─────────────────────────────────────────────
class ServitorDialog(tk.Toplevel):
    """Watch and read OAST interactions. Left: a table of captured hits; right:
    the proxy's request/response panes showing what the target sent us and what we
    answered. Its Options ▾ (top-right, also on right-click) carries the server
    config (local/VPS, manage domains, start/stop, new payload, clear) plus the
    shared Encode/Decode · Sign · Crack toolkit and clipboard."""

    _COLS = (('id', '#', 56), ('kind', 'Type', 72), ('target', 'Target', 360),
             ('remote', 'Source', 140), ('req_hdr', 'Req. Hdr', 90),
             ('resp_hdr', 'Resp. Hdr', 94), ('time', 'Time', 92))
    _min_size = (900, 620)

    def __init__(self, parent, app=None):
        super().__init__(parent, bg=C['bg'])
        self.app = app
        self.srv = servitor_server()
        self._seen_id = 0
        self._tick_job = None
        self._hidden_cols = set()        # columns hidden via View ▸ Columns
        self.title('Servitor (OAST)')
        self.configure(bg=C['bg'])
        self.geometry('1080x860')
        remember_popup_geometry(self, 'ServitorDialog')
        try:
            track_monitor_minsize(self, lambda _m: self._min_size)
        except Exception:
            pass
        self._build()
        self._refresh_status()
        self._reload()
        self._schedule_tick()
        self.protocol('WM_DELETE_WINDOW', self._on_close)

    # ---- layout ----
    def _build(self):
        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(side='top', fill='x', padx=6, pady=(6, 2))
        # Extreme left, in order: Start, Stop (Fuzzer-style — green/red, the
        # inactive one disabled), then the status box (green ✓ running, red ✗
        # error, orange ⏻ idle). The old text status line is gone; its state
        # goes to the session log instead.
        self._start_btn = Btn(bar, text='Start', width=8, command=self._start,
                              bg=C['go_bg'], fg=C['action_fg'])
        self._start_btn.pack(side='left')
        self._stop_btn = Btn(bar, text='Stop', width=8, command=self._stop,
                             bg=C['stop_bg'], fg=C['action_fg'], state='disabled')
        self._stop_btn.pack(side='left', padx=4)
        self._status_box = StatusBox(bar, size=18)
        self._status_box.pack(side='left', padx=(2, 0))
        # Options ▾ at the far right — config + shared toolkit + clipboard.
        self._opt_btn = build_codec_menus(
            bar, lambda: [self.req_head_txt, self.req_body_txt,
                          self.resp_head_txt, self.resp_body_txt],
            side='right', show_media=False, crlf=False, body_sides=(),
            extra_items=self._config_items, do_pack=True)
        Btn(bar, text='New payload', command=self._new_payload).pack(
            side='right', padx=(0, 6))

        body = tk.Frame(self, bg=C['bg'])
        body.pack(side='top', fill='both', expand=True, padx=6, pady=(0, 6))
        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1, uniform='c')
        body.columnconfigure(1, weight=1, uniform='c')

        # Left: a caption line (aligns with the panes' caption line), then the
        # interactions table below it — the History popup's layout.
        lwrap = tk.Frame(body, bg=C['bg'])
        lwrap.grid(row=0, column=0, sticky='nsew', padx=(0, 3))
        lwrap.rowconfigure(1, weight=1)
        lwrap.columnconfigure(0, weight=1)
        tk.Label(lwrap, text='Interactions', bg=C['bg'],
                 font=C['font_b']).grid(row=0, column=0, sticky='w', pady=(0, 2))
        hbox = tk.Frame(lwrap, relief='sunken', bd=2, bg=C['window'])
        hbox.grid(row=1, column=0, sticky='nsew')
        hbox.rowconfigure(0, weight=1)
        hbox.columnconfigure(0, weight=1)
        cols = tuple(c[0] for c in self._COLS)
        self.tree = ttk.Treeview(hbox, columns=cols, show='headings',
                                 selectmode='browse', height=15)
        for cid, txt, w in self._COLS:
            self.tree.heading(cid, text=txt)
            self.tree.column(cid, width=w, anchor='w',
                             stretch=(cid == 'target'))
        vsb = tk.Scrollbar(lwrap, orient='vertical', command=self.tree.yview)
        hsb = tk.Scrollbar(lwrap, orient='horizontal', command=self.tree.xview)
        self.tree.config(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree.grid(row=0, column=0, sticky='nsew')   # inside hbox (weighted row 0)
        vsb.grid(row=1, column=1, sticky='ns')           # in lwrap, beside hbox
        hsb.grid(row=2, column=0, sticky='ew')           # in lwrap, below hbox
        self.tree.bind('<<TreeviewSelect>>', self._on_select)
        # Esc clears the selection AND the req/resp boxes (like the Node Inspector)
        bind_escape_deselect(self.tree, on_clear=lambda: self._show(None))
        self.tree.bind('<Button-3>', lambda e: self._opt_btn.open_menu(
            e.x_root, e.y_root) or 'break')

        # Right: correlation line and the shared proxy request/response panes
        # (read-only).
        right = tk.Frame(body, bg=C['bg'])
        right.grid(row=0, column=1, sticky='nsew', padx=(3, 0))
        right.rowconfigure(1, weight=1)
        right.columnconfigure(0, weight=1)
        self._corr = tk.Label(right, text='', bg=C['bg'], fg=C['black'],
                              font=C['font_b'], anchor='w')
        self._corr.grid(row=0, column=0, sticky='ew', pady=(0, 2))
        rcont, self.req_head_txt, self.req_body_txt, self.resp_head_txt, \
            self.resp_body_txt = _build_req_resp_fixed(
                right, req_label='Request Headers', resp_label='Response Headers',
                body_label='Request Body', resp_body_label='Response Body',
                req_editable=False, resp_editable=False, media=True)
        rcont.grid(row=1, column=0, sticky='nsew')
        self._view_conts = [rcont]      # Options ▾ ▸ Reset view re-centres these
        bind_rightclick_menu(rcont, lambda x, y: self._opt_btn.open_menu(x, y))
        # Options ▾ ▸ Search, on the clicked widget: in the table, Search looks
        # inside the selected interaction(s) and Search all inside every one
        # (request + reply, the hits shown in the boxes); in a box, Search is
        # that box and Search all all four.
        self._sel_text_ctl = TextSearchController(
            lambda: [self.req_head_txt, self.req_body_txt,
                     self.resp_head_txt, self.resp_body_txt])
        self.search_hub = SearchHub(
            self,
            groups=[lambda: [self.req_head_txt, self.req_body_txt,
                             self.resp_head_txt, self.resp_body_txt]],
            tables={self.tree: tree_rows_spec(
                self.tree,
                text=lambda rid: self._search_haystack(
                    self._record_by_id(rid) or {}),
                load=lambda _rid: self._on_select(),
                text_ctl=self._sel_text_ctl)})

        # Bottom section: the Exploit Server — set what the HTTP(S) listener
        # serves (interactions table above stays the access log).
        expf = tk.Frame(self, bg=C['bg'])
        expf.pack(side='bottom', fill='x', padx=6, pady=(0, 6))
        self._build_exploit_section(expf)

    # ---- Exploit Server section (bottom of the popup) ----
    def _build_exploit_section(self, f):
        """Text boxes for the attacker page the listener serves (a classic OAST attacker page):
        a path + status + response headers + response body, with Store to apply
        and a copyable public URL. The interactions table is the access log."""
        ex = self.srv.exploit_config()
        f.columnconfigure(1, weight=1)
        f.rowconfigure(2, weight=1)            # the headers/body split grows

        # Row 0: enable · path · status · Store · Copy URL
        ctl = tk.Frame(f, bg=C['bg'])
        ctl.grid(row=0, column=0, columnspan=2, sticky='ew', pady=(6, 2))
        self._ex_enabled = tk.BooleanVar(value=ex['enabled'])
        tk.Checkbutton(ctl, text='Serve exploit', variable=self._ex_enabled,
                       bg=C['bg'], activebackground=C['bg'],
                       selectcolor=C['window'], highlightthickness=0,
                       takefocus=0, font=C['font'], anchor='w',
                       command=lambda: _servitor_set('servitor_exploit_enabled',
                                                   bool(self._ex_enabled.get()))
                       ).pack(side='left')
        tk.Label(ctl, text='Path:', bg=C['bg'], fg=C['black'],
                 font=C['font']).pack(side='left', padx=(10, 2))
        self._ex_path = Entry95(ctl, width=18)
        self._ex_path.insert(0, ex['path'])
        self._ex_path.pack(side='left')
        tk.Label(ctl, text='Status:', bg=C['bg'], fg=C['black'],
                 font=C['font']).pack(side='left', padx=(10, 2))
        self._ex_status = Entry95(ctl, width=5)
        self._ex_status.insert(0, str(ex['status']))
        self._ex_status.pack(side='left')
        Btn(ctl, text='Store', width=7, command=self._store_exploit).pack(
            side='left', padx=(10, 0))
        Btn(ctl, text='Copy URL', width=9, command=self._copy_exploit_url).pack(
            side='left', padx=(4, 0))

        # Row 1: the public URL it is served at.
        self._ex_url = tk.Label(f, text='', bg=C['bg'], fg=C['accent'],
                                font=C['font'], anchor='w')
        self._ex_url.grid(row=1, column=0, columnspan=2, sticky='ew', pady=(0, 4))

        # Row 2: response headers over response body, split by a draggable sash
        # (the Chicago-95 paned window — drag the bar to rebalance the two boxes).
        pw = _paned(f, 'vertical')
        pw.grid(row=2, column=0, columnspan=2, sticky='nsew')

        def _pane(label, height):
            p = tk.Frame(pw, bg=C['bg'])
            p.rowconfigure(1, weight=1)
            p.columnconfigure(0, weight=1)
            tk.Label(p, text=label, bg=C['bg'], fg=C['black'], font=C['font_b'],
                     anchor='w').grid(row=0, column=0, sticky='w')
            box = tk.Frame(p, bg=C['bg'])
            box.grid(row=1, column=0, sticky='nsew', pady=(0, 2))
            return p, dual_scrollbars(
                Text95(box, width=70, height=height, wrap='none'))

        hp, self._ex_headers = _pane('Response headers:', 4)
        bp, self._ex_body = _pane('Response body:', 12)
        pw.add(hp, minsize=48, stretch='always')
        pw.add(bp, minsize=80, stretch='always')
        self._ex_headers.insert('1.0', ex['headers'])
        self._ex_body.insert('1.0', ex['body'])
        self._refresh_exploit_url()

    def _exploit_url(self):
        ex = self.srv.exploit_config()
        base = self.srv.active_base()
        return 'http://%s%s' % (base, ex['path'] or '/')

    def _refresh_exploit_url(self):
        try:
            self._ex_url.config(text='Serving at:  %s' % self._exploit_url())
        except Exception:
            pass

    def _store_exploit(self):
        """Persist the Exploit Server fields; applies live (no restart)."""
        status = (self._ex_status.get() or '').strip()
        try:
            status = int(status)
        except ValueError:
            status = 200
        _servitor_set('servitor_exploit_enabled', bool(self._ex_enabled.get()))
        _servitor_set('servitor_exploit_path', (self._ex_path.get() or '').strip())
        _servitor_set('servitor_exploit_status', status)
        _servitor_set('servitor_exploit_headers',
                    self._ex_headers.get('1.0', 'end-1c'))
        _servitor_set('servitor_exploit_body',
                    self._ex_body.get('1.0', 'end-1c'))
        self._refresh_exploit_url()
        log_event('Servitor exploit stored — %s' % self._exploit_url())

    def _copy_exploit_url(self):
        try:
            self.clipboard_clear()
            self.clipboard_append(self._exploit_url())
            log_event('Servitor exploit URL copied — %s' % self._exploit_url())
        except Exception:
            pass

    # ---- Options ▾ config section ----
    def _config_items(self):
        cfg = self.srv.config()
        local = cfg['mode'] != 'vps'
        rows = [
            (divider('Server'), None),
            (('● ' if local else '○ ') + 'Use local server',
             lambda: self._set_mode('local')),
            (('● ' if not local else '○ ') + 'Use VPS server',
             lambda: self._set_mode('vps')),
            ('Stop' if self.srv.running else 'Start',
             self._stop if self.srv.running else self._start),
        ]
        if not local:
            rows.append(('Set VPS URL / token…', self._set_vps))
            rows.append(('Poll now', self._poll_now))
        rows += [
            (divider('Domains'), None),
            ('Create domain…', self._create_domain),
            ('Edit domain…', self._edit_domain),
            ('Delete domain…', self._delete_domain),
            ('New payload (copy)', self._new_payload),
            (divider('Interactions'), None),
            ('Clear interactions', self._clear),
        ]
        # View ▸ Columns ▸ — pick which table columns show. (standard_menu_order
        # places the View section before Interactions.) Skipped on a bare instance
        # with no table built yet (the menu-order test).
        tree = getattr(self, 'tree', None)
        if tree is not None:
            rows.append((divider('View'), None))
            rows.append(('Reset view', self._reset_view))
            rows += column_menu_rows(
                tree, [(c, l) for c, l, _w in self._COLS],
                self._hidden_cols, reopen=self._opt_btn.open_menu)
        hub = getattr(self, 'search_hub', None)
        if hub is not None:
            rows += hub.rows()
        return rows

    def _reset_view(self):
        """Options ▾ ▸ View ▸ Reset view — re-centre the request/response
        resize bars (sashes) back to the middle."""
        _reset_view_conts(getattr(self, '_view_conts', ()))

    # ---- actions ----
    def _start(self):
        if self.srv.running:
            return
        if self.srv.start():
            log_event('Servitor started — %s' % self.srv.status_line())
        else:
            log_event('Servitor: could not start — %s'
                      % (self.srv.last_error or 'unknown error'))
            messagebox.showerror('Servitor',
                                 'Could not start: %s' % (self.srv.last_error
                                                          or 'unknown error'))
        for note in self.srv.notes:
            log_event('Servitor: %s' % note)
        if self.srv.notes:
            messagebox.showinfo('Servitor', '\n'.join(self.srv.notes))
        self._refresh_status()

    def _stop(self):
        if self.srv.running:
            self.srv.stop()
            log_event('Servitor stopped.')
        self._refresh_status()

    def _set_mode(self, mode):
        _servitor_set('servitor_mode', mode, self)
        if self.srv.running:
            self.srv.stop()
        self._refresh_status()

    def _set_vps(self):
        cfg = self.srv.config()
        url = _servitor_prompt(self, 'VPS Servitor URL (http[s]://host[:port])',
                             cfg['vps_url'])
        if url is None:
            return
        tok = _servitor_prompt(self, 'VPS poll token (shared secret)', cfg['vps_token'])
        if tok is None:
            return
        _servitor_set('servitor_vps_url', url.strip(), self)
        _servitor_set('servitor_vps_token', tok.strip(), self)
        self._refresh_status()

    def _poll_now(self):
        self.srv.poll_once()
        self._reload()

    def _domains(self):
        return list(self.srv.config()['domains'])

    def _create_domain(self):
        val = _servitor_prompt(self, 'New base domain or ip:port\n'
                             '(e.g. oob.example.com  or  192.168.1.50:8000)', '')
        if not val:
            return
        val = val.strip()
        doms = self._domains()
        if val and val not in doms:
            doms.append(val)
            _servitor_set('servitor_domains', doms, self)
            _servitor_set('servitor_active_domain', val, self)
        self._refresh_status()

    def _edit_domain(self):
        doms = self._domains()
        if not doms:
            messagebox.showinfo('Servitor', 'No domains yet — Create domain first.')
            return
        cur = self.srv.config()['active'] or doms[0]
        new = _servitor_prompt(self, 'Edit base domain', cur)
        if not new:
            return
        new = new.strip()
        doms = [new if d == cur else d for d in doms]
        _servitor_set('servitor_domains', doms, self)
        _servitor_set('servitor_active_domain', new, self)
        self._refresh_status()

    def _delete_domain(self):
        doms = self._domains()
        if not doms:
            return
        cur = self.srv.config()['active'] or doms[0]
        if not messagebox.askyesno('Servitor', 'Delete base domain:\n%s ?' % cur):
            return
        doms = [d for d in doms if d != cur]
        _servitor_set('servitor_domains', doms, self)
        _servitor_set('servitor_active_domain', doms[0] if doms else '', self)
        self._refresh_status()

    def _new_payload(self):
        token, host = self.srv.mint()
        try:
            self.clipboard_clear()
            self.clipboard_append(host)
        except tk.TclError:
            pass
        log_event('Servitor payload (copied to clipboard): %s' % host)

    def _clear(self):
        self.srv.store.clear()
        self._seen_id = 0
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self._show(None)

    # ---- live table ----
    def _refresh_status(self):
        # Fuzzer behaviour: the inactive button is disabled. Status box:
        # ✓ running / ✗ error / ⏻ idle.
        if self.srv.running:
            self._start_btn.config(state='disabled')
            self._stop_btn.config(state='normal')
            self._status_box.success()
        else:
            self._start_btn.config(state='normal')
            self._stop_btn.config(state='disabled')
            if self.srv.last_error:
                self._status_box.fail()
            else:
                self._status_box.off()

    def _schedule_tick(self):
        self._tick_job = self.after(1000, self._tick)

    def _tick(self):
        if not self.winfo_exists():
            return
        self._reload()
        self._refresh_status()
        self._schedule_tick()

    def _reload(self):
        added = False
        for rec in self.srv.store.snapshot():
            if rec['id'] <= self._seen_id:
                continue
            added = True
            self._seen_id = rec['id']
            self.tree.insert('', 'end', iid=str(rec['id']), values=(
                rec['id'], rec['kind'].upper(), rec['target'][:300],
                rec['remote'],
                http_msg_sizes(rec.get('raw', ''))[0],      # req header bytes
                http_msg_sizes(rec.get('reply', ''))[0],    # resp header bytes
                time.strftime('%H:%M:%S', time.localtime(rec['time']))))
        if self.tree.get_children() and not self.tree.selection():
            self.tree.yview_moveto(1.0)
        # Keep an open Search popup's match set fresh as rows arrive.
        if added:
            hub = getattr(self, 'search_hub', None)
            if hub is not None:
                try:
                    hub.refresh()
                except Exception:
                    pass

    def _record_by_id(self, rid):
        for rec in self.srv.store.snapshot():
            if str(rec['id']) == rid:
                return rec
        return None

    def _on_select(self, _evt=None):
        sel = self.tree.selection()
        self._show(self._record_by_id(sel[0]) if sel else None)
        # Keep an open Search popup's hits on the freshly loaded boxes.
        hub = getattr(self, 'search_hub', None)
        if hub is not None:
            hub.rehighlight()

    def _show(self, rec):
        if rec is None:
            self._corr.configure(text='')
            self.req_head_txt.set_content('')
            self.resp_head_txt.set_content('')
            fill_body(self.req_body_txt, None, text='')
            fill_body(self.resp_body_txt, None, text='')
            return
        label = servitor_correlate('%s %s' % (rec.get('target', ''), rec.get('raw', '')))
        self._corr.configure(text=('Triggered by: %s' % label) if label
                             else 'Triggered by: (unregistered payload)')
        head, _sep, body = (rec.get('raw', '') or '').partition('\r\n\r\n')
        if not _sep:
            head, _sep, body = (rec.get('raw', '') or '').partition('\n\n')
        self.req_head_txt.set_content(head)
        fill_body(self.req_body_txt, None, text=body)
        self.resp_head_txt.set_content(rec.get('reply', ''))
        fill_body(self.resp_body_txt, None, text='')

    # ---- search (Options ▾ ▸ Search on the interactions table) ----
    @staticmethod
    def _search_haystack(rec):
        """Full-text search subject for an interaction: target + raw request +
        our reply."""
        return '%s\n%s\n%s' % (rec.get('target', ''), rec.get('raw', ''),
                               rec.get('reply', ''))

    def _on_close(self):
        if self._tick_job is not None:
            try:
                self.after_cancel(self._tick_job)
            except Exception:
                pass
        global _SERVITOR_WIN
        _SERVITOR_WIN = None
        self.destroy()


# ---- small helpers for the popup ----
def _servitor_set(key, value, win=None):
    """Persist a Servitor setting to the live app dict AND the settings file,
    mirroring settings.py's get_/set_ idiom."""
    try:
        live = _live_settings(None)
    except Exception:
        dbg('live settings unavailable for servitor set', cat='oast')
        live = None
    if live is not None:
        live[key] = value
    try:
        s = load_settings()
        s[key] = value
        save_settings(s)
    except Exception:
        dbg_exc('persisting servitor setting', cat='oast', key=key)


def _servitor_prompt(parent, text, initial=''):
    """A tiny modal string prompt (OK/Cancel). Returns the string, or None on
    cancel. Styled with the Chicago-95 palette; no external deps."""
    top = tk.Toplevel(parent, bg=C['bg'])
    top.title('Servitor')
    top.transient(parent)
    tk.Label(top, text=text, bg=C['bg'], fg=C['black'], font=C['font'],
             justify='left').pack(anchor='w', padx=10, pady=(10, 4))
    var = tk.StringVar(value=initial or '')
    ent = EditEntry95(top, textvariable=var, width=48) if 'EditEntry95' in globals() \
        else tk.Entry(top, textvariable=var, width=48)
    ent.pack(fill='x', padx=10)
    ent.focus_set()
    out = {'v': None}

    def ok(_e=None):
        out['v'] = var.get()
        top.destroy()

    def cancel(_e=None):
        top.destroy()
    row = tk.Frame(top, bg=C['bg'])
    row.pack(fill='x', padx=10, pady=10)
    Btn(row, text='OK', width=8, command=ok).pack(side='right')
    Btn(row, text='Cancel', width=8, command=cancel).pack(side='right', padx=(0, 6))
    top.bind('<Return>', ok)
    top.bind('<Escape>', cancel)
    top._esc_passthrough = True       # one-field prompt: Esc = Cancel
    try:
        top.grab_set()
    except tk.TclError:
        pass
    top.wait_window()
    return out['v']


_SERVITOR_WIN = None


def open_servitor(parent, app=None):
    """Open (or focus) the single Servitor popup."""
    global _SERVITOR_WIN
    if _SERVITOR_WIN is not None:
        try:
            if _SERVITOR_WIN.winfo_exists():
                _SERVITOR_WIN.lift()
                _SERVITOR_WIN.focus_force()
                return _SERVITOR_WIN
        except tk.TclError:
            pass
    _SERVITOR_WIN = ServitorDialog(parent, app)
    return _SERVITOR_WIN
