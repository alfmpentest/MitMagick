# ── mitmagick/proxy.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# Intercepting proxy (HTTP + HTTPS) — ZAP style
# ─────────────────────────────────────────────
import sys
import gzip
import zlib
import select

PROXY_CA_DIR  = SETTINGS_DIR / 'ca'
PROXY_CA_CERT = PROXY_CA_DIR / 'mitmagick-ca.crt'
PROXY_CA_KEY  = PROXY_CA_DIR / 'mitmagick-ca.key'
# Subject/issuer of the CA we mint and the certutil nickname we install it under.
PROXY_CA_CN  = 'MitMagick Proxy CA'
PROXY_CA_ORG = 'MitMagick'
# Where the CA lands in the system trust store (update-ca-certificates picks it
# up from here); Firefox reads it via security.enterprise_roots.enabled.
PROXY_CA_SYS_DST = Path('/usr/local/share/ca-certificates/mitmagick-ca.crt')

# Self-probe path: right after binding, the controller sends itself
# GET <prefix><nonce>; only OUR handler echoes the nonce. A different answer
# means another process owns the port (e.g. a second MitMagick, or something
# WSL port-forwarding put there), so traffic would never reach us.
PROXY_PROBE_PREFIX = '/__mitmagick_probe__/'


# ─────────────────────────────────────────────
# Platform helpers — locate a browser, and make the browser/OS trust the CA.
# MitMagick targets Linux (incl. WSL). Pure-ish (subprocess only), no Tk, so QA
# can test them with sys.platform / shutil.which / subprocess mocked.
# ─────────────────────────────────────────────
_BROWSER_CANDIDATES = {
    'firefox': {
        'which': ('firefox', 'firefox-esr'),
        'mac': ('/Applications/Firefox.app/Contents/MacOS/firefox',),
    },
    'chromium': {
        'which': ('chromium', 'chromium-browser', 'google-chrome', 'chrome',
                  'microsoft-edge'),
        'mac': ('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
                '/Applications/Chromium.app/Contents/MacOS/Chromium'),
    },
}


def _log_url(url) -> str:
    """A URL safe to put in a debug line: scheme/host/path kept, any query
    string replaced by its length (it may carry tokens). Never raises."""
    try:
        u = str(url or '')
        base, sep, query = u.partition('?')
        return f'{base}?<q:{len(query)}>' if sep else base
    except Exception:
        return '<url>'


def find_browser(kind) -> str | None:
    """Absolute path of a 'firefox' or 'chromium' (Chromium/Chrome/Edge) browser
    executable on PATH (plus the /Applications bundles on macOS), or None."""
    spec = _BROWSER_CANDIDATES.get(kind)
    if not spec:
        return None
    for name in spec['which']:
        found = shutil.which(name)
        if found:
            return found
    if sys.platform == 'darwin':
        for path in spec.get('mac', ()):
            if os.path.isfile(path):
                return path
    return None


def find_nss_certutil() -> str | None:
    """Mozilla NSS `certutil` (libnss3-tools), or None."""
    return shutil.which('certutil')


def install_ca_into_nss_profile(profile, path=None) -> bool:
    """Import the CA into a Firefox profile's NSS db with Mozilla certutil.
    False when NSS certutil is unavailable or the import fails."""
    certutil = find_nss_certutil()
    path = Path(path or PROXY_CA_CERT)
    if not certutil or not path.exists():
        dbg_warn('nss CA import skipped', cat='proxy',
                 has_certutil=bool(certutil), cert_exists=path.exists())
        return False
    try:
        dbg('importing CA into nss profile', cat='proxy', profile=str(profile))
        r = subprocess.run([certutil, '-A', '-n', PROXY_CA_CN,
                            '-t', 'C,,', '-i', str(path), '-d', f'sql:{profile}'],
                           check=False, capture_output=True, timeout=15)
        if r.returncode == 0:
            dbg_ok('CA imported into nss profile', cat='proxy',
                   profile=str(profile))
        else:
            dbg_warn('nss CA import non-zero exit', cat='proxy', rc=r.returncode)
        return r.returncode == 0
    except Exception:
        dbg_exc('nss CA import failed', cat='proxy', profile=str(profile))
        return False


def install_ca_linux_system(interactive=False) -> bool:
    """Copy the CA into the Linux system trust store + update-ca-certificates.
    Non-interactive: passwordless `sudo -n`, then pkexec (graphical prompt).
    interactive=True: pkexec, else plain sudo."""
    if not sys.platform.startswith('linux') or not PROXY_CA_CERT.exists():
        dbg_warn('linux system CA install skipped', cat='proxy',
                 platform=sys.platform, cert_exists=PROXY_CA_CERT.exists())
        return False
    cmd = (f'install -m644 "{PROXY_CA_CERT}" "{PROXY_CA_SYS_DST}" '
           '&& update-ca-certificates')
    runners = ([['pkexec', 'sh', '-c', cmd], ['sudo', 'sh', '-c', cmd]] if interactive
               else [['sudo', '-n', 'sh', '-c', cmd], ['pkexec', 'sh', '-c', cmd]])
    dbg_info('installing CA into linux system trust', cat='proxy',
             interactive=interactive)
    for runner in runners:
        if not shutil.which(runner[0]):
            dbg('CA install runner unavailable', cat='proxy', runner=runner[0])
            continue
        try:
            r = subprocess.run(runner, capture_output=True, timeout=120)
            if r.returncode == 0:
                dbg_ok('CA installed into linux system trust', cat='proxy',
                       runner=runner[0])
                return True
            dbg_warn('CA install runner non-zero exit', cat='proxy',
                     runner=runner[0], rc=r.returncode)
        except Exception:
            dbg_exc('CA install runner failed', cat='proxy', runner=runner[0])
    dbg_warn('CA install into system trust failed (all runners)', cat='proxy')
    return False


def ca_trusted_by_os() -> bool:
    """Is the CA already in the Linux system trust store (which Firefox reads
    via security.enterprise_roots.enabled)? False elsewhere — unknown."""
    if sys.platform.startswith('linux'):
        return PROXY_CA_SYS_DST.exists()
    return False


def install_ca_os_trust(interactive=False) -> bool:
    """Install the CA into the OS trust store: Linux → system store
    (sudo/pkexec); macOS → login keychain (`security add-trusted-cert`, one
    password prompt) only when interactive. Returns success."""
    if not PROXY_CA_CERT.exists():
        return False
    if sys.platform.startswith('linux'):
        return install_ca_linux_system(interactive=interactive)
    if sys.platform == 'darwin' and interactive:
        kc = Path.home() / 'Library' / 'Keychains' / 'login.keychain-db'
        try:
            dbg_info('installing CA into macOS login keychain', cat='proxy')
            r = subprocess.run(['security', 'add-trusted-cert', '-r', 'trustRoot',
                                '-k', str(kc), str(PROXY_CA_CERT)],
                               capture_output=True, timeout=180)
            if r.returncode == 0:
                dbg_ok('CA installed into macOS keychain', cat='proxy')
            else:
                dbg_warn('macOS CA install non-zero exit', cat='proxy',
                         rc=r.returncode)
            return r.returncode == 0
        except Exception:
            dbg_exc('macOS CA install failed', cat='proxy')
            return False
    return False


def ca_trust_hint(platform=None) -> str:
    """User-facing explanation + fix steps when MitMagick's Firefox can't be made
    to trust the CA (`platform` defaults to sys.platform)."""
    plat = platform or sys.platform
    head = ("MitMagick opens Firefox in its OWN profile (so your normal browsing "
            "is untouched); a CA imported into your everyday Firefox profile "
            "doesn't apply there. Until the MitMagick CA is trusted, HTTPS sites "
            "show a certificate error and nothing is intercepted.\n\n")
    if plat == 'darwin':
        fix = ("Fix it once with either:\n"
               "  • Proxy Options ▸ Manage proxy ▸ Install into system trust (login keychain), "
               "or\n"
               "  • open the file below in Keychain Access and set it to "
               "'Always Trust'.")
    else:
        fix = ("Fix it once with either:\n"
               "  • Proxy Options ▸ Manage proxy ▸ Install into system trust (sudo), or\n"
               "  • sudo apt install libnss3-tools  (then reopen the browser).")
    return (head + fix + "\n\nYou can also import it manually in that Firefox "
            "window (Settings ▸ Privacy & Security ▸ Certificates ▸ View "
            "Certificates ▸ Authorities ▸ Import):\n" + str(PROXY_CA_CERT))

# Hop-by-hop headers must not be forwarded end-to-end (RFC 7230 §6.1); the
# interceptor re-derives Host/Content-Length/encoding itself.
_HOP_BY_HOP = {'connection', 'proxy-connection', 'keep-alive', 'transfer-encoding',
               'te', 'trailer', 'upgrade', 'proxy-authorization',
               'proxy-authenticate'}


# Content-Encodings `requests`/urllib3 can decode in THIS install: gzip and
# deflate always, br / zstd only when the brotli / zstandard module is present.
# The browser advertises all four, so its Accept-Encoding is narrowed to these
# before the relay — otherwise a br/zstd body stays compressed (shown as binary
# junk, and forwarded to the browser without its Content-Encoding header).
try:
    from urllib3.util.request import ACCEPT_ENCODING as _DECODABLE_ENCODINGS
except Exception:                       # pragma: no cover — no urllib3
    dbg_warn('urllib3 ACCEPT_ENCODING unavailable, using gzip,deflate',
             cat='proxy')
    _DECODABLE_ENCODINGS = 'gzip,deflate'
_DECODABLE = {e.strip() for e in _DECODABLE_ENCODINGS.split(',') if e.strip()}


def use_system_proxy_enabled() -> bool:
    """The persisted 'Use system proxy' toggle (default OFF): when on, upstream
    requests honour HTTP_PROXY / HTTPS_PROXY / NO_PROXY (and .netrc); off (the
    default) connects DIRECTLY to targets, so an environment egress proxy that
    blocks a host can't turn relayed/Repeater/Fuzzer responses into error pages."""
    live = _live_settings()
    try:
        src = live if live is not None else load_settings()
        return bool(src.get('use_system_proxy', False))
    except Exception as e:
        dbg_warn('use_system_proxy read failed, default off', cat='proxy', err=e)
        return False


def set_use_system_proxy(on: bool):
    """Store the toggle in the live app settings (so the next save keeps it) and
    in the settings file. Live: every upstream request reads it via
    upstream_request(), so no proxy restart is needed."""
    live = _live_settings()
    if live is not None:
        live['use_system_proxy'] = bool(on)
    try:
        st = load_settings()
        st['use_system_proxy'] = bool(on)
        save_settings(st)
    except Exception:
        dbg_exc('persisting use_system_proxy failed', cat='proxy', on=bool(on))


def force_fresh_enabled() -> bool:
    """The persisted 'Force fresh responses' toggle (default OFF): when on, every
    outgoing request is stripped of its cache validators so the server returns a
    full 200 body instead of an empty 304 — keeping History / deobfuscator /
    search bodies populated and fixing the Repeater/Fuzzer 'replay → empty 304'."""
    live = _live_settings()
    try:
        src = live if live is not None else load_settings()
        return bool(src.get('force_fresh', False))
    except Exception as e:
        dbg_warn('force_fresh read failed, default off', cat='proxy', err=e)
        return False


def set_force_fresh(on: bool):
    """Store the toggle in the live app settings (so the next save keeps it) and
    in the settings file. Live: every send path reads it via apply_force_fresh(),
    so no proxy restart is needed."""
    live = _live_settings()
    if live is not None:
        live['force_fresh'] = bool(on)
    try:
        st = load_settings()
        st['force_fresh'] = bool(on)
        save_settings(st)
    except Exception:
        dbg_exc('persisting force_fresh failed', cat='proxy', on=bool(on))


def apply_force_fresh(headers):
    """When 'Force fresh responses' is ON, strip the request's cache validators in
    place (case-insensitively drop If-None-Match / If-Modified-Since) and set
    Cache-Control: no-cache + Pragma: no-cache, so the server can't answer 304.
    No-op (returns headers unchanged) when the toggle is OFF."""
    if not force_fresh_enabled():
        return headers
    drop = ('if-none-match', 'if-modified-since')
    for k in [k for k in headers if k.lower() in drop]:
        del headers[k]
    headers['Cache-Control'] = 'no-cache'
    headers['Pragma'] = 'no-cache'
    return headers


def system_proxy_label() -> str:
    """'host:port' of the environment's HTTPS (else HTTP) proxy, '' if none —
    shown next to the toggle so the user sees what ON routes through."""
    try:
        import urllib.request
        env = urllib.request.getproxies_environment()
    except Exception as e:
        dbg_warn('reading environment proxies failed', cat='proxy', err=e)
        return ''
    url = env.get('https') or env.get('http') or ''
    return (urlparse(url).netloc or url).rsplit('@', 1)[-1]


# ── Tor routing ──────────────────────────────────────────────────────────────
# All egress through one SOCKS5 chokepoint. `upstream_request` (proxy relay,
# SSE, Repeater, Fuzzer) and the raw `_blind_tunnel` both consult tor_enabled().
try:
    import socks as _socks            # PySocks — SOCKS5 for the raw HTTPS tunnel
    _HAS_SOCKS = True
except Exception:
    dbg_warn('PySocks unavailable, SOCKS5 tunnel disabled', cat='proxy')
    _HAS_SOCKS = False

_TOR_KEYS = ('tor_enabled', 'tor_socks_host', 'tor_socks_port',
             'tor_control_host', 'tor_control_port', 'tor_control_password',
             'tor_exit_country')


def tor_settings() -> dict:
    """The persisted Tor settings (live app if running, else the settings file)."""
    try:
        src = _live_settings()
        if src is None:
            src = load_settings()
        return {k: src.get(k, DEFAULT_SETTINGS.get(k)) for k in _TOR_KEYS}
    except Exception as e:
        dbg_warn('tor settings read failed, using defaults', cat='proxy', err=e)
        return {k: DEFAULT_SETTINGS.get(k) for k in _TOR_KEYS}


def tor_enabled() -> bool:
    """Whether upstream sends are routed through Tor's SOCKS proxy."""
    try:
        return bool(tor_settings().get('tor_enabled'))
    except Exception as e:
        dbg_warn('tor_enabled check failed, default off', cat='proxy', err=e)
        return False


def set_tor_settings(**kw):
    """Merge Tor settings into the live app + settings file (live, no restart)."""
    live = _live_settings()
    if live is not None:
        for k, v in kw.items():
            if k in _TOR_KEYS:
                live[k] = v
    try:
        st = load_settings()
        for k, v in kw.items():
            if k in _TOR_KEYS:
                st[k] = v
        save_settings(st)
    except Exception:
        dbg_exc('persisting tor settings failed', cat='proxy',
                keys=','.join(k for k in kw if k in _TOR_KEYS))


def set_tor_enabled(on: bool):
    """Flip the 'Route through Tor' toggle (persisted, applied live)."""
    set_tor_settings(tor_enabled=bool(on))


def tor_proxies():
    """`requests` proxies dict routing through Tor's SOCKS5 with remote DNS
    (socks5h → no DNS leak), or None when Tor is off."""
    if not tor_enabled():
        return None
    s = tor_settings()
    url = 'socks5h://%s:%s' % (s.get('tor_socks_host') or '127.0.0.1',
                               s.get('tor_socks_port') or 9050)
    return {'http': url, 'https': url}


def _tor_unquote(s):
    """Decode a Tor control QuotedString body (the bit inside the quotes) —
    Tor escapes backslash and double-quote with a backslash."""
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == '\\' and i + 1 < len(s):
            out.append(s[i + 1]); i += 2
        else:
            out.append(c); i += 1
    return ''.join(out)


def _tor_authenticate(send, reply, pw):
    """Authenticate a fresh control connection, picking the method Tor actually
    offers (PROTOCOLINFO). Order: SAFECOOKIE (challenge/response — the Debian &
    Kali default), raw COOKIE, password (HASHEDPASSWORD), then null. Returns
    (code, lines) of the final AUTHENTICATE reply. Cookie auth is why a password
    alone fails with '515 … Wrong length on authentication cookie'."""
    import os, re, hmac, hashlib, binascii

    def q(p):
        return p.replace('\\', '\\\\').replace('"', '\\"')

    # PROTOCOLINFO is allowed before auth: learn the methods and cookie path.
    methods, cookiefile = set(), None
    send('PROTOCOLINFO 1')
    code, lines = reply()
    if code == '250':
        for ln in lines:
            if 'AUTH METHODS=' in ln:
                seg = ln.split('AUTH METHODS=', 1)[1]
                methods = set(seg.split(' ', 1)[0].split(','))
                m = re.search(r'COOKIEFILE="((?:[^"\\]|\\.)*)"', ln)
                if m:
                    cookiefile = _tor_unquote(m.group(1))

    cookie = None
    if cookiefile and ({'SAFECOOKIE', 'COOKIE'} & methods):
        try:
            with open(cookiefile, 'rb') as fh:
                cookie = fh.read()
        except Exception as e:
            dbg_warn('tor control cookie unreadable', cat='proxy',
                     cookiefile=cookiefile, err=e)
            log_event('✖ Tor: cannot read control cookie %s (%s) — add your user '
                      'to the debian-tor group or run as root' % (cookiefile, e))

    # SAFECOOKIE — HMAC challenge/response (never puts the cookie on the wire).
    if cookie is not None and 'SAFECOOKIE' in methods:
        client_nonce = os.urandom(32)
        send('AUTHCHALLENGE SAFECOOKIE %s' % binascii.hexlify(client_nonce).decode())
        code, lines = reply()
        if code == '250' and lines:
            resp = lines[-1]
            sh = re.search(r'SERVERHASH=([0-9A-Fa-f]+)', resp)
            sn = re.search(r'SERVERNONCE=([0-9A-Fa-f]+)', resp)
            if sh and sn:
                server_nonce = binascii.unhexlify(sn.group(1))
                msg = cookie + client_nonce + server_nonce
                expect = hmac.new(
                    b'Tor safe cookie authentication server-to-controller hash',
                    msg, hashlib.sha256).hexdigest()
                if expect.lower() != sh.group(1).lower():
                    return '515', ['SAFECOOKIE server hash mismatch '
                                   '(possible MITM on the control port)']
                client_hash = hmac.new(
                    b'Tor safe cookie authentication controller-to-server hash',
                    msg, hashlib.sha256).hexdigest()
                send('AUTHENTICATE %s' % client_hash)
                return reply()

    # Raw COOKIE — send the cookie bytes hex-encoded.
    if cookie is not None and 'COOKIE' in methods:
        send('AUTHENTICATE %s' % binascii.hexlify(cookie).decode())
        return reply()

    # Password (HashedControlPassword) — or null auth when nothing is configured.
    if pw:
        send('AUTHENTICATE "%s"' % q(pw))
        return reply()
    send('AUTHENTICATE')
    return reply()


def _tor_control(commands):
    """One-shot Tor control-port session: connect, AUTHENTICATE (cookie/password/
    null — see _tor_authenticate), run each command in `commands`, QUIT. Returns
    (ok, message)."""
    s = tor_settings()
    host = s.get('tor_control_host') or '127.0.0.1'
    port = int(s.get('tor_control_port') or 9051)
    pw = s.get('tor_control_password') or ''
    dbg('opening tor control session', cat='proxy', host=host, port=port,
        commands=len(commands))
    try:
        sock = socket.create_connection((host, port), timeout=8)
    except Exception as e:
        dbg_warn('tor control port unreachable', cat='proxy', host=host,
                 port=port, err=e)
        return False, 'control port %s:%s unreachable (%s)' % (host, port, e)
    try:
        sock.settimeout(8)
        f = sock.makefile('rwb')

        def send(line):
            f.write((line + '\r\n').encode()); f.flush()

        def reply():
            lines = []
            while True:
                raw = f.readline()
                if not raw:
                    break
                ln = raw.decode('utf-8', 'replace').rstrip('\r\n')
                lines.append(ln)
                if len(ln) >= 4 and ln[3] == ' ':   # final line: "NNN <text>"
                    break
            return (lines[-1][:3] if lines else '000'), lines

        code, lines = _tor_authenticate(send, reply, pw)
        if code != '250':
            dbg_warn('tor control auth failed', cat='proxy', code=code)
            return False, 'auth failed (%s)' % ' / '.join(lines)
        for cmd in commands:
            send(cmd)
            code, lines = reply()
            if code != '250':
                dbg_warn('tor control command rejected', cat='proxy',
                         cmd=cmd.split()[0], code=code)
                return False, '%s → %s' % (cmd.split()[0], ' / '.join(lines))
        try:
            send('QUIT')
        except Exception:
            dbg_exc('tor control QUIT failed', cat='proxy')
        dbg_ok('tor control session ok', cat='proxy', commands=len(commands))
        return True, 'ok'
    except Exception as e:
        dbg_exc('tor control session failed', cat='proxy', host=host, port=port)
        return False, str(e)
    finally:
        try:
            sock.close()
        except Exception:
            dbg_exc('closing tor control socket failed', cat='proxy')


def tor_new_identity():
    """Request a fresh circuit / new exit (SIGNAL NEWNYM). Needs the control port."""
    return _tor_control(['SIGNAL NEWNYM'])


def tor_apply_exit():
    """Push the configured exit country to a running Tor live via the control
    port: ExitNodes {cc} + StrictNodes, or reset to any. Returns (ok, message)."""
    cc = (tor_settings().get('tor_exit_country') or '').strip().lower()
    if cc:
        return _tor_control(['SETCONF ExitNodes={%s} StrictNodes=1' % cc])
    return _tor_control(['RESETCONF ExitNodes', 'RESETCONF StrictNodes'])


def tor_check():
    """Verify egress really goes through Tor: fetch check.torproject.org through
    the configured SOCKS proxy and report IsTor + the exit IP. Tests the current
    settings regardless of the on/off toggle. Returns (ok, message)."""
    if not _HAS_SOCKS:
        return False, 'PySocks not installed (pip install PySocks).'
    s = tor_settings()
    url = 'socks5h://%s:%s' % (s.get('tor_socks_host') or '127.0.0.1',
                               s.get('tor_socks_port') or 9050)
    px = {'http': url, 'https': url}
    try:
        with requests.Session() as s:
            s.trust_env = False
            r = s.get('https://check.torproject.org/api/ip', proxies=px,
                      timeout=20)
        j = r.json()
        if j.get('IsTor'):
            dbg_ok('tor egress verified', cat='proxy')
            return True, 'Connected through Tor — exit IP %s' % j.get('IP', '?')
        dbg_warn('egress not via tor', cat='proxy')
        return False, 'Reachable, but NOT via Tor (IP %s)' % j.get('IP', '?')
    except Exception as e:
        dbg_warn('tor SOCKS test failed', cat='proxy', err=e)
        return False, 'SOCKS test failed: %s' % e


def upstream_request(method, url, **kwargs):
    """Send one upstream request (proxy relay, SSE, Repeater/Fuzzer), timed: the
    response carries `mm_time_ms`, the wall time from sending to the whole body
    received (to the headers with stream=True) — what the Fuzzer, History and
    Repeater show as the response time."""
    t0 = time.perf_counter()
    r = _upstream_request(method, url, **kwargs)
    try:
        r.mm_time_ms = (time.perf_counter() - t0) * 1000.0
    except Exception:
        dbg_exc('stamping upstream response time failed', cat='proxy')
    return r


def response_time_ms(r):
    """The response time upstream_request measured for `r`, in ms (None if not
    timed)."""
    return getattr(r, 'mm_time_ms', None) if r is not None else None


def fmt_ms(ms) -> str:
    """A response time for display: whole milliseconds, '' when unknown."""
    try:
        return '%d' % round(float(ms)) if ms is not None and float(ms) >= 0 else ''
    except (TypeError, ValueError) as e:
        dbg('fmt_ms: non-numeric value', cat='proxy', err=e)
        return ''


def _upstream_request(method, url, **kwargs):
    """Precedence: Tor (routed through its SOCKS5, DNS via Tor) → 'Use system
    proxy' (trust_env: honours HTTP(S)_PROXY / NO_PROXY / .netrc) → direct
    (trust_env=False). Same `with`-Session lifetime as requests.request, so
    stream=True keeps working."""
    if tor_enabled():
        dbg('upstream request via tor', cat='proxy', method=method,
            url=_log_url(url))
        kwargs.setdefault('proxies', tor_proxies())
        with requests.Session() as s:
            s.trust_env = False
            return s.request(method, url, **kwargs)
    if use_system_proxy_enabled():
        dbg('upstream request via system proxy', cat='proxy', method=method,
            url=_log_url(url))
        return requests.request(method, url, **kwargs)
    dbg('upstream request direct', cat='proxy', method=method,
        url=_log_url(url))
    with requests.Session() as s:
        s.trust_env = False
        return s.request(method, url, **kwargs)


def _narrow_accept_encoding(h: dict):
    """Rewrite a relay's Accept-Encoding (in place) to the codings we can decode,
    keeping the client's order; 'identity' when none of its codings qualify."""
    key = next((k for k in h if k.lower() == 'accept-encoding'), None)
    if key is None:
        return
    keep = [t.strip() for t in h[key].split(',')
            if t.split(';')[0].strip().lower() in _DECODABLE]
    h[key] = ', '.join(keep) or 'identity'


def _undecoded_encoding(headers) -> str:
    """The response's Content-Encoding if `requests` could NOT decode it (a
    coding the server sent unasked), else ''. Such a body is still compressed,
    so its Content-Encoding header must be kept for the browser."""
    ce = _header_get(headers, 'Content-Encoding')
    codings = [t.strip().lower() for t in ce.split(',') if t.strip()]
    return ce if any(c not in _DECODABLE | {'identity'} for c in codings) else ''


def _codec(coding: str):
    """(decompress, compress) callables for one Content-Encoding token, or None
    when this install can't handle it (matches `_DECODABLE`)."""
    if coding not in _DECODABLE:
        return None
    if coding in ('gzip', 'x-gzip'):
        return (lambda b: zlib.decompress(b, 16 + zlib.MAX_WBITS), gzip.compress)

    if coding == 'deflate':
        def inflate(b):
            """zlib-wrapped deflate, falling back to the raw deflate some
            servers/clients send under the same name."""
            try:
                return zlib.decompress(b)
            except zlib.error:
                return zlib.decompress(b, -zlib.MAX_WBITS)
        return (inflate, zlib.compress)
    try:
        if coding == 'br':
            import brotli
            return (brotli.decompress, brotli.compress)
        if coding == 'zstd':
            import zstandard
            return (lambda b: zstandard.ZstdDecompressor().decompressobj()
                    .decompress(b), zstandard.ZstdCompressor().compress)
    except ImportError:
        dbg_warn('codec module not installed', cat='proxy', coding=coding)
    return None


def _codings(headers) -> list:
    """The message's Content-Encoding tokens in applied order ('identity'
    dropped)."""
    ce = _header_get(headers or {}, 'Content-Encoding')
    return [t.strip().lower() for t in ce.split(',')
            if t.strip() and t.strip().lower() != 'identity']


def decode_body(raw, headers) -> tuple:
    """The body a viewer should show, from its wire bytes + headers. Returns
    (data, coding, decoded):
      no Content-Encoding        → (raw, '', False)
      decodable (gzip/deflate, + br/zstd when installed) → (plain, 'gzip', True)
      undecodable / corrupt      → (raw, 'br', False)
    `coding` is the header's codings joined by ', '. Pure — the proxy panel,
    History, HAR and graph all show bodies through this, so a body the client
    or server compressed (e.g. Firefox's gzip telemetry POSTs) reads as text."""
    raw = raw if isinstance(raw, bytes) else str(raw or '').encode('utf-8')
    codings = _codings(headers)
    if not codings or not raw:
        return raw, ', '.join(codings), False
    data = raw
    try:
        for c in reversed(codings):         # last applied is undone first
            codec = _codec(c)
            if codec is None:
                return raw, ', '.join(codings), False
            data = codec[0](data)
    except Exception:
        dbg_exc('body decode failed, kept raw', cat='proxy',
                codings=','.join(codings), raw_len=len(raw))
        return raw, ', '.join(codings), False
    return data, ', '.join(codings), True


def encode_body(data: bytes, coding: str) -> bytes:
    """Inverse of decode_body: apply `coding` ('gzip', 'deflate, gzip', …) to
    plain `data`. Raises ValueError for a coding this install can't produce."""
    for c in [t.strip().lower() for t in (coding or '').split(',')]:
        if not c or c == 'identity':
            continue
        codec = _codec(c)
        if codec is None:
            raise ValueError(f'cannot encode {c!r}')
        data = codec[1](data)
    return data


def decoded_text(raw, headers) -> str:
    """decode_body as display text (utf-8, undecodable bytes → U+FFFD) — the
    form the text consumers (History rows, HAR, search, breakpoints, Replacer,
    graph) use."""
    return decode_body(raw, headers)[0].decode('utf-8', 'replace')


def edited_body(orig_raw, orig_headers, new_headers, edited):
    """The wire bytes to send after an intercept edit. `edited` is the body box
    content (bytes from the byte-faithful box, or text). Unedited → the
    ORIGINAL bytes, byte-exact (a compressed or binary body is never re-encoded
    through text). Edited → re-encoded with the (possibly edited) headers'
    Content-Encoding when the original decoded, else sent as given. With the
    box in raw view (Decompress OFF) the untouched raw bytes count as
    unedited, and edited bytes that already decode as the coding are sent
    as-is (not compressed a second time)."""
    orig_raw = orig_raw if isinstance(orig_raw, bytes) else \
        str(orig_raw or '').encode('utf-8')
    data, _, decoded = decode_body(orig_raw, orig_headers)
    if isinstance(edited, str):
        text = edited.replace('\r\n', '\n')
        if text.endswith('\n'):
            text = text[:-1]                # the Text widget's trailing newline
        shown = data.decode('utf-8', 'replace').replace('\r\n', '\n')
        if text in (shown, shown.rstrip('\n')):
            return orig_raw
        new = text.encode('utf-8')
    else:
        if edited in (data, orig_raw):      # untouched, decoded or raw view
            return orig_raw
        new = bytes(edited)
    if decoded:
        coding = ', '.join(_codings(new_headers))
        # Bytes that already decode as the coding were edited in the raw
        # (Decompress OFF) view — send them as-is, never compress twice.
        if not coding or decode_body(new, new_headers)[2]:
            return new
        try:
            return encode_body(new, coding)
        except ValueError:
            dbg_warn('re-encode of edited body failed, sent uncompressed',
                     cat='proxy', coding=coding, body_len=len(new))
    return new


def faithful_raw(raw, text):
    """`raw` (wire bytes) when the text form `text` can't reproduce it —
    compressed or non-UTF-8 — and it fits MEDIA_MAX_BYTES; else None. The rule
    for History records' req_raw/resp_raw and SiteNode.req_raw/resp_raw, so
    plain-text bodies aren't stored twice."""
    if (isinstance(raw, bytes) and raw and len(raw) <= MEDIA_MAX_BYTES
            and raw != (text or '').encode('utf-8')):
        return raw
    return None


def _set_content_length(headers: dict, body: bytes):
    """Update an existing Content-Length header (any case) to len(body)."""
    key = next((k for k in headers if k.lower() == 'content-length'), None)
    if key is not None:
        headers[key] = str(len(body))


def _raw_header_block(headers: dict) -> str:
    """Render a header dict as a raw 'Name: value' block (one per line) — the text
    a BreakpointRule's header_regex is matched against."""
    return '\n'.join(f'{k}: {v}' for k, v in (headers or {}).items())


def _header_get(headers: dict, name: str) -> str:
    """Case-insensitive header lookup over a dict (original-case keys)."""
    name = name.lower()
    return next((v for k, v in (headers or {}).items() if k.lower() == name), '')


def _proxy_is_navigation(flow) -> bool:
    """Whether a proxied request is a top-level page navigation. Browsers say
    so with Sec-Fetch-Dest: document — but only to trustworthy origins; on
    plain HTTP (non-local) Firefox sends no Sec-Fetch-* at all, so there a
    GET for HTML (Accept: text/html, or no Accept and an HTML response)
    counts. Background fetches send Accept: */* and stay out. Without
    Sec-Fetch a third-party <iframe> looks exactly like a link click, so a
    cross-site Referer rules it out (accepted trade-off: a real cross-site
    click on plain HTTP isn't treated as a navigation)."""
    hdrs = flow.req_headers or {}
    if any(k.lower().startswith('sec-fetch-') for k in hdrs):
        return _header_get(hdrs, 'Sec-Fetch-Dest').lower() == 'document'
    if flow.method != 'GET':
        return False
    ref = _header_get(hdrs, 'Referer')
    if ref and (_registrable_domain(urlparse(ref).netloc)
                != _registrable_domain(flow.host)):
        return False
    accept = _header_get(hdrs, 'Accept').lower()
    if accept:
        return 'text/html' in accept
    return 'html' in (flow.resp_ctype or '').lower()


def _is_ws_upgrade(headers: dict) -> bool:
    """Whether a request is a WebSocket upgrade (Connection: Upgrade + Upgrade:
    websocket) — the gate for the frame-relay path (feature #1)."""
    return ('upgrade' in _header_get(headers, 'Connection').lower()
            and _header_get(headers, 'Upgrade').lower() == 'websocket')


def _is_ws_upgrade_record(rec) -> bool:
    """Whether a history record is a WebSocket connection/upgrade row: a GET that
    answered 101 with the Upgrade: websocket request headers. This is the single
    row that carries a WS connection's handshake (frames carry payload only), and
    the anchor for a HAR entry's _webSocketMessages."""
    rec = rec or {}
    return (str(rec.get('method', '')).upper() == 'GET'
            and rec.get('status') in (101, '101')
            and _is_ws_upgrade(rec.get('req_headers') or {}))


def _wants_sse(headers: dict) -> bool:
    """Whether a request asks for a Server-Sent-Events stream (Accept includes
    text/event-stream)."""
    return 'text/event-stream' in _header_get(headers, 'Accept').lower()


class ProxyCA:
    """Self-signed certificate authority for the HTTPS interceptor. Generates (or
    loads) a long-lived CA under ~/.mitmagick/ca/, then mints short per-host leaf
    certs on demand (signed by the CA) and caches a server-side ssl.SSLContext per
    host so a CONNECT tunnel can be TLS-terminated and decrypted. Requires the
    `cryptography` package; without it the proxy can only blind-tunnel HTTPS."""

    def __init__(self):
        """Prepare the CA holder WITHOUT touching disk — the CA is loaded/minted
        lazily on first real use (available()/context_for()), so merely
        constructing an InterceptProxy has no filesystem side effect. Holds the
        per-host SSLContext cache and one reused leaf key."""
        self._ctx_cache: dict[str, ssl.SSLContext] = {}
        self._leaf_key = None
        self._lock = threading.Lock()
        self.ca_cert = None
        self.ca_key = None
        self._loaded = False

    def _ensure_loaded(self):
        """Load (or generate+persist) the CA on first use. Idempotent."""
        if self._loaded or not CRYPTO_AVAILABLE:
            return
        self._loaded = True
        self._load_or_create()

    def available(self) -> bool:
        """True when TLS interception is possible (cryptography present + CA loaded).
        Triggers the lazy load on first call."""
        self._ensure_loaded()
        return bool(CRYPTO_AVAILABLE and self.ca_cert is not None)

    def _load_or_create(self):
        """Load the CA cert+key from disk, or generate and persist a new one."""
        try:
            if PROXY_CA_CERT.exists() and PROXY_CA_KEY.exists():
                self.ca_cert = x509.load_pem_x509_certificate(
                    PROXY_CA_CERT.read_bytes())
                self.ca_key = serialization.load_pem_private_key(
                    PROXY_CA_KEY.read_bytes(), password=None)
                dbg_ok('proxy CA loaded from disk', cat='proxy')
                return
        except Exception:
            dbg_exc('loading proxy CA failed, will regenerate', cat='proxy')
            self.ca_cert = self.ca_key = None
        try:
            self._generate()
            dbg_ok('proxy CA generated', cat='proxy')
        except Exception:
            dbg_exc('generating proxy CA failed', cat='proxy')
            self.ca_cert = self.ca_key = None

    def _generate(self):
        """Generate a fresh CA key+cert and persist them (key mode 0600)."""
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, PROXY_CA_CN),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, PROXY_CA_ORG),
        ])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0),
                               critical=True)
                .add_extension(x509.KeyUsage(
                    digital_signature=True, key_cert_sign=True, crl_sign=True,
                    content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False,
                    encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(
                    key.public_key()), critical=False)
                .sign(key, hashes.SHA256()))
        PROXY_CA_DIR.mkdir(parents=True, exist_ok=True)
        PROXY_CA_CERT.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        PROXY_CA_KEY.write_bytes(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))
        try:
            os.chmod(PROXY_CA_KEY, 0o600)
        except Exception:
            dbg_exc('chmod 0600 on CA key failed', cat='proxy')
        self.ca_cert, self.ca_key = cert, key

    def _leaf(self, host: str):
        """Mint (key reused) and sign a leaf cert with SAN=host. Returns (cert, key)."""
        if self._leaf_key is None:
            self._leaf_key = rsa.generate_private_key(
                public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        try:
            san = x509.SubjectAlternativeName([x509.DNSName(host)])
        except Exception:
            dbg_warn('invalid host for leaf SAN, using placeholder', cat='proxy',
                     host=host)
            san = x509.SubjectAlternativeName([x509.DNSName('invalid.local')])
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([
                    x509.NameAttribute(NameOID.COMMON_NAME, host)]))
                .issuer_name(self.ca_cert.subject)
                .public_key(self._leaf_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=825))
                .add_extension(san, critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                               critical=True)
                .add_extension(x509.ExtendedKeyUsage(
                    [x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(
                    self._leaf_key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self.ca_key.public_key()), critical=False)
                .sign(self.ca_key, hashes.SHA256()))
        return cert, self._leaf_key

    def context_for(self, host: str) -> ssl.SSLContext:
        """Return a cached server-side SSLContext presenting a leaf cert for `host`,
        writing the cert+key to temp files (SSLContext loads from paths)."""
        self._ensure_loaded()
        with self._lock:
            ctx = self._ctx_cache.get(host)
            if ctx is not None:
                return ctx
            dbg('minting leaf cert for host', cat='proxy', host=host)
            cert, key = self._leaf(host)
            cf = tempfile.NamedTemporaryFile(
                delete=False, suffix='.pem', prefix='rcn-crt-')
            kf = tempfile.NamedTemporaryFile(
                delete=False, suffix='.pem', prefix='rcn-key-')
            try:
                cf.write(cert.public_bytes(serialization.Encoding.PEM))
                cf.write(self.ca_cert.public_bytes(serialization.Encoding.PEM))
                kf.write(key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption()))
                cf.flush(); kf.flush(); cf.close(); kf.close()
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cf.name, kf.name)
                self._ctx_cache[host] = ctx
                dbg_ok('leaf cert context ready', cat='proxy', host=host)
                return ctx
            finally:
                for f in (cf.name, kf.name):
                    try:
                        os.unlink(f)
                    except OSError:
                        dbg_exc('removing temp cert file failed', cat='proxy')


class ProxyFlow:
    """One proxied request/response transaction. Carries the parsed request and
    (once fetched) response, plus the interception handshake state: a phase
    ('request' | 'response'), an Event the handler thread blocks on, and slots the
    UI thread fills with edited bytes / a drop flag before releasing it."""
    _ids = itertools.count(1)

    def __init__(self, method, scheme, host, port, path, headers, body):
        """Initialise the request side of a flow; the response side stays empty
        until the upstream fetch completes."""
        self.id = next(ProxyFlow._ids)
        self.method = method
        self.scheme = scheme
        self.host = host
        self.port = port
        self.path = path
        self.req_headers = headers          # dict (original-case keys)
        self.req_body = body                # bytes
        self.status = None
        self.reason = ''
        self.resp_headers: dict = {}
        self.resp_body = b''                # bytes (decompressed)
        self.time_ms = None                 # upstream response time (ms)
        # Interception handshake
        self.phase = 'request'
        self.event = threading.Event()
        self.dropped = False
        self.skip_response = False

    @property
    def url(self) -> str:
        """The absolute URL for the request line shown/sent (port omitted when
        default for the scheme)."""
        netloc = self.host
        if not ((self.scheme == 'https' and self.port == 443) or
                (self.scheme == 'http' and self.port == 80)):
            netloc = f'{self.host}:{self.port}'
        return f'{self.scheme}://{netloc}{self.path}'

    @property
    def resp_ctype(self) -> str:
        """The response Content-Type header value ('' if none/not fetched yet)."""
        return _header_get(self.resp_headers or {}, 'Content-Type')

    def media_fields(self) -> dict:
        """{'resp_bytes': bytes} when the response is media (see
        media_record_fields), else {} — merge into the history record."""
        return media_record_fields(self.resp_ctype, self.resp_body)

    # ── raw text views (for the 4 editor boxes) ──
    def raw_request(self) -> str:
        """The request as raw HTTP text (request line + headers + blank + body)."""
        lines = [f'{self.method} {self.path} HTTP/1.1']
        for k, v in self.req_headers.items():
            lines.append(f'{k}: {v}')
        body = decoded_text(self.req_body, self.req_headers) if self.req_body else ''
        return '\n'.join(lines) + '\n\n' + body

    def raw_response(self) -> str:
        """The response as raw HTTP text (status line + headers + blank + body)."""
        if self.status is None:
            return ''
        lines = [f'HTTP/1.1 {self.status} {self.reason}']
        for k, v in self.resp_headers.items():
            lines.append(f'{k}: {v}')
        body = decoded_text(self.resp_body, self.resp_headers) if self.resp_body else ''
        return '\n'.join(lines) + '\n\n' + body


class _ProxyServer(socketserver.ThreadingTCPServer):
    """Threaded TCP server holding a back-reference to its controller so each
    handler can reach the interception state."""
    daemon_threads = True
    # Fast restart past TIME_WAIT. On Linux SO_REUSEADDR still refuses a port
    # another socket is actively LISTENING on, so a held port fails loudly;
    # start()'s self-probe catches anything else answering in our place.
    allow_reuse_address = True

    def __init__(self, addr, controller):
        """Bind and remember the owning InterceptProxy."""
        self.controller = controller
        super().__init__(addr, _ProxyHandler)


def _read_exact(rfile, n: int) -> bytes:
    """Read exactly `n` bytes (fewer only at EOF). The TLS tunnel's file is
    unbuffered, where one read() returns a single TLS record (≤16 KB): a larger
    request body was cut short and its tail parsed as the next request on the
    keep-alive connection (a gzip body showed as a "\x1f\x8b\x08…" request)."""
    buf = b''
    while len(buf) < n:
        chunk = rfile.read(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _read_http_message(rfile):
    """Read one HTTP message off a buffered socket file: returns
    (start_line, headers_dict, body_bytes) or None at EOF. Honours Content-Length
    and chunked Transfer-Encoding for the body."""
    start = rfile.readline()
    if not start:
        return None
    start = start.decode('iso-8859-1').rstrip('\r\n')
    if not start:
        return None
    headers: dict = {}
    while True:
        line = rfile.readline()
        if not line or line in (b'\r\n', b'\n'):
            break
        txt = line.decode('iso-8859-1').rstrip('\r\n')
        if ':' in txt:
            k, v = txt.split(':', 1)
            headers[k.strip()] = v.strip()
    body = b''
    te = _header_get(headers, 'Transfer-Encoding').lower()
    cl = _header_get(headers, 'Content-Length')
    if 'chunked' in te:
        while True:
            size_line = rfile.readline()
            if not size_line:
                break
            try:
                size = int(size_line.split(b';')[0].strip(), 16)
            except ValueError:
                dbg_warn('malformed chunk size, stopping body read', cat='proxy')
                break
            if size == 0:
                rfile.readline()        # trailing CRLF
                break
            body += _read_exact(rfile, size)
            rfile.readline()            # CRLF after each chunk
    elif cl:
        try:
            body = _read_exact(rfile, int(cl))
        except (ValueError, OSError) as e:
            dbg_warn('reading content-length body failed', cat='proxy',
                     content_length=cl, err=e)
            body = b''
    return start, headers, body


class _ProxyHandler(socketserver.StreamRequestHandler):
    """Per-connection handler: dispatches the first line to either a CONNECT TLS
    tunnel (HTTPS interception) or a plain-HTTP proxy loop, then services each
    request through the controller (scope gate → intercept gate → upstream send →
    response intercept → write back)."""
    timeout = 120

    def handle(self):
        """Read the first request line and branch to HTTPS (CONNECT) or HTTP."""
        # The client socket + reader the WebSocket/SSE relays read from. Defaults
        # to the raw connection (plain HTTP); _do_connect overrides them with the
        # TLS-wrapped socket + reader so a wss:// relay reads *decrypted* frames,
        # not ciphertext off self.connection.
        self._cli_sock = self.connection
        self._cli_rfile = self.rfile
        try:
            first = _read_http_message(self.rfile)
        except Exception:
            dbg_exc('reading first request line failed', cat='proxy')
            return
        if not first:
            dbg('connection closed before any request', cat='proxy')
            return
        start, headers, body = first
        parts = start.split()
        if len(parts) >= 2 and parts[1].startswith(PROXY_PROBE_PREFIX):
            # Startup self-probe: echo the controller's nonce (see probe()).
            dbg('self-probe request answered', cat='proxy')
            self._write_bytes(self.wfile, 200, 'OK',
                              self.server.controller._probe_nonce.encode(),
                              'text/plain')
            return
        if len(parts) >= 2 and parts[0].upper() == 'CONNECT':
            dbg('CONNECT received', cat='proxy', authority=parts[1])
            self._do_connect(parts[1])
        else:
            self._serve_plain(start, headers, body)

    # ── HTTPS: terminate TLS with a minted cert, then serve requests ──
    def _do_connect(self, authority):
        """Answer CONNECT, TLS-terminate the tunnel with a per-host cert and serve
        the decrypted requests. Falls back to a blind TCP tunnel when TLS MITM is
        unavailable (no cryptography)."""
        host, _, port = authority.partition(':')
        port = int(port or 443)
        ca = self.server.controller.ca
        if not ca.available():
            dbg_warn('no CA available, falling back to blind tunnel', cat='proxy',
                     host=host, port=port)
            self._blind_tunnel(host, port)
            return
        try:
            self.wfile.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
            self.wfile.flush()
            ctx = ca.context_for(host)
            tls = ctx.wrap_socket(self.connection, server_side=True)
            dbg_ok('TLS handshake established', cat='proxy', host=host, port=port)
        except Exception:
            dbg_exc('TLS handshake failed', cat='proxy', host=host, port=port)
            return
        rfile = tls.makefile('rb', buffering=0)
        wfile = tls.makefile('wb', buffering=0)
        # The WS/SSE relays must read the DECRYPTED stream, so point them at the
        # TLS socket + reader rather than the raw self.connection.
        self._cli_sock = tls
        self._cli_rfile = rfile
        try:
            while True:
                msg = _read_http_message(rfile)
                if not msg:
                    break
                if not self._process(wfile, 'https', host, port, *msg):
                    break
        except Exception:
            dbg_exc('https request loop ended with error', cat='proxy', host=host)
        finally:
            try:
                tls.close()
            except Exception:
                dbg_exc('closing tls tunnel failed', cat='proxy', host=host)

    def _blind_tunnel(self, host, port):
        """Relay raw bytes both ways without decrypting (used when TLS MITM is off).
        Routes through Tor's SOCKS5 when Tor is on so the tunnel doesn't leak a
        direct connection around it."""
        try:
            if tor_enabled() and _HAS_SOCKS:
                ts = tor_settings()
                upstream = _socks.socksocket()
                upstream.set_proxy(_socks.SOCKS5,
                                   ts.get('tor_socks_host') or '127.0.0.1',
                                   int(ts.get('tor_socks_port') or 9050),
                                   rdns=True)
                upstream.settimeout(30)
                upstream.connect((host, port))
            else:
                upstream = socket.create_connection((host, port), timeout=30)
        except Exception:
            dbg_exc('blind tunnel upstream connect failed', cat='proxy',
                    host=host, port=port)
            try:
                self.wfile.write(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
            except Exception:
                dbg_exc('writing 502 to client failed', cat='proxy', host=host)
            return
        dbg_info('blind tunnel open (no MITM)', cat='proxy', host=host, port=port)
        self.wfile.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
        self.wfile.flush()
        self.server.controller.note_status(
            f'HTTPS {host} tunneled (no MITM — install cryptography)')

        def pipe(src, dst):
            """Copy bytes from src to dst until either side closes."""
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except Exception:
                # relay copy loop boundary (not per-chunk): connection ended
                dbg_exc('blind tunnel relay ended with error', cat='proxy',
                        host=host)
            finally:
                for s in (src, dst):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        dbg_exc('blind tunnel socket shutdown failed', cat='proxy')

        t = threading.Thread(target=pipe, args=(self.connection, upstream),
                             daemon=True)
        t.start()
        pipe(upstream, self.connection)

    # ── plain HTTP proxy loop ──
    def _serve_plain(self, start, headers, body=b''):
        """Serve the first plain-HTTP request (absolute-form line) then loop for
        keep-alive requests on the same connection. `body` is the already-parsed
        request body from handle() (re-reading it here would block, since
        _read_http_message has already consumed it)."""
        pu = urlparse(start.split()[1]) if len(start.split()) >= 2 else None
        host = pu.hostname if pu else ''
        port = pu.port or 80 if pu else 80
        if not self._process(self.wfile, 'http', host, port, start, headers, body):
            return
        try:
            while True:
                msg = _read_http_message(self.rfile)
                if not msg:
                    break
                s2 = msg[0].split()
                p2 = urlparse(s2[1]) if len(s2) >= 2 else None
                h2 = p2.hostname if p2 else host
                pt2 = (p2.port or 80) if p2 else port
                if not self._process(self.wfile, 'http', h2, pt2, *msg):
                    break
        except Exception:
            dbg_exc('plain-http keep-alive loop ended with error', cat='proxy',
                    host=host)

    def _process(self, wfile, scheme, host, port, start, headers, body) -> bool:
        """Handle one request end-to-end. Returns True to keep the connection
        alive for another request, False to close it."""
        ctrl = self.server.controller
        parts = start.split(' ')
        # Only a well-formed HTTP/1.x request line is served; anything else (a
        # desynced body, a TLS ClientHello or HTTP/2 preface sent to the plain
        # port) closes the connection instead of reaching the interceptor.
        if (len(parts) != 3 or not re.fullmatch(r"[A-Za-z]+", parts[0])
                or parts[2] not in ('HTTP/1.0', 'HTTP/1.1')):
            dbg_warn('malformed request line, closing connection', cat='proxy',
                     scheme=scheme, host=host)
            return False
        method = parts[0].upper()
        target = parts[1]
        # Origin-form (path) over a CONNECT tunnel, or absolute-form for plain HTTP.
        if target.startswith(('http://', 'https://')):
            tp = urlparse(target)
            path = tp.path + (('?' + tp.query) if tp.query else '')
            host = tp.hostname or host
            port = tp.port or port
        else:
            path = target
        if not host:
            host = headers.get('Host', '').split(':')[0]
        flow = ProxyFlow(method, scheme, host, port, path, dict(headers), body)
        dbg('request received', cat='proxy', method=method, host=host, port=port,
            path=_log_url(path), body_len=len(body or b''))

        # Scope gate — out-of-scope requests are never sent.
        if not ctrl.in_scope(flow.url):
            dbg_warn('request out of scope, blocked', cat='proxy', method=method,
                     host=host, path=_log_url(path))
            ctrl.note_status(f'out of scope (blocked): {flow.url[:70]}')
            self._write_simple(wfile, 403, 'Forbidden (out of scope)')
            return True

        # WebSocket upgrade — handled by a dedicated frame-relay path (feature #1),
        # NOT the requests-based HTTP path (which can't carry a 101 upgrade). Gated
        # strictly on the Upgrade header so normal traffic is never affected.
        if _is_ws_upgrade(headers):
            dbg_info('websocket upgrade, routing to frame relay', cat='ws',
                     host=host, port=port, path=_log_url(path))
            self._serve_websocket(wfile, scheme, host, port, flow)
            return False

        # Server-Sent Events — stream the response and record each event, instead
        # of the requests path (which would block buffering an open-ended stream).
        if _wants_sse(headers):
            dbg_info('SSE request, routing to stream path', cat='proxy',
                     host=host, path=_log_url(path))
            self._serve_sse(wfile, flow)
            return False

        # Open-in-Browser cookie seed — inject an opened node's saved cookies so
        # the browser shares that (possibly authenticated) session for this host.
        ctrl.apply_cookie_seed(flow)

        # Replacer (request side) — global auto-rewrite before the user sees it.
        ctrl.apply_replacer(flow, 'request')

        # Intercept gate (request).
        if not ctrl.intercept_request(flow):
            dbg_warn('request dropped at intercept gate', cat='proxy',
                     method=method, host=host, path=_log_url(path))
            self._write_simple(wfile, 502, 'Dropped by user')
            return True

        # Upstream send.
        if not self._send_upstream(flow):
            dbg_warn('upstream send failed', cat='proxy', method=method,
                     host=host, path=_log_url(path))
            self._write_simple(wfile, 502, 'Upstream error')
            ctrl.note_node(flow)
            return True

        # Replacer (response side) — rewrite the captured response before the gate.
        ctrl.apply_replacer(flow, 'response')

        # Intercept gate (response).
        if not ctrl.intercept_response(flow):
            dbg_warn('response dropped at intercept gate', cat='proxy',
                     method=method, host=host, status=flow.status)
            return False        # dropped → close

        self._write_response(wfile, flow)
        dbg_ok('request relayed', cat='proxy', method=method, host=host,
               path=_log_url(path), status=flow.status,
               body_len=len(flow.resp_body or b''))
        ctrl.note_node(flow)
        # Honour an explicit close request from either side.
        conn = (flow.resp_headers.get('Connection', '') or
                headers.get('Connection', '')).lower()
        return 'close' not in conn

    def _send_upstream(self, flow: ProxyFlow) -> bool:
        """Send the (possibly edited) request upstream with `requests` and capture
        the decompressed response onto the flow. Returns False on failure."""
        if not REQUESTS_AVAILABLE:
            dbg_warn('requests unavailable, cannot send upstream', cat='proxy')
            return False
        h = {k: v for k, v in flow.req_headers.items()
             if k.lower() not in _HOP_BY_HOP
             and k.lower() not in ('host', 'content-length')}
        apply_anon(h)                           # anonymise UA/client hints when ON
        inject_custom_headers(h)                # user's "Add Headers" on every relay
        inject_replace_headers(h)               # then "Replace Headers" (authoritative)
        apply_force_fresh(h)                    # then strip cache validators if ON
        _narrow_accept_encoding(h)
        # Forced-user/context auth (#9/#8): apply the credential for this in-scope
        # URL. Empty-empty when none applies, so the relay is unchanged otherwise.
        send_kwargs = {'allow_redirects': False, 'verify': False, 'timeout': 30}
        provider = self.server.controller.auth_provider
        if provider is not None:
            try:
                auth_headers, transport_kwargs = provider(flow.url)
            except Exception:
                dbg_exc('auth provider failed, no injected credential',
                        cat='proxy', host=flow.host)
                auth_headers, transport_kwargs = {}, {}
            for k, v in (auth_headers or {}).items():
                if k.lower() == 'cookie':
                    existing = next((hk for hk in h if hk.lower() == 'cookie'), None)
                    h[existing or 'Cookie'] = (f'{h[existing]}; {v}'
                                               if existing else v)
                else:
                    h[k] = v
            send_kwargs.update(transport_kwargs or {})
        try:
            r = upstream_request(flow.method, flow.url, headers=h,
                                 data=flow.req_body or None, **send_kwargs)
        except Exception as e:
            dbg_warn('upstream request raised, returning 502', cat='proxy',
                     method=flow.method, host=flow.host, err=e)
            flow.status, flow.reason = 502, 'Bad Gateway'
            flow.resp_headers = {'Content-Type': 'text/plain'}
            flow.resp_body = f'[proxy] upstream error: {e}'.encode()
            return True
        flow.status = r.status_code
        flow.reason = r.reason or ''
        flow.time_ms = response_time_ms(r)
        flow.resp_body = r.content          # decompressed by requests
        # Drop hop-by-hop + content-encoding/length (body is already decoded;
        # we recompute Content-Length when writing back) — but keep a
        # Content-Encoding requests couldn't decode, so the browser still can.
        drop = {'content-length'}
        if not _undecoded_encoding(r.headers):
            drop.add('content-encoding')
        flow.resp_headers = {
            k: v for k, v in r.headers.items()
            if k.lower() not in _HOP_BY_HOP and k.lower() not in drop}
        return True

    # ── WebSocket frame relay (feature #1) ──
    def _serve_websocket(self, wfile, scheme, host, port, flow):
        """Relay a WebSocket upgrade and then its frames, recording each frame and
        applying Replacer rules to text frames. Opens a fresh upstream socket for
        the handshake (TLS when https). Observe/record always; modification only
        when Replacer rules exist (otherwise a transparent byte passthrough, so an
        un-ruled WS stream is relayed verbatim)."""
        ctrl = self.server.controller
        # Build the upstream handshake request from the (already-parsed) flow.
        lines = [f'{flow.method} {flow.path} HTTP/1.1']
        if not _header_get(flow.req_headers, 'Host'):
            lines.append(f'Host: {host}')
        for k, v in flow.req_headers.items():
            if k.lower() in _HOP_BY_HOP and k.lower() not in (
                    'connection', 'upgrade'):
                continue
            # Never offer permessage-deflate upstream. If compression is
            # negotiated, every data frame carries RSV1 + a raw-DEFLATE payload
            # (with per-direction context takeover), so the relay would see and
            # display compressed bytes (unreadable mojibake) and could not edit +
            # re-mask a frame without recompressing against the shared window.
            # Dropping the extension header forces plaintext frames end-to-end,
            # so every frame can be observed, edited and forwarded correctly.
            if k.lower() == 'sec-websocket-extensions':
                continue
            lines.append(f'{k}: {v}')
        handshake = ('\r\n'.join(lines) + '\r\n\r\n').encode('latin-1', 'replace')
        dbg('websocket handshake to upstream', cat='ws', host=host, port=port,
            scheme=scheme)
        try:
            up = socket.create_connection((host, port), timeout=30)
            if scheme == 'https':
                sctx = ssl.create_default_context()
                sctx.check_hostname = False
                sctx.verify_mode = ssl.CERT_NONE
                up = sctx.wrap_socket(up, server_hostname=host)
        except Exception as e:
            dbg_warn('websocket upstream connect failed', cat='ws', host=host,
                     port=port, err=e)
            ctrl.note_status(f'WS upstream connect failed: {e}')
            try:
                wfile.write(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
            except Exception:
                dbg_exc('writing WS 502 to client failed', cat='ws', host=host)
            return
        try:
            up.sendall(handshake)
            head, extra = _recv_until(up, b'\r\n\r\n')
            if not head:
                up.close()
                return
            wfile.write(head)                 # relay the 101 (or whatever) back
            wfile.flush()
            status_line = head.split(b'\r\n', 1)[0].decode('latin-1', 'replace')
            if ' 101 ' not in status_line:
                dbg_warn('websocket upgrade not accepted (no 101)', cat='ws',
                         host=host, status_line=status_line[:60])
                if extra:
                    try:
                        wfile.write(extra)
                        wfile.flush()
                    except Exception:
                        dbg_exc('relaying non-101 WS extra bytes failed',
                                cat='ws', host=host)
                up.close()
                return
            # Represent this connection with the ws/wss scheme (the request line
            # stays the literal `GET /path HTTP/1.1` — that's flow.method/path, not
            # the url). Setting the scheme now makes flow.url wss://host/path for
            # the upgrade row, the frames, and the handshake cache key alike.
            flow.scheme = 'wss' if scheme == 'https' else 'ws'
            dbg_ok('websocket open', cat='ws', host=host, port=port,
                   conn_id=flow.id)
            ctrl.note_status(f'WebSocket open: {flow.url[:70]}')
            # Remember the upgrade-request headers so the History popup's "Send to
            # WS Repeater" can prefill its editable handshake box (a non-display
            # cache; the handshake itself is shown on the upgrade row below).
            ctrl.record_ws_handshake(flow.url, flow.req_headers, conn_id=flow.id)
            # Record the successful upgrade as ONE real transaction row — the
            # captured GET request + its 101 response — via the same path HTTP uses
            # (note_node → record_flow + graph), BEFORE any frames. This is the only
            # place the handshake is shown; frames carry payload only.
            _parts = status_line.split(' ', 2)
            flow.status = 101
            flow.reason = _parts[2].strip() if len(_parts) >= 3 else \
                'Switching Protocols'
            flow.resp_headers = _parse_header_lines(head)
            flow.resp_body = b''
            ctrl.note_node(flow)
            # The id of THIS WebSocket connection = its upgrade row's id (the
            # history record of `flow`). Every frame row stores it as `ws_conn`,
            # so two connections to the same url stay apart (history, HAR,
            # handshake lookup), and "Forward all" suppresses just this socket.
            # Monotonic — never reused.
            conn_id = flow.id
            # Read the client side from the SAME stream the handshake came in on
            # (the TLS socket for wss://, the raw socket for ws://) — never
            # self.connection, which for wss carries ciphertext. Drain anything the
            # buffered reader already pulled in (a frame the client pipelined with
            # the handshake) so the client→server relay doesn't lose it.
            client = self._cli_sock
            client_pending = _drain_reader(self._cli_rfile, client)
            # A WebSocket carries BOTH directions over ONE socket each. A Python
            # SSLSocket is NOT safe for a read and a write happening at the same
            # time from two threads: it shares one TLS/BIO state, so a concurrent
            # read+write corrupts the stream ("bad record mac" / silently dropped
            # frames). The → thread reads `client` while the ← thread writes
            # `client` (and symmetrically for `up`), so guard each socket with its
            # own lock that serialises every SSL op on it. The read/write asymmetry
            # that OpenSSL requires:
            #   • A partial SSL_WRITE (WANT_WRITE) must be retried with NO other SSL
            #     op on that socket in between, or the outgoing record is corrupted
            #     ("bad record mac"). So _sendall_locked holds the lock across ALL
            #     its send retries — one atomic write.
            #   • A partial SSL_READ (WANT_READ) only buffers an incomplete INCOMING
            #     record; it is safe to release the lock and resume the read later
            #     with writes interleaved (separate BIO). So _recv_locked releases
            #     the lock between retries and waits for readability lock-free —
            #     which also avoids a deadlock where a reader holds the lock waiting
            #     for data that can only arrive after the other direction writes.
            # The sockets are NON-BLOCKING so an op never blocks indefinitely under
            # the lock. `stop` ends both directions WITHOUT SSLSocket.shutdown()
            # (it nulls _sslobj on Python 3.12 and breaks the reverse direction);
            # the sockets are closed once, at the end.
            for s in (client, up):
                try:
                    s.setblocking(False)
                except Exception:
                    dbg_exc('setting ws socket non-blocking failed', cat='ws')
            client_lock = threading.Lock()
            up_lock = threading.Lock()
            stop = threading.Event()
            # Self-pipe: a reader blocked in select() wakes the instant the other
            # direction ends (teardown), without any cross-thread socket op.
            try:
                _wake_r, _wake_w = socket.socketpair()
                _wake_r.setblocking(False)
            except Exception:
                dbg_warn('ws wake socketpair unavailable', cat='ws')
                _wake_r = _wake_w = None

            def _wake():
                if _wake_w is not None:
                    try:
                        _wake_w.send(b'\x00')
                    except Exception:
                        pass

            def _recv_locked(sock, lock):
                """Return bytes read from `sock`, b'' on EOF, or None if nothing is
                ready yet. One non-blocking SSL read under the lock (draining any
                further TLS-buffered records in the same hold); on WANT_READ the
                lock is RELEASED and readability is awaited with select() lock-free
                (safe to resume a partial read later, and never starves a writer)."""
                with lock:
                    try:
                        data = sock.recv(65536)
                        if not data:
                            return b''               # clean EOF
                        pend = getattr(sock, 'pending', None)
                        if pend is not None:
                            while pend() > 0:
                                more = sock.recv(65536)
                                if not more:
                                    break
                                data += more
                        return data
                    except (ssl.SSLWantReadError, ssl.SSLWantWriteError,
                            BlockingIOError):
                        pass                         # no complete record yet
                    except Exception:
                        dbg_exc('ws recv failed, ending direction', cat='ws')
                        return b''
                waitfds = [sock] if _wake_r is None else [sock, _wake_r]
                try:
                    select.select(waitfds, [], [], 0.2)
                except Exception:
                    dbg_exc('ws recv select failed, ending direction', cat='ws')
                    return b''
                return None                          # retry (re-checks stop)

            def _sendall_locked(sock, lock, data):
                """Write all of `data` as ONE atomic SSL write: the lock is held
                across EVERY WANT_WRITE/WANT_READ retry (OpenSSL forbids another SSL
                op on this socket between a partial write and its retry), waiting for
                writability WITH the lock held on backpressure (rare, brief).
                Delivers even while the connection winds down. True on success."""
                view = memoryview(data)
                with lock:
                    while view:
                        try:
                            view = view[sock.send(view):]
                            continue
                        except ssl.SSLWantReadError:
                            waitset = ([sock], [], [])
                        except (ssl.SSLWantWriteError, BlockingIOError):
                            waitset = ([], [sock], [])
                        except Exception:
                            dbg_exc('ws send failed, ending direction', cat='ws')
                            return False
                        # Backpressure. Bail if the connection is tearing down, so
                        # this thread can't spin forever on a peer that stopped
                        # reading (which would leave it holding the socket past
                        # teardown). The first send above is always attempted, so a
                        # frame that fits is still delivered even once `stop` is set.
                        if stop.is_set():
                            return False
                        try:
                            select.select(*waitset, 0.2)
                        except Exception:
                            dbg_exc('ws send select failed, ending direction',
                                    cat='ws')
                            return False
                    return True

            def relay(src, dst, src_lock, dst_lock, direction, initial=b''):
                """Pump one direction frame-by-frame: record each frame, apply
                Replacer to text frames, and gate text/binary frames through the
                live interceptor. A frame is forwarded as its ORIGINAL raw bytes
                unless it was modified or intercept-edited (so RSV/extension bits
                on untouched frames are preserved); control frames always pass
                through raw and are never broken. `initial` seeds the decode buffer
                with bytes already received (server bytes after the 101, or a
                client frame drained from the handshake reader). Reads of `src`
                and writes of `dst` are serialised with the reverse direction
                through the per-socket locks (SSLSocket thread-safety)."""
                buf = initial
                while not stop.is_set():
                    pos = 0
                    send_failed = False
                    while True:
                        fr, consumed = ws_decode_frame(buf[pos:])
                        if fr is None:
                            break
                        raw = buf[pos:pos + consumed]
                        pos += consumed
                        out = self._ws_handle_frame(
                            ctrl, flow.url, direction, fr, raw, conn_id)
                        if out and not _sendall_locked(dst, dst_lock, out):
                            send_failed = True
                            break
                    if send_failed:
                        break
                    buf = buf[pos:]
                    chunk = _recv_locked(src, src_lock)
                    if chunk is None:
                        continue            # nothing ready yet — re-check stop
                    if not chunk:
                        break               # EOF
                    buf += chunk
                # This direction ended. Wake the reverse direction at once (so it
                # stops reading and the handler closes the sockets promptly — a
                # lingering upstream connection could clash with a port a later
                # connection reuses) WITHOUT touching its socket from this thread
                # (cross-thread SSLSocket ops corrupt the stream).
                stop.set()
                _wake()

            t = threading.Thread(
                target=relay, args=(client, up, client_lock, up_lock, '→'),
                kwargs={'initial': client_pending}, daemon=True)
            t.start()
            relay(up, client, up_lock, client_lock, '←', initial=extra)
            stop.set()
            _wake()
            t.join(timeout=2)
            dbg_info('websocket closed', cat='ws', host=host, conn_id=flow.id)
        except Exception as e:
            dbg_exc('websocket relay error', cat='ws', host=host, conn_id=flow.id)
            ctrl.note_status(f'WS relay error: {e}')
        finally:
            for _s in (up, locals().get('_wake_r'), locals().get('_wake_w')):
                if _s is not None:
                    try:
                        _s.close()
                    except Exception:
                        dbg_exc('closing ws socket failed', cat='ws')

    def _record_ws_frame(self, ctrl, url, direction, frame, payload=None,
                         conn_id=None):
        """Report a decoded WS frame to the history (text/binary/control).
        `conn_id` is its connection's id (the upgrade row's id)."""
        pl = frame['payload'] if payload is None else payload
        if frame['opcode'] == 0x2:              # binary
            text = f'[binary {len(pl)} bytes] ' + bytes_to_hex(pl[:64])
        else:                                   # text / close / ping / pong
            text = pl.decode('utf-8', 'replace')
        ctrl.note_ws({'url': url, 'kind': 'ws', 'direction': direction,
                      'opcode_name': frame['opcode_name'], 'text': text,
                      'size': frame['length'],
                      'fin': bool(frame.get('fin')),
                      'masked': bool(frame.get('masked')),
                      'conn_id': conn_id})

    def _ws_handle_frame(self, ctrl, url, direction, frame, raw, conn_id=None):
        """Record, (optionally) Replacer-rewrite, and live-intercept one WS frame.
        `conn_id` identifies this WebSocket connection so a 'forward all' suppress
        applies per-stream.
        Returns the bytes to forward, or None to DROP. Control frames (close/ping/
        pong/continuation) are recorded and passed through as their original raw
        bytes. Text/binary frames keep their raw bytes unless the Replacer or the
        interactive gate changed them, in which case they are re-encoded with the
        correct masking for the direction."""
        opcode = frame['opcode']
        # Control + continuation frames: never modified or broken.
        if opcode not in (0x1, 0x2):
            self._record_ws_frame(ctrl, url, direction, frame, conn_id=conn_id)
            return raw
        payload = frame['payload']
        modified = False
        # Replacer on text frames.
        if opcode == 0x1 and ctrl.replacer_rules:
            phase = 'request' if direction == '→' else 'response'
            _, _, newtext, n = apply_replacers(
                rules=ctrl.replacer_rules, phase=phase, url=url,
                firstline='', headers={},
                body=payload.decode('utf-8', 'replace'))
            if n:
                payload, modified = newtext.encode('utf-8'), True
        # Record what the user will see (after Replacer, before manual edit).
        self._record_ws_frame(ctrl, url, direction, frame, payload, conn_id)
        # Live interactive gate (pause/edit/drop).
        action, new_payload = ctrl.intercept_ws_frame(
            direction, url, frame, payload, conn_id)
        if action == 'drop':
            dbg_warn('ws frame dropped at intercept gate', cat='ws',
                     direction=direction, opcode=opcode, conn_id=conn_id)
            return None
        if new_payload != payload:
            dbg('ws frame edited at intercept gate', cat='ws',
                direction=direction, opcode=opcode, conn_id=conn_id,
                new_len=len(new_payload))
            payload, modified = new_payload, True
        if not modified:
            return raw
        return ws_encode_frame(payload, opcode=opcode, fin=frame['fin'],
                               mask=(direction == '→'))

    # ── Server-Sent Events relay (feature #1) ──
    def _serve_sse(self, wfile, flow):
        """Stream a text/event-stream response to the client, recording each SSE
        event as it arrives (instead of the requests path, which would block
        buffering an open-ended stream)."""
        ctrl = self.server.controller
        if not REQUESTS_AVAILABLE:
            self._write_simple(wfile, 502, 'SSE needs requests')
            return
        h = {k: v for k, v in flow.req_headers.items()
             if k.lower() not in _HOP_BY_HOP
             and k.lower() not in ('host', 'content-length')}
        apply_anon(h)                           # anonymise UA/client hints when ON
        inject_custom_headers(h)
        inject_replace_headers(h)
        apply_force_fresh(h)
        _narrow_accept_encoding(h)
        try:
            r = upstream_request(flow.method, flow.url, headers=h,
                                 data=flow.req_body or None, stream=True,
                                 allow_redirects=False, verify=False, timeout=30)
        except Exception as e:
            dbg_warn('SSE upstream request failed', cat='proxy', host=flow.host,
                     err=e)
            self._write_simple(wfile, 502, f'SSE upstream error: {e}')
            return
        # Relay status + headers (drop framing headers; close-delimited stream).
        hdr = [f'HTTP/1.1 {r.status_code} {r.reason or ""}'.rstrip()]
        keep_ce = bool(_undecoded_encoding(r.headers))
        for k, v in r.headers.items():
            if k.lower() in ('content-length', 'transfer-encoding', 'connection'):
                continue
            if k.lower() == 'content-encoding' and not keep_ce:
                continue
            hdr.append(f'{k}: {v}')
        hdr.append('Connection: close')
        try:
            wfile.write(('\r\n'.join(hdr) + '\r\n\r\n').encode('latin-1',
                                                               'replace'))
            wfile.flush()
        except Exception:
            dbg_exc('writing SSE response headers failed', cat='proxy',
                    host=flow.host)
            return
        dbg_info('SSE stream open', cat='proxy', host=flow.host,
                 status=r.status_code)
        ctrl.note_status(f'SSE stream open: {flow.url[:70]}')
        buf = ''
        events_seen = 0
        try:
            for chunk in r.iter_content(chunk_size=1024):
                if not chunk:
                    continue
                try:
                    wfile.write(chunk)
                    wfile.flush()
                except Exception:
                    dbg_exc('SSE client write failed, stream ended', cat='proxy',
                            host=flow.host)
                    break
                buf += chunk.decode('utf-8', 'replace')
                events, buf = sse_iter_events(buf)
                for ev in events:
                    events_seen += 1
                    ctrl.note_ws({'url': flow.url, 'kind': 'sse',
                                  'direction': '←',
                                  'opcode_name': ev.get('event') or 'message',
                                  'text': ev.get('data') or '',
                                  'size': len(ev.get('data') or '')})
        except Exception:
            dbg_exc('SSE stream read ended with error', cat='proxy',
                    host=flow.host, events=events_seen)
        finally:
            dbg_info('SSE stream closed', cat='proxy', host=flow.host,
                     events=events_seen)
            try:
                r.close()
            except Exception:
                dbg_exc('closing SSE upstream response failed', cat='proxy')

    @staticmethod
    def _write_bytes(wfile, status, reason, body, ctype):
        """Write a complete response with an explicit body + content type."""
        try:
            head = (f'HTTP/1.1 {status} {reason}\r\n'
                    f'Content-Type: {ctype}\r\n'
                    f'Content-Length: {len(body)}\r\n'
                    f'Connection: close\r\n\r\n').encode('latin-1', 'replace')
            wfile.write(head + body)
            wfile.flush()
        except Exception:
            dbg_exc('writing byte response to client failed', cat='proxy',
                    status=status)

    @staticmethod
    def _write_simple(wfile, status, msg):
        """Write a tiny text/plain response (used for blocks/drops/errors)."""
        body = msg.encode()
        try:
            wfile.write((f'HTTP/1.1 {status} {msg}\r\n'
                         f'Content-Type: text/plain\r\n'
                         f'Content-Length: {len(body)}\r\n'
                         f'Connection: close\r\n\r\n').encode() + body)
            wfile.flush()
        except Exception:
            dbg_exc('writing simple response to client failed', cat='proxy',
                    status=status)

    @staticmethod
    def _write_response(wfile, flow: ProxyFlow):
        """Write the flow's response back to the client, recomputing
        Content-Length."""
        out = flow.resp_body
        body = out if isinstance(out, bytes) \
            else str(out).encode('utf-8', 'replace')
        lines = [f'HTTP/1.1 {flow.status} {flow.reason}']
        for k, v in flow.resp_headers.items():
            lines.append(f'{k}: {v}')
        lines.append(f'Content-Length: {len(body)}')
        head = ('\r\n'.join(lines) + '\r\n\r\n').encode('iso-8859-1', 'replace')
        try:
            wfile.write(head + body)
            wfile.flush()
        except Exception:
            dbg_exc('writing response to client failed', cat='proxy',
                    status=flow.status, body_len=len(body))


# ─────────────────────────────────────────────
# Replacer engine (feature #3) — pure, testable rewrite of a message's
# first line / headers / body from a list of ReplacerRule. Operates on plain
# data (no ProxyFlow, no Tk) so QA can unit-test it directly as
# mitmagick.apply_replacers(...). The proxy calls it once per direction.
# ─────────────────────────────────────────────
def _parse_cookie_header(value):
    """Parse a `Cookie:` header value into an ordered {name: value} dict,
    preserving first-seen order and skipping blank / malformed pairs."""
    out = {}
    for part in (value or '').split(';'):
        part = part.strip()
        if not part or '=' not in part:
            continue
        name, _, val = part.partition('=')
        name = name.strip()
        if name:
            out[name] = val.strip()
    return out


def apply_replacers(rules, phase, url, firstline, headers, body):
    """Apply every enabled ReplacerRule that targets `phase` ('request' or
    'response') to a message, returning rewritten copies.

    Args:
        rules: iterable of ReplacerRule.
        phase: 'request' or 'response' — a rule applies when its target's
            direction ('req_*' ↔ request, 'resp_*' ↔ response) matches.
        url: the request's absolute URL, matched against each rule's url_regex
            (empty url_regex = always).
        firstline: the request line or status line (str) — the '*_firstline'
            targets rewrite this.
        headers: a {name: value} dict (original-case keys). A '*_header' rule
            matches on header NAME == rule.match (case-insensitive): an empty
            replacement deletes the header, a non-empty one sets/adds it.
        body: the body as text (str) — the '*_body' targets rewrite this.

    Returns:
        (firstline, headers, body, applied) — new copies plus the count of rules
        that fired. Inputs are not mutated.
    """
    want = 'req' if phase == 'request' else 'resp'
    headers = dict(headers or {})
    firstline = firstline or ''
    body = body if isinstance(body, str) else (body or '')
    applied = 0
    for rule in (rules or []):
        if not getattr(rule, 'enabled', True):
            continue
        target = getattr(rule, 'target', '')
        if not target.startswith(want + '_'):
            continue
        if rule.url_regex:
            try:
                if not re.search(rule.url_regex, url or ''):
                    continue
            except re.error as e:
                dbg_warn('replacer url_regex invalid, rule skipped', cat='proxy',
                         err=e)
                continue
        kind = target.split('_', 1)[1]          # 'header' | 'body' | 'firstline'
        if kind == 'header':
            name = (rule.match or '').strip()
            if not name:
                continue
            existing = [k for k in headers if k.lower() == name.lower()]
            if rule.replacement == '':          # delete
                if existing:
                    for k in existing:
                        del headers[k]
                    applied += 1
            else:                                # set (or add)
                if existing:
                    for k in existing:
                        headers[k] = rule.replacement
                else:
                    headers[name] = rule.replacement
                applied += 1
        else:
            subject = firstline if kind == 'firstline' else body
            new = _replacer_sub(rule, subject)
            if new != subject:
                applied += 1
                if kind == 'firstline':
                    firstline = new
                else:
                    body = new
    return firstline, headers, body, applied


def _replacer_sub(rule, text):
    """Apply one body/first-line ReplacerRule to `text`: a regex substitution
    when rule.is_regex (bad patterns are skipped), else a literal replace."""
    if not rule.match:
        return text
    if rule.is_regex:
        try:
            return re.sub(rule.match, rule.replacement, text)
        except re.error as e:
            dbg_warn('replacer regex invalid, text unchanged', cat='proxy', err=e)
            return text
    return text.replace(rule.match, rule.replacement)


# ─────────────────────────────────────────────
# History backend (feature #5) — pure, testable filter / full-text regex
# search / two-message diff over plain history record dicts (the dict shape
# produced by ProxyPanel.record_flow/record_external/record_node, carrying the
# annotation keys tags/note/flag). Reachable as mitmagick.history_* for QA.
# ─────────────────────────────────────────────
def _status_matches(code, spec: str) -> bool:
    """Whether HTTP `code` (int or None) matches one status token: an exact code
    ('200'), a class wildcard ('2xx'/'4XX'), or '' (any)."""
    spec = (spec or '').strip()
    if not spec:
        return True
    if code is None:
        return False
    spec = spec.lower()
    if spec.endswith('xx') and len(spec) == 3 and spec[0].isdigit():
        return str(code)[:1] == spec[0]
    return str(code) == spec


def history_matches_filter(rec, method='', status='', tag='', note='',
                           url_regex='') -> bool:
    """Whether one history record passes the rich filter (feature #5). Every
    criterion is AND-ed; an empty criterion is a wildcard. `method` and `status`
    accept comma-separated alternatives (e.g. 'GET,POST', '2xx,404'). `tag` is a
    case-insensitive substring over the record's tags, `note` a substring over
    its note, `url_regex` a regex over the URL (a bad regex matches nothing)."""
    if method:
        alts = [m.strip().upper() for m in method.split(',') if m.strip()]
        if alts and (rec.get('method', '') or '').upper() not in alts:
            return False
    if status:
        alts = [s for s in (t.strip() for t in status.split(',')) if s]
        if alts and not any(_status_matches(rec.get('status'), s) for s in alts):
            return False
    if tag:
        tags = [str(t).lower() for t in (rec.get('tags') or [])]
        if not any(tag.lower() in t for t in tags):
            return False
    if note:
        if note.lower() not in (rec.get('note', '') or '').lower():
            return False
    if url_regex:
        try:
            if not re.search(url_regex, rec.get('url', '') or ''):
                return False
        except re.error as e:
            dbg_warn('history filter url_regex invalid', cat='proxy-ui', err=e)
            return False
    return True


def history_filter(records, method='', status='', tag='', note='',
                   url_regex='') -> list:
    """Return the records passing history_matches_filter() with the given fields."""
    return [r for r in (records or [])
            if history_matches_filter(r, method, status, tag, note, url_regex)]


def history_search_haystack(rec) -> str:
    """The full-text search subject for a record: request headers + request body +
    response headers + response body, newline-joined (feature #5 regex search
    spans headers AND bodies of both sides)."""
    return '\n'.join(str(rec.get(k, '') or '') for k in
                     ('req_head', 'req_body', 'resp_head', 'resp_body'))


def history_search(records, query, is_regex=True) -> list:
    """Records whose request/response headers or bodies match `query`. Regex when
    is_regex (a bad pattern matches nothing), else a case-insensitive substring.
    Empty query returns all records."""
    if not query:
        return list(records or [])
    if is_regex:
        try:
            rx = re.compile(query, re.IGNORECASE | re.MULTILINE)
        except re.error as e:
            dbg_warn('history search regex invalid', cat='proxy-ui', err=e)
            return []
        return [r for r in (records or [])
                if rx.search(history_search_haystack(r))]
    q = query.lower()
    return [r for r in (records or [])
            if q in history_search_haystack(r).lower()]


# ─────────────────────────────────────────────
# WebSocket + Server-Sent-Events codecs (feature #1) — PURE, testable framing
# with no sockets, so QA can exercise them directly as mitmagick.ws_* / *_sse.
# The proxy's tunnel code (added separately) uses these to observe, edit, replay
# and fuzz WS frames and to split SSE streams into events.
# ─────────────────────────────────────────────
WS_OPCODES = {0x0: 'continuation', 0x1: 'text', 0x2: 'binary',
              0x8: 'close', 0x9: 'ping', 0xA: 'pong'}


def ws_opcode_name(opcode: int) -> str:
    """Human name for a WebSocket opcode (e.g. 0x1 → 'text')."""
    return WS_OPCODES.get(opcode, f'0x{opcode:x}')


def ws_frame_info_line(opcode_name, length, fin=None, masked=None) -> str:
    """A concise, frame-focused info line for a WebSocket frame's single header
    box, e.g. 'opcode=text  fin=1  len=4  masked=yes'. `fin`/`masked` are included
    only when known (None → omitted, e.g. for SSE events). The url/direction live
    in the row's columns and on the connection row, so they're not repeated here."""
    parts = [f'opcode={opcode_name or "text"}']
    if fin is not None:
        parts.append(f'fin={1 if fin else 0}')
    parts.append(f'len={int(length or 0)}')
    if masked is not None:
        parts.append(f'masked={"yes" if masked else "no"}')
    return '  '.join(parts)


_WS_OPCODE_BY_NAME = {v: k for k, v in WS_OPCODES.items()}


def ws_opcode_from_name(name, default=0x1) -> int:
    """Inverse of ws_opcode_name: 'text' → 0x1, '0x1'/'1' → 1, else `default`
    (0x1/text). Used to put a numeric opcode back into a HAR _webSocketMessages
    item from a history row whose only opcode record is its name."""
    if isinstance(name, int):
        return name
    s = str(name or '').strip().lower()
    if s in _WS_OPCODE_BY_NAME:
        return _WS_OPCODE_BY_NAME[s]
    try:
        return int(s, 16) if s.startswith('0x') else int(s)
    except (ValueError, TypeError) as e:
        dbg('ws opcode name unparseable, using default', cat='ws', name=s, err=e)
        return default


def ws_decode_frame(data):
    """Decode ONE WebSocket frame (RFC 6455) from the front of `data` (bytes).

    Returns (frame, consumed) where `frame` is a dict and `consumed` is how many
    bytes the frame occupied, or (None, 0) when `data` doesn't yet hold a complete
    frame (caller should read more). `frame` keys:
        fin (bool), opcode (int), opcode_name (str), masked (bool),
        mask_key (bytes|None), payload (bytes, UNMASKED), length (int payload len).
    """
    if data is None or len(data) < 2:
        return None, 0
    b0, b1 = data[0], data[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    pos = 2
    if length == 126:
        if len(data) < pos + 2:
            return None, 0
        length = int.from_bytes(data[pos:pos + 2], 'big')
        pos += 2
    elif length == 127:
        if len(data) < pos + 8:
            return None, 0
        length = int.from_bytes(data[pos:pos + 8], 'big')
        pos += 8
    mask_key = None
    if masked:
        if len(data) < pos + 4:
            return None, 0
        mask_key = bytes(data[pos:pos + 4])
        pos += 4
    if len(data) < pos + length:
        return None, 0
    payload = bytes(data[pos:pos + length])
    if masked and mask_key:
        payload = bytes(payload[i] ^ mask_key[i % 4] for i in range(len(payload)))
    return ({'fin': fin, 'opcode': opcode, 'opcode_name': ws_opcode_name(opcode),
             'masked': masked, 'mask_key': mask_key, 'payload': payload,
             'length': length}, pos + length)


def ws_encode_frame(payload, opcode=0x1, fin=True, mask=False, mask_key=None):
    """Encode ONE WebSocket frame (RFC 6455). `payload` may be str (UTF-8 encoded)
    or bytes. When `mask` is True a 4-byte key is used (given or random) — client→
    server frames must be masked, server→client frames must not. Returns bytes."""
    if isinstance(payload, str):
        payload = payload.encode('utf-8')
    payload = bytes(payload or b'')
    out = bytearray()
    out.append((0x80 if fin else 0) | (opcode & 0x0F))
    n = len(payload)
    mbit = 0x80 if mask else 0
    if n < 126:
        out.append(mbit | n)
    elif n < 65536:
        out.append(mbit | 126)
        out += n.to_bytes(2, 'big')
    else:
        out.append(mbit | 127)
        out += n.to_bytes(8, 'big')
    if mask:
        if mask_key is None:
            mask_key = bytes(random.getrandbits(8) for _ in range(4))
        mask_key = bytes(mask_key[:4])
        out += mask_key
        out += bytes(payload[i] ^ mask_key[i % 4] for i in range(n))
    else:
        out += payload
    return bytes(out)


def ws_iter_frames(buf):
    """Decode as many whole WebSocket frames as `buf` (bytes) holds. Returns
    (frames, leftover_bytes) — `leftover` is the trailing partial frame to prepend
    to the next read."""
    frames, pos = [], 0
    data = bytes(buf or b'')
    while True:
        frame, consumed = ws_decode_frame(data[pos:])
        if frame is None:
            break
        frames.append(frame)
        pos += consumed
    return frames, data[pos:]


def bytes_to_hex(data) -> str:
    """Render bytes as a space-separated hex string for the binary-frame editor
    (e.g. b'AB' → '41 42'). Pure — QA-testable."""
    if isinstance(data, str):
        data = data.encode('utf-8', 'replace')
    return ' '.join(f'{b:02x}' for b in bytes(data or b''))


def hex_to_bytes(text) -> bytes:
    """Parse a hex string (spaces/newlines/0x prefixes tolerated) back into bytes;
    inverse of bytes_to_hex(). Raises ValueError on a non-hex/odd-length token."""
    cleaned = (text or '').replace('0x', '').replace(',', ' ')
    tokens = cleaned.split()
    if len(tokens) == 1 and len(tokens[0]) % 2 == 0:
        # one run of hex digits, no separators
        return bytes.fromhex(tokens[0])
    out = bytearray()
    for tok in tokens:
        if len(tok) % 2 != 0:
            raise ValueError(f'odd-length hex token: {tok!r}')
        out += bytes.fromhex(tok)
    return bytes(out)


def ws_should_break(breakpoints, direction, url, frame) -> bool:
    """Whether a live WebSocket frame should be paused for interception
    (feature #1). Unlike the HTTP gate there is NO legacy break-all: with no
    enabled breakpoint rules, WS frames always pass through. A rule matches on
    url_regex (the WS URL) and/or body_regex (the frame's text payload); the
    phase is 'request' for an outbound (client→server, '→') frame, 'response' for
    an inbound ('←') one. Control frames are never broken (handled by the caller)."""
    enabled = [r for r in (breakpoints or []) if getattr(r, 'enabled', True)]
    if not enabled:
        return False
    phase = 'request' if direction == '→' else 'response'
    payload = frame.get('payload', b'') if isinstance(frame, dict) else b''
    text = (payload.decode('utf-8', 'replace')
            if isinstance(payload, (bytes, bytearray)) else str(payload))
    return any(r.matches(phase, url, '', '', text) for r in enabled)


class _WSTrap:
    """One paused WebSocket frame awaiting the user's forward/edit/drop decision.
    The relay thread blocks on `event`; the UI fills `payload`/`dropped` and sets
    it. `frame` is the decode dict (for display)."""
    def __init__(self, direction, url, frame, payload, conn_id=None):
        self.direction = direction
        self.url = url
        self.frame = frame
        self.payload = payload          # bytes to forward (edited by the UI)
        self.conn_id = conn_id          # which WebSocket connection (per-stream)
        self.dropped = False
        self.event = threading.Event()


def _drain_reader(rfile, sock):
    """Return any bytes already pulled into `rfile`'s buffer but not yet consumed —
    e.g. a WebSocket data frame a client pipelined right after its handshake — so
    the frame relay doesn't lose them when it switches to reading the raw socket.

    Never blocks: returns b'' when the buffer is empty, when the reader is
    unbuffered (the wss path uses makefile(buffering=0), so nothing is ever
    stranded there), or when peeking would have to touch the socket. Restores the
    socket's blocking state afterwards."""
    if rfile is None:
        return b''
    peek = getattr(rfile, 'peek', None)
    if peek is None:
        return b''                      # unbuffered reader → nothing buffered
    prev_to = None
    restore = False
    try:
        prev_to = sock.gettimeout()
        sock.setblocking(False)
        restore = True
    except Exception:
        dbg_exc('draining reader: setblocking failed', cat='ws')
    data = b''
    try:
        buffered = peek(0)              # buffered bytes; at most one raw read
        if buffered:
            data = rfile.read(len(buffered)) or b''
    except (BlockingIOError, ssl.SSLWantReadError, OSError, ValueError) as e:
        dbg('draining reader: nothing buffered', cat='ws', err=e)
    finally:
        if restore:
            try:
                sock.settimeout(prev_to)
            except Exception:
                dbg_exc('draining reader: restore timeout failed', cat='ws')
    return data


def _recv_until(sock, delim, limit=65536):
    """Read from `sock` until `delim` appears (or EOF/limit). Returns
    (data_up_to_and_including_delim, extra_bytes_after_delim)."""
    data = b''
    while delim not in data and len(data) < limit:
        try:
            chunk = sock.recv(4096)
        except Exception:
            dbg_exc('recv_until socket read failed', cat='ws')
            break
        if not chunk:
            break
        data += chunk
    idx = data.find(delim)
    if idx == -1:
        return data, b''
    cut = idx + len(delim)
    return data[:cut], data[cut:]


def ws_replay(url, frames, extra_headers=None, timeout=10, max_recv=16):
    """Open a NEW WebSocket connection to `url` and send `frames` (feature #1
    replay/fuzz — deterministic, never reuses a live stream). Each item in
    `frames` is a str/bytes payload (sent as a masked client text/binary frame) or
    a dict {'payload', 'opcode', 'fin'}. Returns the server frames received back
    (list of decode dicts), up to `max_recv`. Best-effort: returns [] on failure.
    Requires a ws:// or wss:// (or http/https) URL."""
    pu = urlparse(url)
    secure = pu.scheme in ('wss', 'https')
    host = pu.hostname or ''
    port = pu.port or (443 if secure else 80)
    path = (pu.path or '/') + (('?' + pu.query) if pu.query else '')
    key = base64.b64encode(bytes(random.getrandbits(8) for _ in range(16))).decode()
    lines = [f'GET {path} HTTP/1.1', f'Host: {host}',
             'Upgrade: websocket', 'Connection: Upgrade',
             f'Sec-WebSocket-Key: {key}', 'Sec-WebSocket-Version: 13']
    for k, v in (extra_headers or {}).items():
        lines.append(f'{k}: {v}')
    handshake = ('\r\n'.join(lines) + '\r\n\r\n').encode('latin-1', 'replace')
    dbg_info('ws replay opening connection', cat='ws', host=host, port=port,
             frames=len(frames or []))
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        if secure:
            sctx = ssl.create_default_context()
            sctx.check_hostname = False
            sctx.verify_mode = ssl.CERT_NONE
            sock = sctx.wrap_socket(sock, server_hostname=host)
    except Exception:
        dbg_exc('ws replay connect failed', cat='ws', host=host, port=port)
        return []
    received = []
    try:
        sock.sendall(handshake)
        head, extra = _recv_until(sock, b'\r\n\r\n')
        if b' 101 ' not in head.split(b'\r\n', 1)[0]:
            dbg_warn('ws replay upgrade not accepted (no 101)', cat='ws',
                     host=host)
            sock.close()
            return []
        for item in (frames or []):
            if isinstance(item, dict):
                payload = item.get('payload', '')
                opcode = item.get('opcode', 0x1)
                fin = item.get('fin', True)
            else:
                payload = item
                opcode = 0x2 if isinstance(item, (bytes, bytearray)) else 0x1
                fin = True
            sock.sendall(ws_encode_frame(payload, opcode=opcode, fin=fin,
                                         mask=True))
        sock.settimeout(timeout)
        buf = extra
        while len(received) < max_recv:
            frames_in, buf = ws_iter_frames(buf)
            received.extend(frames_in)
            if len(received) >= max_recv:
                break
            try:
                chunk = sock.recv(65536)
            except Exception:
                dbg('ws replay recv ended', cat='ws', host=host)
                break
            if not chunk:
                break
            buf += chunk
        dbg_ok('ws replay complete', cat='ws', host=host, received=len(received))
    except Exception:
        dbg_exc('ws replay session failed', cat='ws', host=host)
    finally:
        try:
            sock.close()
        except Exception:
            dbg_exc('ws replay socket close failed', cat='ws')
    return received[:max_recv]


def parse_sse(text: str) -> list:
    """Parse a complete Server-Sent-Events stream (text/event-stream) into a list
    of event dicts (feature #1). Each event: {'event','data','id','retry'} where
    `data` joins multi-line data fields with '\\n'. Blank line = event boundary;
    a line starting ':' is a comment (ignored). Trailing partial event (no final
    blank line) is still emitted if it carried any field."""
    events, cur = [], {'event': '', 'data': [], 'id': '', 'retry': None}

    def flush():
        if cur['data'] or cur['event'] or cur['id'] or cur['retry'] is not None:
            events.append({'event': cur['event'] or 'message',
                           'data': '\n'.join(cur['data']),
                           'id': cur['id'], 'retry': cur['retry']})
        cur['event'], cur['data'], cur['id'], cur['retry'] = '', [], '', None

    for raw in (text or '').replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        if raw == '':
            flush()
            continue
        if raw.startswith(':'):
            continue
        field, _, value = raw.partition(':')
        if value.startswith(' '):
            value = value[1:]
        if field == 'event':
            cur['event'] = value
        elif field == 'data':
            cur['data'].append(value)
        elif field == 'id':
            cur['id'] = value
        elif field == 'retry':
            try:
                cur['retry'] = int(value)
            except ValueError:
                dbg('sse retry field not an int, ignored', cat='proxy')
    flush()
    return events


def sse_iter_events(buf: str):
    """Incremental SSE split: given accumulated text `buf`, return (events,
    leftover) where complete events (terminated by a blank line) are parsed and
    `leftover` is the unterminated tail to carry into the next read."""
    text = buf or ''
    norm = text.replace('\r\n', '\n').replace('\r', '\n')
    idx = norm.rfind('\n\n')
    if idx == -1:
        return [], text
    complete, leftover = norm[:idx + 2], norm[idx + 2:]
    return parse_sse(complete), leftover


def parse_har(data) -> list:
    """Parse a HAR capture (feature #4) into history record dicts matching the
    proxy's own shape (so they drop straight into the history list and graph).
    `data` is a HAR dict or its JSON text/bytes. Tolerant of missing fields;
    entries without a URL are skipped. Each record carries the annotation keys
    and source='proxy'. Pure — no I/O, so QA can test it directly."""
    if isinstance(data, (str, bytes, bytearray)):
        data = json.loads(data)
    entries = (((data or {}).get('log') or {}).get('entries')) or []
    dbg_info('parsing HAR', cat='proxy', entries=len(entries))
    records = []
    for e in entries:
        req = e.get('request') or {}
        resp = e.get('response') or {}
        url = req.get('url') or ''
        if not url:
            continue
        # A WebSocket connection entry (Chrome extension): its GET→101 is parsed
        # below like any entry — that IS the upgrade/connection row (it carries the
        # handshake) — and its _webSocketMessages become WS frame rows emitted
        # right AFTER it. The connection url is shown as ws:// / wss://.
        ws_msgs = e.get('_webSocketMessages')
        if isinstance(ws_msgs, list) and ws_msgs:
            url = _ws_scheme_url(url)
        method = (req.get('method') or 'GET').upper()
        req_headers = {h.get('name', ''): h.get('value', '')
                       for h in (req.get('headers') or []) if h.get('name')}
        resp_headers = {h.get('name', ''): h.get('value', '')
                        for h in (resp.get('headers') or []) if h.get('name')}
        post = req.get('postData') or {}
        req_raw = _har_body_bytes(post, ('encoding', '_encoding'))
        content = resp.get('content') or {}
        resp_raw = _har_body_bytes(content, ('encoding',))
        # Same shape as a live record: text views decoded per Content-Encoding,
        # exact bytes in *_raw when the text can't reproduce them, media bytes
        # in resp_bytes.
        req_body = decoded_text(req_raw, req_headers)
        resp_body = decoded_text(resp_raw, resp_headers)
        media = media_record_fields(content.get('mimeType', ''), resp_raw) \
            if str(content.get('encoding') or '').lower() == 'base64' else {}
        status = resp.get('status')
        if status in (0, None):
            status = None
        reason = resp.get('statusText', '') or ''
        pu = urlparse(url)
        path = (pu.path or '/') + (('?' + pu.query) if pu.query else '')
        rlines = [f'{method} {path} {req.get("httpVersion") or "HTTP/1.1"}']
        if pu.netloc and not any(k.lower() == 'host' for k in req_headers):
            rlines.append(f'Host: {pu.netloc}')
        rlines += [f'{k}: {v}' for k, v in req_headers.items()]
        req_head = '\n'.join(rlines)
        slines = [(f'{resp.get("httpVersion") or "HTTP/1.1"} '
                   f'{status if status is not None else ""} {reason}').rstrip()]
        slines += [f'{k}: {v}' for k, v in resp_headers.items()]
        resp_head = '\n'.join(slines)
        records.append({
            'id': next(ProxyFlow._ids),
            'source': 'proxy',
            'method': method, 'url': url, 'status': status, 'reason': reason,
            'req_size': len(req_raw),
            'resp_size': len(resp_raw),
            'time_ms': (float(e['time']) if isinstance(e.get('time'), (int, float))
                        and e['time'] >= 0 else None),
            'req_headers': req_headers, 'resp_headers': resp_headers,
            'req_head': req_head, 'req_body': req_body,
            'resp_head': resp_head, 'resp_body': resp_body,
            'tags': [], 'note': '', 'flag': '',
        })
        records[-1].update(media)
        for key, raw, text in (('req_raw', req_raw, req_body),
                               ('resp_raw', resp_raw, resp_body)):
            if faithful_raw(raw, text) is not None:
                records[-1][key] = raw
        # Emit this connection's frames AFTER its upgrade row (payload only; the
        # handshake lives on the upgrade row just appended). Each frame's ws_conn
        # is that upgrade row's id, so connections to one url stay apart.
        if isinstance(ws_msgs, list):
            up_id = records[-1]['id']
            for msg in ws_msgs:
                if not isinstance(msg, dict):
                    continue
                send = str(msg.get('type', '')).lower() != 'receive'
                fdata = msg.get('data') or ''
                if not isinstance(fdata, str):
                    fdata = str(fdata)
                op = ws_opcode_name(msg.get('opcode', 0x1)) \
                    if isinstance(msg.get('opcode'), int) \
                    else (msg.get('opcode') or 'text')
                fsize = len(fdata.encode('utf-8', 'replace'))
                # fin/masked from the item when present, else derived: a frame is
                # final (fin=1) and client→server frames are masked, server→client
                # are not.
                fin_b = True if msg.get('fin') is None else bool(msg.get('fin'))
                masked_b = send if msg.get('masked') is None \
                    else bool(msg.get('masked'))
                info = ws_frame_info_line(op, fsize, fin=fin_b, masked=masked_b)
                arrow = '→' if send else '←'
                records.append({
                    'id': next(ProxyFlow._ids), 'source': 'proxy',
                    'method': f'WS{arrow}', 'url': url,
                    'status': None, 'reason': op,
                    'req_size': fsize if send else 0,
                    'resp_size': 0 if send else fsize,
                    'time_ms': None,
                    'req_headers': {}, 'resp_headers': {},
                    'req_head': info if send else '',
                    'req_body': fdata if send else '',
                    'resp_head': '' if send else info,
                    'resp_body': '' if send else fdata,
                    'tags': [], 'note': '', 'flag': '',
                    'ws_fin': fin_b, 'ws_masked': masked_b,
                    'ws_conn': up_id,
                })
    dbg_ok('HAR parsed', cat='proxy', records=len(records))
    return records


def _har_body_bytes(part: dict, enc_keys) -> bytes:
    """The exact bytes of a HAR postData/content: base64-decoded when one of
    `enc_keys` says 'base64' (content.encoding per HAR 1.2; postData has no
    standard field, so build_har writes 'encoding' + the '_encoding'
    extension), else the text's UTF-8."""
    text = part.get('text') or ''
    if any(str(part.get(k) or '').lower() == 'base64' for k in enc_keys):
        try:
            return base64.b64decode(text)
        except Exception:
            dbg_warn('HAR base64 body decode failed, using raw text', cat='proxy',
                     text_len=len(text))
    return text.encode('utf-8')


def _har_body_fields(raw: bytes) -> dict:
    """HAR text fields for exact body bytes: plain text when they're valid
    UTF-8, else base64 with encoding='base64' — lossless either way."""
    if _is_utf8(raw):
        return {'text': raw.decode('utf-8')}
    return {'text': base64.b64encode(raw).decode('ascii'), 'encoding': 'base64'}


def _is_utf8(raw) -> bool:
    try:
        raw.decode('utf-8')
        return True
    except Exception:
        return False


def _har_http_version(head, default='HTTP/1.1', where='request'):
    """Pull the HTTP version token back out of a stored first-line, so build_har
    round-trips what parse_har wrote. request first-line is
    `METHOD path VERSION`; response is `VERSION status reason`."""
    line = str(head or '').split('\n', 1)[0].strip()
    if not line:
        return default
    parts = line.split()
    if where == 'response':
        tok = parts[0] if parts else ''
    else:
        tok = parts[2] if len(parts) >= 3 else ''
    return tok if tok.upper().startswith('HTTP/') else default


def build_har(records, app_version='1.0', ws_handshakes=None) -> dict:
    """Reverse of parse_har (feature #4): turn proxy history record dicts into a
    HAR 1.2 log. `records` is an iterable of the proxy's own record shape (keys:
    method, url, status, reason, req_headers, resp_headers, req_body, resp_body,
    req_head, resp_head; optional req_raw/resp_raw/resp_bytes). Bodies are the
    record's exact bytes — the ones its headers describe — as text when valid
    UTF-8, else base64, so parse_har(build_har(recs)) is lossless. Returns a
    HAR dict ready for json.dump. Pure — no I/O.

    WebSocket frame rows (method 'WS→' / 'WS←', as app._note_ws stores them) are
    NOT emitted as bogus HTTP entries; they ride on their connection's upgrade
    row (GET → 101) as a Chrome-style `_webSocketMessages` array — the upgrade
    row whose id is the frame's `ws_conn`. Frames whose upgrade row isn't in
    `records` get one synthesized GET → 101 entry per connection. `ws_handshakes`
    is an optional {conn_id or url: request-headers-dict} (e.g. from
    controller.ws_handshake) used for a synthesized entry's request headers; with
    neither key present it gets a minimal set derived from the url. SSE rows are
    left on their existing (HTTP-entry)
    path — this only reshapes WebSocket rows."""
    ws_handshakes = ws_handshakes or {}
    def _headers_list(hdrs):
        return [{'name': str(k), 'value': str(v)}
                for k, v in (hdrs or {}).items()]

    def _exact(rec, side):
        """The record's exact body bytes: media bytes, else the wire bytes kept
        in *_raw, else the text's UTF-8 (a plain-text body is its text)."""
        raw = rec.get('resp_bytes') if side == 'resp' else None
        if not isinstance(raw, (bytes, bytearray)) or not raw:
            raw = rec.get(side + '_raw')
        if isinstance(raw, (bytes, bytearray)) and raw:
            return bytes(raw)
        body = rec.get(side + '_body') or ''
        return body if isinstance(body, bytes) else body.encode('utf-8')

    entries = []
    # Pre-group WS frame rows by their (ws-normalised) url, so each upgrade row can
    # claim its frames even though they appear AFTER it in the records.
    # A frame belongs to ONE connection: the upgrade row whose id is its
    # `ws_conn`. Legacy frames (no ws_conn) go to the latest upgrade row with
    # their url that precedes them. Frames with no upgrade row in `records` are
    # grouped per connection (or per url, for legacy ones) and synthesized below.
    records = [rec or {} for rec in (records or [])]
    up_index_by_id = {rec['id']: i for i, rec in enumerate(records)
                      if _is_ws_upgrade_record(rec) and rec.get('id') is not None}
    ws_groups = OrderedDict()           # group key -> [frame records], in order
    last_up_by_url = {}                 # ws url -> index of latest upgrade row
    for i, rec in enumerate(records):
        wsu = _ws_scheme_url(rec.get('url') or '')
        if _is_ws_upgrade_record(rec):
            last_up_by_url[wsu] = i
            continue
        if not str(rec.get('method', '')).upper().startswith('WS'):
            continue
        conn = rec.get('ws_conn')
        if conn is not None and conn in up_index_by_id:
            key = ('up', up_index_by_id[conn])
        elif conn is not None:
            key = ('conn', conn, wsu)               # orphan: upgrade row absent
        elif wsu in last_up_by_url:
            key = ('up', last_up_by_url[wsu])       # legacy: preceding upgrade
        else:
            key = ('url', wsu)                      # legacy: no upgrade at all
        ws_groups.setdefault(key, []).append(rec)
    for i, rec in enumerate(records):
        method = (rec.get('method') or 'GET').upper()
        url = rec.get('url') or ''
        # WebSocket frame rows are not emitted as HTTP entries; they ride on their
        # connection's upgrade entry (below) as _webSocketMessages.
        if method.startswith('WS'):
            continue
        req_headers = rec.get('req_headers') or {}
        resp_headers = rec.get('resp_headers') or {}
        req_bytes = _exact(rec, 'req')
        resp_bytes = _exact(rec, 'resp')
        req_ver = _har_http_version(rec.get('req_head'), where='request')
        resp_ver = _har_http_version(rec.get('resp_head'), where='response')

        request = {
            'method': method,
            'url': url,
            'httpVersion': req_ver,
            'headers': _headers_list(req_headers),
            'queryString': [],
            'cookies': [],
            'headersSize': -1,
            'bodySize': len(req_bytes),
        }
        if req_bytes:
            ctype = ''
            for k, v in req_headers.items():
                if str(k).lower() == 'content-type':
                    ctype = v
                    break
            post = {'mimeType': ctype or 'application/octet-stream'}
            post.update(_har_body_fields(req_bytes))
            if 'encoding' in post:              # no standard field: + extension
                post['_encoding'] = 'base64'
            request['postData'] = post

        status = rec.get('status')
        resp_ctype = ''
        for k, v in resp_headers.items():
            if str(k).lower() == 'content-type':
                resp_ctype = v
                break
        response = {
            'status': int(status) if isinstance(status, int) else (status or 0),
            'statusText': rec.get('reason') or '',
            'httpVersion': resp_ver,
            'headers': _headers_list(resp_headers),
            'cookies': [],
            'content': dict({'size': len(resp_bytes),
                             'mimeType': resp_ctype or ''},
                            **_har_body_fields(resp_bytes)),
            'redirectURL': '',
            'headersSize': -1,
            'bodySize': len(resp_bytes),
        }
        entry = {
            'startedDateTime': rec.get('started')
            or '1970-01-01T00:00:00.000Z',
            'time': (round(float(rec['time_ms']), 3)
                     if rec.get('time_ms') is not None else -1),
            'request': request,
            'response': response,
            'cache': {},
            'timings': {'send': -1, 'wait': -1, 'receive': -1},
        }
        # A WebSocket upgrade row (GET→101) IS the connection entry: show it as
        # wss:// and hang its frames off it as _webSocketMessages — no separate
        # synthesized entry, so there's no duplication.
        if _is_ws_upgrade_record(rec):
            wsu = _ws_scheme_url(url)
            request['url'] = wsu
            entry['_webSocketMessages'] = _ws_messages(
                ws_groups.get(('up', i), []))
        entries.append(entry)

    # Frames whose upgrade row is NOT in `records` → one synthesized GET→101
    # WebSocket entry per connection (or per url for legacy frames), with that
    # connection's handshake when supplied, else the url's, else minimal.
    for key, frames in ws_groups.items():
        if key[0] == 'up':
            continue
        ws_url = key[-1]
        hs = ws_handshakes.get(key[1]) if key[0] == 'conn' else None
        entries.append(_ws_har_entry(ws_url, frames,
                                     hs or ws_handshakes.get(ws_url),
                                     _headers_list))

    return {'log': {'version': '1.2',
                    'creator': {'name': 'MitMagick', 'version': str(app_version)},
                    'entries': entries}}


def _ws_scheme_url(url) -> str:
    """Normalise a WebSocket connection's url to the ws:// / wss:// scheme (an
    https CONNECT-tunnelled upgrade is captured as https://host/path, but the
    connection is shown as wss://). Non-http(s) urls are returned unchanged."""
    u = url or ''
    if u.startswith('https://'):
        return 'wss://' + u[len('https://'):]
    if u.startswith('http://'):
        return 'ws://' + u[len('http://'):]
    return u


def _minimal_ws_har_headers(url) -> dict:
    """A minimal upgrade-request header set derived from `url` when the real
    handshake headers aren't supplied (mirrors the WS Repeater's fallback)."""
    try:
        pu = urlparse(url)
    except Exception:
        dbg_warn('parsing ws url for har headers failed', cat='proxy')
        return {}
    host = pu.netloc
    if not host:
        return {}
    scheme = 'https' if pu.scheme in ('wss', 'https') else 'http'
    return {'Host': host, 'Upgrade': 'websocket', 'Connection': 'Upgrade',
            'Origin': f'{scheme}://{host}'}


def _ws_messages(frames) -> list:
    """Turn WS frame history rows into a Chrome `_webSocketMessages` array. Each
    item is {type:'send'(WS→, client→server)|'receive'(WS←, server→client), time,
    opcode(int), data}. WS rows carry no capture timestamp, so `time` is 0.0."""
    out = []
    for rec in (frames or []):
        is_send = str(rec.get('method', '')).endswith('→')
        data = (rec.get('req_body') if is_send else rec.get('resp_body')) or ''
        out.append({
            'type': 'send' if is_send else 'receive',
            'time': 0.0,
            'opcode': ws_opcode_from_name(rec.get('reason')),
            'fin': 1 if rec.get('ws_fin', True) else 0,
            'masked': bool(rec.get('ws_masked', is_send)),
            'data': data,
        })
    return out


def _ws_har_entry(ws_url, frames, handshake_headers, headers_list) -> dict:
    """Build a SYNTHESIZED HAR entry for a WebSocket connection `ws_url` (used only
    for legacy frames with no captured upgrade row): a GET that answered 101, with
    its frames as `_webSocketMessages`. `handshake_headers` is the captured upgrade
    request headers (or None → minimal). The url is normalised to ws(s)://."""
    ws_url = _ws_scheme_url(ws_url)
    req_headers = dict(handshake_headers) if handshake_headers \
        else _minimal_ws_har_headers(ws_url)
    messages = _ws_messages(frames)
    request = {
        'method': 'GET', 'url': ws_url, 'httpVersion': 'HTTP/1.1',
        'headers': headers_list(req_headers), 'queryString': [], 'cookies': [],
        'headersSize': -1, 'bodySize': 0,
    }
    response = {
        'status': 101, 'statusText': 'Switching Protocols',
        'httpVersion': 'HTTP/1.1',
        'headers': headers_list({'Upgrade': 'websocket', 'Connection': 'Upgrade'}),
        'cookies': [], 'content': {'size': 0, 'mimeType': 'x-unknown'},
        'redirectURL': '', 'headersSize': -1, 'bodySize': 0,
    }
    return {
        'startedDateTime': '1970-01-01T00:00:00.000Z', 'time': -1,
        'request': request, 'response': response, 'cache': {},
        'timings': {'send': -1, 'wait': -1, 'receive': -1},
        '_webSocketMessages': messages,
    }


def history_diff(rec_a, rec_b, which='request', pretty=False, entities=None,
                 decode_text=True) -> list:
    """A unified diff (list of lines) between two records' requests
    (which='request') or responses (which='response'). Each side is its header
    block followed by its body, so header and body changes both show. `pretty`
    re-indents a code body (JSON/HTML/…) before diffing, so formatting-only
    noise collapses; `entities` decodes its HTML character references
    (&#39; → '; None → same as `pretty`); `decode_text=False` shows a body's
    non-ASCII text as its bytes, one char each — the View toggles Pretty-print
    bodies / Decode HTML entities / Decode text."""
    if entities is None:
        entities = pretty
    import difflib
    if which == 'response':
        ka, kb = ('resp_head', 'resp_body')
    else:
        ka, kb = ('req_head', 'req_body')

    def _text(rec):
        head = str(rec.get(ka, '') or '')
        body = str(rec.get(kb, '') or '')
        if pretty and body:
            try:
                lang = detect_lang(_head_ctype(head), body)
                if lang in PRETTY_LANGS:
                    out = pretty_format(body, lang)
                    if out:
                        body = out
            except Exception:
                dbg_exc('pretty-print for diff failed, using raw body',
                        cat='proxy-ui')
        if entities and body and len(body) <= PRETTY_MAX_CHARS:
            body = entity_decode(body)           # &#39; → ' (display only)
        if not decode_text and body and any(ord(c) > 0x7f for c in body):
            body = body.encode('utf-8', 'surrogatepass').decode('latin-1')
        return (head + ('\n\n' + body if body else '')).splitlines()

    la = f"#{rec_a.get('id', '?')} {rec_a.get('method', '')} {rec_a.get('url', '')}"
    lb = f"#{rec_b.get('id', '?')} {rec_b.get('method', '')} {rec_b.get('url', '')}"
    return list(difflib.unified_diff(_text(rec_a), _text(rec_b),
                                     fromfile=la, tofile=lb, lineterm=''))


class InterceptProxy:
    """Controller for the intercepting proxy: owns the listener thread, the
    interception state machine (a queue of paused flows, one shown at a time) and
    the scope gate. The UI (ProxyPanel) drives forward/forward-and-continue/drop
    through this object; handler threads block on each flow's Event until resolved.

    Callbacks (set by the app):
      on_show(flow)   — display the currently-paused flow in the panel (or None)
      on_node(flow)   — record a completed transaction as a SiteNode
      on_status(msg)  — status-bar line
      ui_call(fn)     — marshal fn onto the Tk main thread
    """

    def __init__(self, port=8080, on_show=None, on_node=None, on_status=None,
                 ui_call=None, on_ws=None, on_ws_trap=None,
                 on_ws_count_change=None):
        """Create the controller (not yet listening). `ui_call` marshals callbacks
        onto the Tk thread; the others are the panel/app hooks."""
        self.port = int(port)
        self.last_error = ''             # why the last start() failed ('' = ok)
        self._probe_nonce = ''
        self.ca = ProxyCA()
        self.intercept = False
        self.scope_re = None
        self._server = None
        self._thread = None
        self._lock = threading.Lock()
        self._pending: deque[ProxyFlow] = deque()
        self._current: ProxyFlow | None = None
        # "Forward all" (feature: HTTP forward-all) forwards the shown flow and
        # then turns interception OFF (an intercepting proxy's
        # "intercept off") — see resolve('forward_all'). No armed state, timer or navigation
        # heuristic; the user re-enables Intercept to trap the next action.
        # Conditional breakpoints (feature #2) and Replacer rules (feature #3).
        # The app loads these from the SessionStore and pushes them in via the
        # setters below; both lists are consulted on every relayed flow.
        self.breakpoints: list = []       # list[BreakpointRule]
        self.replacer_rules: list = []    # list[ReplacerRule]
        # Cookie seeds for 'Open in Browser': host -> {name: value}. The saved
        # Cookie header of an opened node is injected into the browser's requests
        # to that host, so an authenticated node opens to its real page instead of
        # a login redirect (the browser's own jar has no such session).
        self.cookie_seeds: dict = {}
        self.on_show = on_show
        self.on_node = on_node
        self.on_status = on_status
        self.on_ws = on_ws               # record a WS frame / SSE event (feature #1)
        self.on_ws_trap = on_ws_trap     # show a paused WS frame for intercept
        # Fired with the held/queued depth whenever it changes while a frame is
        # being held (a frame queued behind the shown one, or a release) — a
        # COUNT-ONLY signal for the panel's "WS held: N" line. Never re-renders the
        # shown frame (that would clobber a mid-edit body); use on_ws_trap for that.
        self.on_ws_count_change = on_ws_count_change
        # Forced-user/context credential provider (features #9/#8): set by the
        # app; auth_provider(url) -> (headers: dict, transport_kwargs: dict), both
        # empty when no auth applies. The relay merges/applies what it returns.
        self.auth_provider = None
        self.ui_call = ui_call or (lambda fn: fn())
        # Live WS-frame interception state (feature #1): paused frames awaiting a
        # forward/edit/drop decision, one shown at a time; a per-stream suppress
        # flag for "forward all / stop intercepting this stream".
        self._ws_pending: deque = deque()
        self._ws_current = None
        # Per-connection "forward all" suppress: the set of WebSocket connection
        # ids for which the user chose 'forward all', so the rest of THAT stream
        # passes through while other connections stay intercepted. Cleared when
        # interception is toggled off (a fresh ON holds again).
        self._ws_suppressed_conns: set = set()
        # Live WS-frame interception toggle (feature #1): the primary gate, a
        # plain on/off the UI flips (like HTTP "Intercept: ON"), independent of
        # the conditional breakpoint rules. ON → hold every text/binary frame.
        self.ws_intercept_enabled = False
        # Captured WebSocket upgrade (handshake) request headers, keyed by WS url
        # (ws://… / wss://…). A WS upgrade is served by the frame-relay path and
        # never recorded as an HTTP history row, so the handshake headers aren't
        # otherwise recoverable — "Send to Repeater" on a WS frame row (and the HAR
        # export) reads them from here to prefill the Repeater's editable handshake
        # box. Bounded so a long session can't grow it without limit (newest-wins).
        self._ws_handshakes: "OrderedDict[str, dict]" = OrderedDict()
        # The same, per CONNECTION (key = the upgrade row's id = a frame's
        # ws_conn), so two connections to one url keep their own handshake.
        self._ws_handshakes_by_conn: "OrderedDict[int, dict]" = OrderedDict()
        self._ws_handshakes_max = 256

    def record_ws_handshake(self, url, headers, conn_id=None):
        """Remember the upgrade-request headers for a WebSocket `url` (newest
        wins) and, when given, for connection `conn_id` (called from the relay at
        connect time). Each store keeps the newest ~256, dropping the oldest."""
        try:
            stores = [(self._ws_handshakes, url)]
            if conn_id is not None:
                stores.append((self._ws_handshakes_by_conn, conn_id))
            for hs, key in stores:
                hs.pop(key, None)                   # re-insert as most-recent
                hs[key] = dict(headers or {})
                while len(hs) > self._ws_handshakes_max:
                    hs.popitem(last=False)
        except Exception:
            dbg_exc('recording ws handshake failed', cat='ws', conn_id=conn_id)

    def ws_handshake(self, url, conn_id=None):
        """The captured upgrade-request headers of connection `conn_id` when
        known, else the newest for `url`, or {} if none."""
        if conn_id is not None and conn_id in self._ws_handshakes_by_conn:
            return dict(self._ws_handshakes_by_conn[conn_id])
        return dict(self._ws_handshakes.get(url, {}))

    # ── lifecycle ──
    def running(self) -> bool:
        """True while the listener is bound and serving."""
        return self._server is not None

    def start(self) -> bool:
        """Start the listener on 127.0.0.1:port (idempotent). Returns success.
        Fails (False, reason in `last_error`) when the port can't be bound OR the
        self-probe shows another process answering on it."""
        if self._server is not None:
            return True
        dbg_info('starting proxy listener', cat='proxy', port=self.port)
        try:
            self._server = _ProxyServer(('127.0.0.1', self.port), self)
        except OSError as e:
            dbg_err('proxy bind failed', cat='proxy', port=self.port, err=e)
            self.last_error = (f'port {self.port} is already in use by another '
                               f'program ({e})')
            self.note_status(f'proxy bind failed on :{self.port} — {e}')
            self._server = None
            return False
        self.port = self._server.server_address[1]   # the real port (port=0 → any)
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True)
        self._thread.start()
        if not self.probe():
            dbg_warn('proxy self-probe failed, port hijacked', cat='proxy',
                     port=self.port)
            srv, self._server = self._server, None
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                dbg_exc('shutting down hijacked listener failed', cat='proxy')
            self.last_error = (f'another program answers on 127.0.0.1:{self.port}'
                               ' (e.g. another MitMagick/proxy instance or a WSL port forward)'
                               ' — traffic would never reach MitMagick')
            self.note_status(f'proxy port :{self.port} hijacked — {self.last_error}')
            return False
        self.last_error = ''
        dbg_ok('proxy listening', cat='proxy', port=self.port,
               mitm=self.ca.available())
        self.note_status(f'proxy listening on 127.0.0.1:{self.port}'
                         + ('' if self.ca.available()
                            else ' (HTTPS blind-tunnel — no cryptography)'))
        return True

    def probe(self, timeout=3.0) -> bool:
        """Self-test the running listener: send GET <PROXY_PROBE_PREFIX><nonce>
        to 127.0.0.1:port and check our own handler echoes the nonce. False when
        nothing answers or a different program does."""
        self._probe_nonce = uuid.uuid4().hex
        try:
            with socket.create_connection(('127.0.0.1', self.port),
                                          timeout=timeout) as s:
                s.sendall(f'GET {PROXY_PROBE_PREFIX}{self._probe_nonce} HTTP/1.1'
                          f'\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
                          .encode())
                data = b''
                while len(data) < 65536:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if self._probe_nonce.encode() in data:
                        return True
            return self._probe_nonce.encode() in data
        except Exception:
            dbg_warn('proxy self-probe connection failed', cat='proxy',
                     port=self.port)
            return False

    def start_any(self, tries=20) -> bool:
        """start(); if the configured port is unusable, try the next `tries`
        ports and keep the first that works (self.port is updated). Returns
        success; `last_error` keeps the ORIGINAL port's failure reason."""
        if self.start():
            return True
        first_err, base = self.last_error, self.port
        for port in range(base + 1, base + 1 + tries):
            if port > 65535:
                break
            self.port = port
            if self.start():
                self.last_error = first_err
                return True
        self.port = base
        self.last_error = first_err
        return False

    def stop(self):
        """Shut the listener down and release any paused flows."""
        self.set_intercept(False)
        srv, self._server = self._server, None
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                dbg_exc('shutting down proxy listener failed', cat='proxy')
        dbg_info('proxy stopped', cat='proxy', port=self.port)
        self.note_status('proxy stopped')

    def set_port(self, port):
        """Change the listen port, restarting the listener if it was running."""
        port = int(port)
        if port == self.port:
            return
        was = self.running()
        if was:
            self.stop()
        self.port = port
        if was:
            self.start()

    # ── scope ──
    def set_scope(self, text):
        """Recompile the scope pattern shared with the crawler (empty = no limit)."""
        self.scope_re = _compile_scope_pattern(text)

    def in_scope(self, url) -> bool:
        """Whether `url` (or its host) matches the scope; True when no scope set."""
        if self.scope_re is None:
            return True
        try:
            if self.scope_re.match(url):
                return True
            host = urlparse(url).netloc
            return bool(self.scope_re.match(host)
                        or self.scope_re.match('https://' + host)
                        or self.scope_re.match('https://' + host + '/'))
        except Exception:
            dbg_warn('scope match failed, treating as in scope', cat='proxy')
            return True

    # ── interception state machine (called from handler threads) ──
    def intercept_request(self, flow: ProxyFlow) -> bool:
        """Block the handler until the user forwards the request (True) or drops it
        (False). Returns immediately (True) when intercept is off."""
        return self._gate(flow, 'request')

    def intercept_response(self, flow: ProxyFlow) -> bool:
        """Block the handler until the user forwards the response (True) or drops it
        (False). Skipped when intercept is off or 'forward & continue' was chosen."""
        if flow.skip_response:
            return True
        return self._gate(flow, 'response')

    # ── conditional breakpoints + Replacer configuration ──
    def set_breakpoints(self, rules):
        """Replace the conditional-breakpoint rule list (feature #2). With an
        empty list and intercept ON, every flow breaks (legacy all-or-nothing)."""
        self.breakpoints = list(rules or [])

    def set_replacer_rules(self, rules):
        """Replace the global Replacer rule list (feature #3)."""
        self.replacer_rules = list(rules or [])

    def _should_break(self, flow: ProxyFlow, phase: str) -> bool:
        """Whether this flow should pause at `phase`. Intercept master toggle must
        be on. With no enabled breakpoint rules this is the legacy all-or-nothing
        behaviour (break on everything); otherwise break only when a rule matches
        the flow's URL / method / headers / body."""
        if not self.intercept:
            return False
        enabled = [r for r in self.breakpoints if getattr(r, 'enabled', True)]
        if not enabled:
            return True
        if phase == 'request':
            raw_headers = _raw_header_block(flow.req_headers)
            body = decoded_text(flow.req_body, flow.req_headers)
        else:
            raw_headers = _raw_header_block(flow.resp_headers)
            body = decoded_text(flow.resp_body, flow.resp_headers)
        return any(r.matches(phase, flow.url, flow.method, raw_headers, body)
                   for r in enabled)

    def apply_replacer(self, flow: ProxyFlow, phase: str):
        """Rewrite `flow`'s request (phase='request') or response (phase='response')
        in place per the enabled Replacer rules. No-op when no rules apply."""
        if not self.replacer_rules:
            return
        if phase == 'request':
            firstline = f'{flow.method} {flow.path} HTTP/1.1'
            body = decoded_text(flow.req_body, flow.req_headers)
            fl, headers, newbody, n = apply_replacers(
                self.replacer_rules, 'request', flow.url, firstline,
                flow.req_headers, body)
            if not n:
                return
            flow.req_body = edited_body(flow.req_body, flow.req_headers,
                                        headers, newbody)
            # Apply the user's 'Send body as CRLF' toggle (the sole control) to
            # the rewritten body, exactly as the interactive edit path does.
            flow.req_body = crlf_body_bytes(flow.req_body, headers)
            flow.req_headers = headers
            _set_content_length(flow.req_headers, flow.req_body)
            parts = fl.split()
            if len(parts) >= 2:
                flow.method = parts[0].upper()
                flow.path = parts[1]
        else:
            firstline = f'HTTP/1.1 {flow.status} {flow.reason}'
            body = decoded_text(flow.resp_body, flow.resp_headers)
            fl, headers, newbody, n = apply_replacers(
                self.replacer_rules, 'response', flow.url, firstline,
                flow.resp_headers, body)
            if not n:
                return
            flow.resp_body = edited_body(flow.resp_body, flow.resp_headers,
                                         headers, newbody)
            flow.resp_headers = headers
            parts = fl.split(None, 2)
            if len(parts) >= 2 and parts[1].isdigit():
                flow.status = int(parts[1])
                flow.reason = parts[2] if len(parts) > 2 else flow.reason

    # ── cookie seeds (Open in Browser) ──
    def set_cookie_seed(self, host, cookie_header):
        """Register the cookies to inject into browser requests to `host` — the
        saved Cookie header of a node opened via 'Open in Browser', so the browser
        shares that node's (possibly authenticated) session. Overwrites any
        previous seed for the host; an empty/blank cookie clears it."""
        host = (host or '').lower()
        if not host:
            return
        pairs = _parse_cookie_header(cookie_header)
        if pairs:
            self.cookie_seeds[host] = pairs
        else:
            self.cookie_seeds.pop(host, None)

    def clear_cookie_seeds(self):
        """Forget every Open-in-Browser cookie seed."""
        self.cookie_seeds = {}

    def apply_cookie_seed(self, flow: ProxyFlow):
        """Merge this host's seeded cookies (if any) into the request's Cookie
        header — the node's cookies win on name conflicts, the browser's other
        cookies are kept. No-op when no seed matches this host."""
        if not self.cookie_seeds:
            return
        seed = self.cookie_seeds.get((flow.host or '').lower())
        if not seed:
            return
        key = next((k for k in flow.req_headers if k.lower() == 'cookie'), None)
        merged = _parse_cookie_header(flow.req_headers.get(key, '') if key else '')
        merged.update(seed)                   # node cookies take precedence
        value = '; '.join('%s=%s' % (n, v) for n, v in merged.items())
        flow.req_headers[key or 'Cookie'] = value

    def _gate(self, flow: ProxyFlow, phase: str) -> bool:
        """Shared request/response gate: enqueue the flow, show it if it's at the
        front, then block on its Event. Returns False if the user dropped it.
        Only flows that satisfy a conditional breakpoint (feature #2) are paused;
        the rest pass straight through even while intercept is ON."""
        with self._lock:
            if not self._should_break(flow, phase):
                return True
            dbg_info('flow paused at intercept gate', cat='proxy', phase=phase,
                     method=flow.method, host=flow.host, path=_log_url(flow.path),
                     queued=len(self._pending) + 1)
            flow.phase = phase
            flow.dropped = False
            flow.event.clear()
            self._pending.append(flow)
            if self._current is None:
                self._current = flow
                self._show(flow)
            else:
                self.note_status(
                    f'intercept queue: {len(self._pending)} waiting')
        flow.event.wait()
        return not flow.dropped

    def _show(self, flow):
        """Marshal the panel display of `flow` (or the empty state) onto the UI."""
        if self.on_show:
            self.ui_call(lambda: self.on_show(flow))

    def _advance(self):
        """Promote the next pending flow to current and show it (or clear)."""
        self._current = self._pending[0] if self._pending else None
        self._show(self._current)

    # ── resolution (called from the UI thread via ProxyPanel) ──
    def resolve(self, action, raw_head=None, raw_body=None):
        """Resolve the currently-shown flow. `action` is 'forward',
        'forward_continue', 'forward_all' or 'drop'. The raw editor text
        (head+body) is parsed back into the flow before it is released.

        'forward_all' forwards this flow (with its edits) and then turns
        interception OFF — an intercepting proxy's "intercept
        off": every other held flow is released and all subsequent traffic flows
        through until the user re-enables Intercept. There is deliberately NO
        timer, idle window or navigation heuristic and NO auto re-arm; the user
        flips Intercept back on when they want to trap the next action."""
        forward_off = (action == 'forward_all')
        with self._lock:
            flow = self._current
            if flow is None:
                dbg('resolve called with no current flow', cat='proxy',
                    action=action)
                return
            dbg_info('resolving intercepted flow', cat='proxy', action=action,
                     phase=flow.phase, host=flow.host)
            if action == 'drop':
                flow.dropped = True
            else:
                self._apply_edits(flow, raw_head, raw_body)
                if action == 'forward_continue' and flow.phase == 'request':
                    flow.skip_response = True
            try:
                self._pending.remove(flow)
            except ValueError:
                dbg('resolved flow already gone from pending queue', cat='proxy')
            if forward_off:
                # Release the shown flow below, then set_intercept(False) flushes
                # everything else and switches interception off.
                self._current = None
            else:
                self._advance()
        flow.event.set()
        if forward_off:
            self.set_intercept(False)

    @staticmethod
    def _apply_edits(flow: ProxyFlow, raw_head, raw_body):
        """Parse the edited head text back onto the flow for the active phase,
        then set the body and fix Content-Length. `raw_body` is either a
        callable headers → final wire bytes (the panel's body box, see
        ProxyPanel._edited_head_body — taken as-is), or bytes/text taken through
        edited_body (untouched → original bytes byte-exact; edited → re-encoded
        with the message's Content-Encoding). A missing head (None) leaves the
        captured flow untouched."""
        if raw_head is None:
            return
        raw = raw_head.replace('\r\n', '\n').split('\n\n', 1)[0].rstrip('\n')
        if flow.phase == 'request':
            parsed = parse_raw_request(raw, flow.url)
            if parsed:
                method, url, headers, _ = parsed
                pu = urlparse(url)
                flow.method = method
                flow.host = pu.hostname or flow.host
                flow.port = pu.port or flow.port
                flow.path = pu.path + (('?' + pu.query) if pu.query else '')
                flow.scheme = pu.scheme or flow.scheme
                if callable(raw_body):
                    flow.req_body = raw_body(headers)
                elif raw_body is not None:
                    flow.req_body = edited_body(flow.req_body, flow.req_headers,
                                                headers, raw_body)
                # Apply the 'Send body as CRLF' toggle: OFF sends the edited body
                # byte-faithfully, ON promotes the Tk box's LF to CRLF.
                flow.req_body = crlf_body_bytes(flow.req_body, headers)
                _set_content_length(headers, flow.req_body or b'')
                flow.req_headers = headers
        else:
            parsed = parse_raw_response(raw)
            if parsed:
                status, reason, headers, _ = parsed
                flow.status = status
                flow.reason = reason
                if callable(raw_body):
                    flow.resp_body = raw_body(headers)
                elif raw_body is not None:
                    flow.resp_body = edited_body(flow.resp_body,
                                                 flow.resp_headers, headers,
                                                 raw_body)
                flow.resp_body = crlf_body_bytes(flow.resp_body, headers)
                _set_content_length(headers, flow.resp_body or b'')
                flow.resp_headers = headers

    # ── live WebSocket-frame interception (feature #1) ──
    def intercept_ws_frame(self, direction, url, frame, payload, conn_id=None):
        """Called by the relay thread for each text/binary frame. Blocks until the
        user resolves it when intercept is on AND a breakpoint rule matches;
        otherwise returns immediately. `conn_id` is this WebSocket connection's id,
        so a prior 'forward all' on it suppresses only its own stream. Returns
        (action, payload_bytes) where action is 'forward' or 'drop' and
        payload_bytes is the (possibly edited) bytes."""
        # Gate: the master Intercept toggle gates WebSocket interception too —
        # when Intercept is OFF, WS frames pass through even if the 'WS Intercept'
        # checkbox is ticked. With Intercept ON, a frame is held when the WS
        # Intercept toggle is on (holds every text/binary frame) OR a conditional
        # breakpoint rule matches. A per-connection 'forward all' suppress
        # overrides both, but only for the connection it was issued on.
        want_hold = self.intercept and (
            self.ws_intercept_enabled or ws_should_break(
                self.breakpoints, direction, url, frame))
        if conn_id in self._ws_suppressed_conns or not want_hold:
            return ('forward', payload)
        dbg_info('ws frame held at intercept gate', cat='ws', direction=direction,
                 opcode=frame.get('opcode') if isinstance(frame, dict) else None,
                 conn_id=conn_id)
        trap = _WSTrap(direction, url, frame, payload, conn_id)
        queued_behind = False
        with self._lock:
            self._ws_pending.append(trap)
            if self._ws_current is None:
                self._ws_current = trap
                self._show_ws(trap)
            else:
                queued_behind = True
                self.note_status(
                    f'WS intercept queue: {len(self._ws_pending)} waiting')
            depth = len(self._ws_pending)
        # A frame queued behind the one on screen: the shown frame is untouched
        # (no on_ws_trap), only the held-count changed → signal the panel.
        if queued_behind:
            self._notify_ws_count(depth)
        trap.event.wait()
        return ('drop' if trap.dropped else 'forward', trap.payload)

    def resolve_ws(self, action, payload=None):
        """Resolve the currently-shown WS frame (UI thread). `action` is 'forward'
        (optionally with edited `payload` bytes), 'drop', or 'forward_all' (forward
        this one and stop intercepting the rest of THIS connection's stream; other
        WebSocket connections stay intercepted)."""
        with self._lock:
            trap = self._ws_current
            if trap is None:
                return
            if action == 'drop':
                trap.dropped = True
            else:
                if payload is not None:
                    trap.payload = payload
                if action == 'forward_all':
                    self._ws_suppressed_conns.add(trap.conn_id)
            dbg_info('resolving ws frame', cat='ws', action=action,
                     conn_id=trap.conn_id)
            try:
                self._ws_pending.remove(trap)
            except ValueError:
                dbg('resolved ws frame already gone from queue', cat='ws')
            self._ws_current = self._ws_pending[0] if self._ws_pending else None
            self._show_ws(self._ws_current)
            depth = len(self._ws_pending)
        # Depth dropped by one on release; signal the panel's count line. (The
        # next frame, if any, is shown via on_ws_trap above; this is count-only.)
        self._notify_ws_count(depth)
        trap.event.set()

    def _show_ws(self, trap):
        """Marshal the WS-frame intercept display (or clear) onto the UI thread."""
        if self.on_ws_trap:
            self.ui_call(lambda: self.on_ws_trap(trap))

    def _notify_ws_count(self, count):
        """Marshal a WS held/queued count change onto the UI thread (count-only; it
        never touches the shown frame's body). Call OUTSIDE self._lock so a
        synchronous ui_call can read ws_held_count() without re-entering the lock."""
        if self.on_ws_count_change:
            self.ui_call(lambda: self.on_ws_count_change(count))

    def ws_held_count(self) -> int:
        """How many WebSocket frames are currently held for interception — the one
        shown plus any queued behind it (feature #1). `_ws_pending` includes the
        currently-shown trap, so this is 'shown + queued'. A public accessor so the
        panel needn't reach into the private deque."""
        with self._lock:
            return len(self._ws_pending)

    def set_intercept(self, on: bool):
        """Toggle interception. Turning it OFF releases every paused flow (HTTP and
        WS, forwarded unchanged), clears the suppress flag and the panels."""
        on = bool(on)
        released, ws_released = [], []
        with self._lock:
            self.intercept = on
            if not on:
                released = list(self._pending)
                self._pending.clear()
                self._current = None
                ws_released = list(self._ws_pending)
                self._ws_pending.clear()
                self._ws_current = None
                self._ws_suppressed_conns.clear()
        for flow in released:
            flow.event.set()
        for trap in ws_released:
            trap.event.set()
        if not on:
            self._show(None)
            self._show_ws(None)
            if ws_released:
                self._notify_ws_count(0)
        dbg_info('intercept toggled', cat='proxy', on=on,
                 released=len(released), ws_released=len(ws_released))
        self.note_status('intercept ON' if on else 'intercept OFF')

    def set_ws_intercept(self, on: bool):
        """Toggle live WebSocket-frame interception (feature #1) — the plain on/off
        the UI's 'WS Intercept' button drives, independent of the HTTP intercept and
        of breakpoint rules. Turning it OFF releases every held WS frame (forwarded
        unchanged), clears the per-connection 'forward all' suppress set (so a fresh
        ON holds again) and blanks the WS panel. HTTP flows and the proxy's own
        Intercept state are untouched."""
        on = bool(on)
        released = []
        with self._lock:
            self.ws_intercept_enabled = on
            if not on:
                released = list(self._ws_pending)
                self._ws_pending.clear()
                self._ws_current = None
                self._ws_suppressed_conns.clear()
        for trap in released:
            trap.event.set()
        if not on:
            self._show_ws(None)
            if released:
                self._notify_ws_count(0)
        dbg_info('ws intercept toggled', cat='ws', on=on, released=len(released))
        self.note_status('WS intercept ON' if on else 'WS intercept OFF')

    # ── callbacks ──
    def note_status(self, msg):
        """Emit a status-bar line on the UI thread."""
        if self.on_status:
            self.ui_call(lambda: self.on_status(msg))

    def note_node(self, flow: ProxyFlow):
        """Record a completed transaction as a SiteNode on the UI thread."""
        if self.on_node:
            self.ui_call(lambda: self.on_node(flow))

    def note_ws(self, meta: dict):
        """Record one WebSocket frame or SSE event on the UI thread (feature #1).
        `meta` = {url, kind:'ws'|'sse', direction:'→'|'←', opcode_name, text, size}.
        """
        if self.on_ws:
            self.ui_call(lambda: self.on_ws(meta))


class ProxyHistoryDialog(tk.Toplevel):
    """A non-modal history viewer for the intercepting proxy: every transaction
    the proxy has relayed, listed on the left, with the selected one's request /
    response split across four read-only boxes on the right (request headers over
    request body on the left column, response headers over response body on the
    right).

    A top bar carries a Scope filter (a glob like '*.example.com' that restricts
    which transactions are listed) and a Search box with ◀ / ▶ steppers that walks
    the matches *within the in-scope rows*. The list columns (#, Method, Code, URL,
    Req size, Resp size) sort on a header click, cycling none → ascending →
    descending → none. Several columns can be ordered at once: the first one
    clicked is the primary key, the next ones break its ties, in click order
    (the headings show ▲/▼ plus the column's rank when more than one is on). Buttons clear the selected row, clear all history, or export
    the whole history as JSON. Stays open while the proxy keeps capturing — the
    panel pushes new rows in live via `add_row`."""

    # Column id → (heading title, width, numeric?, stretch?). Widths are sized to
    # fit the title plus the sort mark (' ▲2' / ' ▼2') the heading grows by when
    # the column is ordered, so the label never clips.
    # 'Type' column (2nd, after the id): P = proxy traffic, R = Repeater,
    # F = Fuzzer, S = Scan (browser or fuzzing scan), H = Sheller (web shell).
    _SRC_LABEL = {'proxy': 'P', 'repeater': 'R', 'fuzzer': 'F', 'scan': 'S',
                  'sheller': 'H'}
    _COLS = (('id', '#', 62, True, False),
             ('src', 'Type', 64, False, False),
             ('flag', 'F', 46, False, False),
             ('method', 'Method', 100, False, False),
             ('status', 'Code', 80, True, False),
             ('req_size', 'Req. Size', 110, True, False),
             ('resp_size', 'Resp. Size', 114, True, False),
             ('req_hdr', 'Req. Hdr', 100, True, False),
             ('resp_hdr', 'Resp. Hdr', 104, True, False),
             ('time_ms', 'Time (ms)', 100, True, False),
             ('tags', 'Tags', 120, False, False),
             ('url', 'URL', 450, False, True))

    # Flag colour → the row's background tint in the list (and the dot shown in
    # the 'F' column). Mirrors mitmagick.HISTORY_FLAGS.
    _FLAG_NAMES = ('red', 'orange', 'yellow', 'green', 'blue', 'purple')

    @property
    def _FLAG_BG(self):
        return {flag: C['flag_' + flag] for flag in self._FLAG_NAMES}

    def __init__(self, parent, panel):
        """Build the viewer over `panel`'s history list and populate it."""
        super().__init__(parent, bg=C['bg'])
        self.panel = panel
        # "Show this connection": the WebSocket connection id (its upgrade row's
        # id) the list is narrowed to, or None for no connection filter.
        self._ws_conn_filter = None
        self.title('Proxy History')
        self.configure(bg=C['bg'])
        self.geometry('1080x600')
        remember_popup_geometry(self, 'ProxyHistoryDialog')
        track_monitor_minsize(self, self._min_size)
        # Active column sorts, highest priority first: [(column id, 1 asc |
        # -1 desc), ...]. Empty = history order.
        self._sorts = []
        self._hidden_cols = set()        # columns hidden via View ▸ Columns
        self._visible_ids = []          # ids shown, in display order
        self._build()
        self._rebuild_list()
        # Drop the panel's reference when closed so live updates stop.
        self.protocol('WM_DELETE_WINDOW', self._on_close)

    # A window snapped to a monitor quarter has less than half the monitor for its
    # content: the title bar, borders and desktop panel come out of that share. Tk's
    # minsize counts content only, so the minimum allows for them (measured on Kali
    # Xfce, 1920×1080: 950×486) or the window manager couldn't snap it to a quarter.
    _QUARTER_OVERHEAD = (16, 64)

    def _min_size(self, monitor=None):
        """The smallest content size (w, h): a quarter of `monitor` (x, y, w, h),
        by default the one this window is on."""
        _x, _y, mw, mh = monitor or window_monitor(self)
        return (mw // 2 - self._QUARTER_OVERHEAD[0],
                mh // 2 - self._QUARTER_OVERHEAD[1])

    def _build(self):
        """The filter bar, the list ▸ four-box split, the annotation row and the
        two search bars (Fuzzer style: 'Search:' under the table, 'Search all:'
        under the boxes). The list is scoped by the main window's scope field."""
        # ── filter bar: method / status / tag / URL-regex ──
        # Narrows which rows are listed (AND-ed; blank = any). The Search box
        # above then runs a full-text regex over the filtered rows' headers AND
        # bodies (both request and response).
        fb = tk.Frame(self, bg=C['bg'])
        fb.pack(fill='x', padx=6, pady=(6, 0))
        self._filter_vars = {}

        def _filt(label, key, width):
            tk.Label(fb, text=label, bg=C['bg'], font=C['font']).pack(
                side='left', padx=(0 if label == 'Method:' else 8, 2))
            v = tk.StringVar(value='')
            e = tk.Entry(fb, textvariable=v, font=C['font'], width=width,
                         relief='sunken', bd=2, bg=C['window'],
                         highlightthickness=0)
            e.bind('<KeyRelease>', self._on_filter)
            e.pack(side='left')
            self._filter_vars[key] = v
            attach_tooltip(e, {
                'method': 'Show only rows with this HTTP method (e.g. GET, POST); '
                          'blank = any.',
                'status': 'Show only rows with these status codes (e.g. 200, 404); '
                          'blank = any.',
                'tag': 'Show only rows carrying this tag; blank = any.',
                'url_regex': 'Show only rows whose URL matches this regex; '
                             'blank = any.',
            }.get(key, ''))

        _filt('Method:', 'method', 10)
        _filt('Status:', 'status', 7)
        _filt('Tag:', 'tag', 10)
        _filt('URL ~:', 'url_regex', 16)
        Btn(fb, text='Clear filters', padx=4,
            command=self._clear_filters).pack(side='left', padx=(8, 0))
        # Options ▾ stays at the TOP (far-right of the filter bar) — Clear / Send /
        # Save actions, in sections, same style as the main window's Modes menu.
        self._opt_btn = scroll_menu(fb, 'Options', self._history_options, width=10)
        # `before`: claims its space first, so a narrow window clips the filters.
        self._opt_btn.pack(side='right', padx=(8, 0), before=fb.pack_slaves()[0])

        # The 'Intercepted traffic' title sits ABOVE the split so the vertical sash
        # spans only the table itself (its column headers down to its lower border).
        tk.Label(self, text='Intercepted traffic', bg=C['bg'],
                 font=C['font_b']).pack(anchor='w', padx=8, pady=(4, 0))
        # The traffic list (left) and the four read-only request/response boxes
        # (right) share the width 50/50 and auto-adjust with the window — no
        # draggable sash. Two equal-weight, uniform grid columns keep the split
        # exactly in half however the window is resized.
        body = tk.Frame(self, bg=C['bg'])
        body.pack(fill='both', expand=True, padx=6, pady=(2, 4))
        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1, uniform='half')
        body.columnconfigure(1, weight=1, uniform='half')

        # ── left half: the traffic list ──
        left = tk.Frame(body, bg=C['bg'])
        left.grid(row=0, column=0, sticky='nsew', padx=(0, 3))
        lwrap = tk.Frame(left, bg=C['bg'])
        lwrap.pack(fill='both', expand=True)
        cols = tuple(c[0] for c in self._COLS)
        # Sunken frame around the table (the ttk field border is removed app-wide
        # to kill the click/focus ring); scrollbars stay in lwrap around it.
        _hbox = tk.Frame(lwrap, relief='sunken', bd=2, bg=C['window'])
        _hbox.grid(row=0, column=0, sticky='nsew')
        _hbox.rowconfigure(0, weight=1)
        _hbox.columnconfigure(0, weight=1)
        # 'extended' selection lets the user pick two rows for the compare/diff.
        self.tree = ttk.Treeview(_hbox, columns=cols, show='headings',
                                 selectmode='extended', height=20)
        for flag, bg in self._FLAG_BG.items():
            self.tree.tag_configure('flag_' + flag, background=bg)
        # URL is the only elastic column: it soaks up the extra width when the
        # window grows, down to a floor equal to the combined width of the other
        # data columns (Type + F + Method + Code + Req./Resp. Size). Every other
        # column is fixed, so narrowing never deforms them — the right edge just
        # clips and the always-on horizontal scrollbar reveals the rest.
        _url_floor = sum(w for cid, _t, w, _n, _s in self._COLS
                         if cid in ('src', 'flag', 'method', 'status',
                                    'req_size', 'resp_size',
                                    'req_hdr', 'resp_hdr'))
        for cid, txt, w, _num, _stretch in self._COLS:
            self.tree.heading(cid, text=txt,
                              command=lambda c=cid: self._on_sort(c))
            if cid == 'url':
                self.tree.column(cid, width=max(w, _url_floor), anchor='w',
                                 stretch=True, minwidth=_url_floor)
        # Fixed columns: at least wide enough for the title + sort mark in the
        # active style's heading font (refit on a style switch).
        self._fit_sort_cols()
        self.tree._on_style = self._fit_sort_cols
        # Grid (not pack) so both scrollbars keep their own cells and stay visible
        # even when the pane is narrower than the table's total column width.
        vsb = tk.Scrollbar(lwrap, orient='vertical', command=self.tree.yview)
        hsb = tk.Scrollbar(lwrap, orient='horizontal', command=self.tree.xview)
        self.tree.config(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        lwrap.rowconfigure(0, weight=1)
        lwrap.columnconfigure(0, weight=1)
        self.tree.bind('<<TreeviewSelect>>', self._on_select)
        self.tree.bind('<Button-3>', self._tree_rightclick_options)
        # Esc clears the selection AND the req/resp boxes (like the Node Inspector)
        bind_escape_deselect(self.tree, on_clear=lambda: self._show(None))
        self._ctx_menu = None

        # ── right half: the four read-only boxes — Request/Response Headers on top,
        #    Request/Response Body below, joined by one draggable HORIZONTAL sash
        #    between the headers and the bodies (the same widget the proxy uses). ──
        right = tk.Frame(body, bg=C['bg'])
        right.grid(row=0, column=1, sticky='nsew', padx=(3, 0))
        rcont, self.req_head_txt, self.req_body_txt, self.resp_head_txt, \
            self.resp_body_txt = _build_req_resp_fixed(
                right, req_label='Request Headers', resp_label='Response Headers',
                body_label='Request Body', resp_body_label='Response Body',
                req_editable=False, resp_editable=False, media=True)
        rcont.pack(fill='both', expand=True)
        self._view_conts = [rcont]      # Options ▾ ▸ Reset view re-centres these
        # Right-click in the four boxes opens the Options menu (Save … body,
        # View toggles, …) like everywhere else.
        bind_rightclick_menu(rcont, lambda x, y: self._opt_btn.open_menu(x, y))

        # ── Options ▾ ▸ Search, on the clicked widget: in the table, Search
        #    looks inside the selected row(s) and Search all inside every
        #    visible row — each row's full request + response, the hits shown
        #    in the four boxes; in a box, Search is that box and Search all
        #    all four. ──
        self._sel_text_ctl = TextSearchController(
            lambda: [self.req_head_txt, self.req_body_txt,
                     self.resp_head_txt, self.resp_body_txt])
        self.search_hub = SearchHub(
            self,
            groups=[lambda: [self.req_head_txt, self.req_body_txt,
                             self.resp_head_txt, self.resp_body_txt]],
            tables={self.tree: tree_rows_spec(
                self.tree, text=self._row_haystack,
                load=lambda _rid: self._on_select(),
                text_ctl=self._sel_text_ctl)})

        # ── annotation editor (feature #5): flag + tags + note for the selected
        #    transaction. Apply writes onto the record and persists it. Spans the
        #    popup's foot (side='bottom', before the body, so only the body
        #    shrinks on a short window). ──
        ann = tk.Frame(self, bg=C['bg'])
        self._ann_bar = ann
        ann.pack(side='bottom', fill='x', padx=6, pady=(2, 6), before=body)
        tk.Label(ann, text='Flag:', bg=C['bg'], font=C['font']).pack(side='left')
        self._flag_var = tk.StringVar(value='(none)')
        self._flag_choices = ['(none)'] + [f for f in HISTORY_FLAGS if f]
        self._flag_btn = styled_dropdown(
            ann, self._flag_var, self._flag_choices,
            command=lambda *_: None, width=8)
        self._flag_btn.pack(side='left', padx=(2, 8))
        tk.Label(ann, text='Tags:', bg=C['bg'], font=C['font']).pack(side='left')
        self._tags_var = tk.StringVar(value='')
        _tags_ent = tk.Entry(ann, textvariable=self._tags_var, font=C['font'],
                             width=18, relief='sunken', bd=2, bg=C['window'],
                             highlightthickness=0)
        _tags_ent.pack(side='left', padx=(2, 8))
        attach_tooltip(_tags_ent, 'Comma-separated tags for the selected '
                       'transaction; click Apply to save.')
        tk.Label(ann, text='Note:', bg=C['bg'], font=C['font']).pack(side='left')
        self._note_var = tk.StringVar(value='')
        _note_ent = tk.Entry(ann, textvariable=self._note_var, font=C['font'],
                             relief='sunken', bd=2, bg=C['window'],
                             highlightthickness=0)
        _note_ent.pack(side='left', fill='x', expand=True, padx=(2, 8))
        attach_tooltip(_note_ent, 'A free-text note for the selected transaction; '
                       'click Apply to save.')
        Btn(ann, text='Apply', padx=6,
            command=self._apply_annotation).pack(side='left')
        # The Clear / Send / Save actions live in the top-right Options ▾ menu now
        # (was a bottom button bar).

    def _history_options(self, include_view=True):
        """The Options ▾ items — the dialog's actions, grouped into Delete / Send /
        Compare / HAR / Tools sections (same style as the Modes menu, no selection
        circles). The
        table's right-click opens this WITHOUT the View section (include_view=False).
        The per-body Save rows are intentionally omitted everywhere."""
        rows = [
            (divider('Delete'), None),
            ('Delete selected', self._clear_selected),
            ('Delete all', self._clear_all),
            (divider('Send'), None),
        ]
        # One unified "Send to Repeater" for every row — the Repeater is a single
        # window that handles both protocols, so _repeat_selected routes a WS row
        # (a frame 'WS→'/'WS←' or the GET→101 upgrade/connection row) into the
        # Repeater's WS mode and any other row into its HTTP mode. The HTTP-only
        # follow-ups (Fuzzer/Save in Site Structure/Deobfuscator/Disassembler) can't represent a WS
        # connection or frame, so they're offered for non-WS rows only.
        rows.append(('Send to Repeater', self._repeat_selected))
        if not self._selected_is_ws():
            rows += [
                ('Send to Fuzzer', self._fuzz_selected),
                ('Send to Deobfuscator', self._deobfuscate_selected),
                ('Send to Disassembler', self._disassemble_selected),
                ('Send to Clickjacker', self._clickjack_selected),
                ('Send to Proto-polluter', self._protopollute_selected),
                ('Send to CSRFer', self._csrf_selected),
                (divider('Save'), None),
                ('Save in Site Structure', self._save_selected_node),
            ]
        # WebSocket — narrow the list to one connection (its upgrade row + its
        # frames, in order), shown only when it applies.
        ws_rows = []
        if self._ws_conn_of(self._selected_record()) is not None:
            ws_rows.append(('Show this connection', self._show_ws_connection))
        if self._ws_conn_filter is not None:
            ws_rows.append(('Show all', self._clear_ws_connection))
        if ws_rows:
            rows += [(divider('WebSocket'), None)] + ws_rows
        rows += [
            (divider('Compare'), None),
            ('Compare Requests', lambda: self._compare_selected('request')),
            ('Compare Responses', lambda: self._compare_selected('response')),
            # Export / Import — HAR import plus export of the selected rows or
            # the whole history (one section name with Site Structure's; replaces
            # the old Export as JSON row).
            (divider('Export / Import'), None),
            ('Import as HAR', self.panel._import_har),
            ('Export selected as HAR', self._export_selected_har),
            ('Export all as HAR', self.panel._export_har),
        ]
        rows += self.search_hub.rows()
        rows += tools_rows(lambda: [self.req_head_txt, self.req_body_txt,
                                    self.resp_head_txt, self.resp_body_txt], self)
        if include_view:
            # crlf=False → no 'Send body as CRLF' row (the History popup is a
            # read-only viewer; it has no send-side body to promote).
            rows += [(divider('View'), None),
                     ('Reset view', self._reset_view)] + \
                media_toggle_rows(crlf=False)
            rows += column_menu_rows(
                self.tree, [(c, l) for c, l, *_ in self._COLS],
                self._hidden_cols, reopen=self._opt_btn.open_menu)
        rows += guidance_rows()             # Guidance (Tips + AI-Helper) sits last
        return rows

    def _reset_view(self):
        """Options ▾ ▸ Reset view — re-centre the request/response resize bars."""
        _reset_view_conts(getattr(self, '_view_conts', ()))

    # ── scope / sort / list maintenance ──
    def _in_scope(self, url):
        """Whether `url` passes the main window's scope (shared via the proxy
        controller). True when there is no controller or no scope set."""
        ctrl = getattr(self.panel, 'controller', None)
        if ctrl is None:
            return True
        try:
            return ctrl.in_scope(url)
        except Exception:
            dbg_warn('history scope check failed, treating as in scope',
                     cat='proxy-ui')
            return True

    def _scoped_records(self):
        """The history records that pass the main window's scope AND the filter
        bar (method/status/tag/URL-regex), in history order."""
        recs = [r for r in self.panel.history if self._in_scope(r['url'])]
        fv = getattr(self, '_filter_vars', None)
        if fv:
            recs = history_filter(
                recs,
                method=fv['method'].get().strip(),
                status=fv['status'].get().strip(),
                tag=fv['tag'].get().strip(),
                url_regex=fv['url_regex'].get().strip())
        conn = getattr(self, '_ws_conn_filter', None)
        if conn is not None:
            recs = [r for r in recs if self._ws_conn_of(r) == conn]
        return recs

    @staticmethod
    def _ws_conn_of(rec):
        """The WebSocket connection a record belongs to: an upgrade row (GET →
        101) IS its connection (its own id); a frame row carries its
        connection's id as `ws_conn`. None for anything else, and for legacy
        frame rows recorded before ws_conn existed."""
        if not rec:
            return None
        if _is_ws_upgrade_record(rec):
            return rec.get('id')
        if str(rec.get('method', '')).startswith('WS'):
            return rec.get('ws_conn')
        return None

    def _show_ws_connection(self):
        """Options ▸ Show this connection — list only the selected row's
        WebSocket connection: its upgrade row and its frames, in order."""
        conn = self._ws_conn_of(self._selected_record())
        if conn is None:
            warn_unavailable(self, 'Show this connection',
                             'Select a WebSocket row first.')
            return
        self._ws_conn_filter = conn
        self.title(f'Proxy History — WebSocket connection #{conn}')
        self._rebuild_list()

    def _clear_ws_connection(self):
        """Options ▸ Show all — drop the connection filter."""
        self._ws_conn_filter = None
        self.title('Proxy History')
        self._rebuild_list()

    def _on_filter(self, *_):
        """A filter-bar entry changed — rebuild the list (and re-run search)."""
        self._rebuild_list()

    def _clear_filters(self):
        """Reset every filter-bar field (and any WebSocket connection filter)
        and rebuild."""
        for v in getattr(self, '_filter_vars', {}).values():
            v.set('')
        if getattr(self, '_ws_conn_filter', None) is not None:
            self._ws_conn_filter = None
            self.title('Proxy History')
        self._rebuild_list()

    def _fit_sort_cols(self):
        """Size every fixed column for its title plus the sort mark (' ▼9')."""
        for cid, txt, w, _num, _stretch in self._COLS:
            if cid == 'url':
                continue
            need = sort_heading_width(self.tree, txt, w)
            self.tree.column(cid, width=need, anchor='w', stretch=False,
                             minwidth=need)

    def _sort_key(self, col):
        """Sort key for one column (missing / non-numeric values sort last in
        numeric columns)."""
        numeric = next((c[3] for c in self._COLS if c[0] == col), False)

        def key(r):
            # The 'src' column's data lives under 'source' (shown as P/R/F).
            v = (self._SRC_LABEL.get(r.get('source'), '')
                 if col == 'src' else r.get(col))
            if numeric:
                try:
                    return (0, float(v))
                except (TypeError, ValueError):
                    return (1, 0.0)        # missing/None sorts last
            return (0, str(v or '').lower())
        return key

    def _sorted_records(self):
        """Scoped records with every active column sort applied, the first one
        clicked as the primary key (none = history order)."""
        recs = self._scoped_records()
        # Stable sorts, lowest priority first: each pass keeps the order of
        # the previous one among its ties.
        for col, d in reversed(self._sorts):
            recs = sorted(recs, key=self._sort_key(col), reverse=(d < 0))
        return recs

    def _rebuild_list(self):
        """Repopulate the tree from scope + sort, refresh headings + search.

        The tree is cleared and rebuilt, which would otherwise wipe the user's
        selection/focus (and blank the four boxes) every time new traffic arrives
        or a sort/scope changes. Row iids are the stable record ids, so capture
        the selection + focus first and restore them for the rows that still
        exist. The restore is done with the select handler suppressed so the
        delete→reinsert never fires a spurious reload that blanks the boxes; the
        boxes already show the kept row. Only if the selected row is gone do we
        clear them (once)."""
        prev_sel = tuple(self.tree.selection())
        prev_focus = self.tree.focus()
        keep = []
        # Suppress the select handler across the rebuild. Tk delivers
        # <<TreeviewSelect>> asynchronously (on idle), so the delete and the
        # selection_set below queue events that fire AFTER this method returns —
        # keep the flag up until those drain (reset via after_idle) or the handler
        # would still fire a spurious reload once the queue flushes.
        self._suppress_select = True
        try:
            self.tree.delete(*self.tree.get_children())
            self._visible_ids = []
            for rec in self._sorted_records():
                self._insert(rec)
                self._visible_ids.append(str(rec['id']))
            existing = set(self._visible_ids)
            keep = [i for i in prev_sel if i in existing]
            if keep:
                self.tree.selection_set(keep)
            if prev_focus in existing:
                self.tree.focus(prev_focus)
        finally:
            try:
                self.tree.after_idle(self._end_suppress_select)
            except tk.TclError:
                dbg('history tree gone, clearing select-suppress inline',
                    cat='proxy-ui')
                self._suppress_select = False
        # The selected row(s) vanished from the list (deleted / filtered out of
        # scope): the boxes still show the old row, so clear them once. (A direct
        # call — not gated by the suppressed handler.)
        if prev_sel and not keep:
            self._show(None)
        self._refresh_headings()

    def _end_suppress_select(self):
        """Clear the _rebuild_list select-suppression once the queued
        <<TreeviewSelect>> events from the rebuild have drained."""
        self._suppress_select = False
        # Keep an open Search popup's match set fresh as the list changes.
        hub = getattr(self, 'search_hub', None)
        if hub is not None:
            try:
                hub.refresh()
            except Exception:
                dbg_exc('refreshing history search hub failed', cat='proxy-ui')

    def _refresh_headings(self):
        """Repaint the heading titles with each sort's arrow (▲ / ▼), plus its
        rank when several columns are ordered."""
        rank = {c: (i + 1, d) for i, (c, d) in enumerate(self._sorts)}
        multi = len(self._sorts) > 1
        for cid, txt, _w, _num, _stretch in self._COLS:
            mark = ''
            if cid in rank:
                n, d = rank[cid]
                mark = (' ▲' if d > 0 else ' ▼') + (str(n) if multi else '')
            self.tree.heading(cid, text=txt + mark)

    def _on_sort(self, col):
        """Cycle this column's sort: none → ascending → descending → none. A
        column joins the active sorts at the lowest priority, so ordering by
        several columns at once is a matter of clicking them in turn."""
        for i, (c, d) in enumerate(self._sorts):
            if c == col:
                if d > 0:
                    self._sorts[i] = (col, -1)
                else:
                    del self._sorts[i]
                break
        else:
            self._sorts.append((col, 1))
        self._rebuild_list()

    def _insert(self, rec):
        """Append one history record as a tree row (iid = the record's id). The
        row is tinted by its flag colour, and the 'F'/'Tags' columns show the
        annotation at a glance."""
        flag = rec.get('flag', '') or ''
        tags = ', '.join(rec.get('tags') or [])
        self.tree.insert('', 'end', iid=str(rec['id']),
                         tags=(('flag_' + flag,) if flag in self._FLAG_BG else ()),
                         values=(rec['id'],
                                 self._SRC_LABEL.get(rec.get('source'), ''),
                                 '●' if flag else '',
                                 rec['method'],
                                 rec.get('status') or '',
                                 rec.get('req_size', 0),
                                 rec.get('resp_size', 0),
                                 len((rec.get('req_head') or '')
                                     .encode('utf-8', 'replace')),
                                 len((rec.get('resp_head') or '')
                                     .encode('utf-8', 'replace')),
                                 fmt_ms(rec.get('time_ms')),
                                 tags[:40],
                                 rec['url'][:300]))

    def add_row(self, _rec):
        """Live hook: the panel just recorded a new flow — re-apply scope/sort so
        the new row lands in the right place (and only if it is in scope). Tail-
        follow: scroll to the newest row ONLY when the user is already at the
        bottom, so scrolling up to read pauses the follow until they return."""
        try:
            follow = tree_at_bottom(self.tree)
            self._rebuild_list()
            if follow:
                self.tree.yview_moveto(1.0)
        except tk.TclError:
            dbg('history add_row on torn-down tree', cat='proxy-ui')

    def _on_select(self, _evt=None):
        """Show the request/response of the selected row in the four boxes."""
        # Suppressed while _rebuild_list restores the selection, so a delete→
        # reinsert→restore cycle doesn't blank-then-redraw the boxes.
        if getattr(self, '_suppress_select', False):
            return
        rec = self._selected_record()
        self._show(rec)
        # Keep an open Search popup's hits on the freshly loaded boxes.
        hub = getattr(self, 'search_hub', None)
        if hub is not None:
            hub.rehighlight()

    def _selected_record(self):
        """The history record for the focused/selected row, or None. With several
        rows selected (extended), the focused one wins, else the first."""
        sel = self.tree.selection()
        if not sel:
            return None
        rid = self.tree.focus()
        if not rid or rid not in sel:
            rid = sel[0]
        return next((r for r in self.panel.history
                     if str(r['id']) == rid), None)

    def _selected_records(self):
        """All currently-selected records, in display order (for compare)."""
        sel = set(self.tree.selection())
        order = [i for i in self._visible_ids if i in sel]
        by_id = {str(r['id']): r for r in self.panel.history}
        return [by_id[i] for i in order if i in by_id]

    def _export_selected_har(self):
        """Options ▾ ▸ Export / Import ▸ Export selected as HAR — only the
        selected rows, in display order."""
        recs = self._selected_records()
        if not recs:
            warn_unavailable(self, 'Export selected as HAR',
                             'Select one or more rows to export '
                             '(Ctrl/Shift-click in the list).')
            return
        self.panel._export_har(recs)

    def _compare_selected(self, which):
        """Open a side-by-side unified diff of the two selected rows' requests
        (which='request') or responses (which='response'). Needs exactly two."""
        recs = self._selected_records()
        if len(recs) != 2:
            warn_unavailable(self, 'Compare',
                             'Select exactly two rows to compare '
                             '(Ctrl/Shift-click in the list).\n'
                             'Currently selected: %d.' % len(recs))
            return
        HistoryDiffDialog(self, recs[0], recs[1], which)

    @staticmethod
    def _node_from_record(rec):
        """Build a SiteNode from a history record (same builder the panel uses),
        carrying the record's exact wire bytes (req_raw / resp_raw) so the
        Repeater / Fuzzer send the original body, not its lossy text."""
        node = ProxyPanel.build_node(
            rec['method'], rec['url'], rec.get('req_headers', {}),
            rec.get('req_body', ''), rec.get('status'), rec.get('reason', ''),
            rec.get('resp_headers', {}), rec.get('resp_body', ''),
            time_ms=rec.get('time_ms'))
        for key in ('req_raw', 'resp_raw', 'resp_bytes'):
            if rec.get(key) is not None:
                setattr(node, key, rec[key])
        return node

    def _save_selected_node(self):
        """Save the selected transaction to the graph as a node."""
        if len(self.tree.selection()) > 1:
            messagebox.showinfo(
                'Single row only',
                '"Save in Site Structure" works on one transaction at a time.\n'
                'Select a single row first.')
            return
        rec = self._selected_record()
        if rec is None:
            warn_unavailable(self, 'Save in Site Structure', 'Select a row first.')
            return
        if not self.panel.on_save_node:
            return
        self.panel.on_save_node(self._node_from_record(rec))

    def _repeat_selected(self):
        """Open the single Repeater seeded with the selected transaction. A
        WebSocket frame row (method 'WS→' / 'WS←') OR the connection's upgrade row
        (GET → 101) loads the Repeater's WS mode; any other row loads its HTTP
        mode. One window either way."""
        if len(self.tree.selection()) > 1:
            messagebox.showinfo(
                'Single row only',
                '"Send to Repeater" works on one transaction at a time.\n'
                'Select a single row first.')
            return
        rec = self._selected_record()
        if rec is None:
            warn_unavailable(self, 'Send to Repeater', 'Select a row first.')
            return
        if (str(rec.get('method', '')).startswith('WS')
                or _is_ws_upgrade_record(rec)):
            self._repeat_ws(rec)
            return
        if not self.panel.on_repeat_node:
            return
        self.panel.on_repeat_node(self._node_from_record(rec))

    def _selected_is_ws(self):
        """Whether the focused/selected history row belongs to a WebSocket
        connection: a frame row (method 'WS→' / 'WS←') or the GET → 101 upgrade
        row that carries the handshake. Either is a WS connection, not an HTTP
        request, so the Send menu offers only the (WS) Repeater for it. SSE rows
        ('SSE→'/'SSE←') are excluded."""
        rec = self._selected_record()
        if rec is None:
            return False
        return (str(rec.get('method', '')).startswith('WS')
                or _is_ws_upgrade_record(rec))

    def _repeat_ws(self, rec):
        """Load the Repeater's WS mode for the selected WebSocket row.

        The connection's upgrade row (GET → 101) carries the real captured
        handshake in its own `req_headers` and has no frame to resend, so it opens
        the Repeater on that connection with an empty composer. A frame row looks
        the handshake up on the controller (with a minimal fallback) and pre-loads
        its text payload into the composer so 'resend this' is one step (a binary
        frame's history text is a '[binary N bytes] …hex…' summary, not a resendable
        payload, so it's skipped)."""
        url = rec.get('url', '') or ''
        is_upgrade = _is_ws_upgrade_record(rec)
        if is_upgrade and rec.get('req_headers'):
            headers = dict(rec['req_headers'])     # the row's own captured handshake
        else:
            ctrl = getattr(self.panel, 'controller', None)
            # This frame's OWN connection's handshake (ws_conn), not just the
            # newest for its url; legacy rows without ws_conn use the url.
            conn = rec.get('ws_conn')
            if ctrl is None:
                headers = {}
            elif conn is not None:
                headers = ctrl.ws_handshake(url, conn_id=conn)
            else:
                headers = ctrl.ws_handshake(url)
            if not headers:
                headers = self._minimal_ws_handshake(url)
        message = ''
        if not is_upgrade:
            payload_text = rec.get('req_body') or rec.get('resp_body') or ''
            message = '' if payload_text.startswith('[binary ') else payload_text
        open_ws_repeater(self.winfo_toplevel(), url=url, headers=headers,
                         message=message)

    @staticmethod
    def _minimal_ws_handshake(url):
        """A minimal, sensible handshake-header set derived from `url` when the
        original upgrade headers aren't recoverable (editable in the dialog)."""
        try:
            pu = urlparse(url)
        except Exception:
            dbg_warn('parsing url for minimal ws handshake failed', cat='proxy-ui')
            return {}
        host = pu.netloc
        if not host:
            return {}
        scheme = 'https' if pu.scheme in ('wss', 'https') else 'http'
        return {'Host': host, 'Origin': f'{scheme}://{host}'}

    def _fuzz_selected(self):
        """Open the Fuzzer seeded with the selected transaction."""
        if len(self.tree.selection()) > 1:
            messagebox.showinfo(
                'Single row only',
                '"Send to Fuzzer" works on one transaction at a time.\n'
                'Select a single row first.')
            return
        rec = self._selected_record()
        if rec is None:
            warn_unavailable(self, 'Send to Fuzzer', 'Select a row first.')
            return
        if not self.panel.on_fuzz_node:
            return
        self.panel.on_fuzz_node(self._node_from_record(rec))

    def _deobfuscate_selected(self):
        """Open the Deobfuscator on the selected transaction's response."""
        if len(self.tree.selection()) > 1:
            warn_unavailable(self, 'Single row only',
                             '"Send to Deobfuscator" works on one transaction at '
                             'a time.\nSelect a single row first.')
            return
        rec = self._selected_record()
        if rec is None:
            warn_unavailable(self, 'Send to Deobfuscator', 'Select a row first.')
            return
        inspector.deobfuscator(self, self._node_from_record(rec),
                               on_save=getattr(self.panel, 'on_save_node', None))

    def _disassemble_selected(self):
        """Open the WebAssembly Disassembler on the selected transaction's
        response (its .wasm body)."""
        if len(self.tree.selection()) > 1:
            warn_unavailable(self, 'Single row only',
                             '"Send to Disassembler" works on one transaction at '
                             'a time.\nSelect a single row first.')
            return
        rec = self._selected_record()
        if rec is None:
            warn_unavailable(self, 'Send to Disassembler', 'Select a row first.')
            return
        inspector.disassembler(self, self._node_from_record(rec),
                               on_save=getattr(self.panel, 'on_save_node', None))

    def _clickjack_selected(self):
        """Open the Clickjacker on the selected transaction(s). Several selected
        HTTP rows become several render pages (multistep attacks span pages, e.g.
        an account page and its confirmation page); WebSocket rows are skipped."""
        recs = [r for r in self._selected_records()
                if not (str(r.get('method', '')).startswith('WS')
                        or _is_ws_upgrade_record(r))]
        if not recs:
            recs = [] if self._selected_is_ws() else (
                [self._selected_record()] if self._selected_record() else [])
        if not recs:
            warn_unavailable(self, 'Send to Clickjacker',
                             'Select at least one HTTP row first.')
            return
        nodes = [self._node_from_record(r) for r in recs]
        inspector.clickjacker(self, nodes[0], nodes=nodes,
                              on_save=getattr(self.panel, 'on_save_node', None))

    def _protopollute_selected(self):
        """Open the Proto-polluter seeded with the selected transaction's URL
        (one row — the scanner works on a single page)."""
        if len(self.tree.selection()) > 1:
            warn_unavailable(self, 'Single row only',
                             '"Send to Proto-polluter" works on one transaction '
                             'at a time.\nSelect a single row first.')
            return
        rec = self._selected_record()
        if rec is None:
            warn_unavailable(self, 'Send to Proto-polluter', 'Select a row first.')
            return
        inspector.protopolluter(self, self._node_from_record(rec),
                                on_save=getattr(self.panel, 'on_save_node', None))

    def _csrf_selected(self):
        """Open CSRFer seeded from the selected transaction's request (one row —
        a CSRF PoC is built from a single transaction)."""
        if len(self.tree.selection()) > 1:
            warn_unavailable(self, 'Single row only',
                             '"Send to CSRFer" works on one transaction at a '
                             'time.\nSelect a single row first.')
            return
        rec = self._selected_record()
        if rec is None:
            warn_unavailable(self, 'Send to CSRFer', 'Select a row first.')
            return
        inspector.csrfer(self, self._node_from_record(rec),
                         on_save=getattr(self.panel, 'on_save_node', None))

    # ── right-click → the same Options ▾ menu, at the cursor ──
    def _tree_rightclick_options(self, ev):
        """Right-click a history row: select it (keeping an existing
        multi-selection so Compare still works), then open the SAME menu as the
        Options ▾ button at the cursor, so right-click and Options match."""
        # Keep an existing multi-selection (2+ rows, e.g. for Compare) untouched;
        # only select the clicked row when 0 or 1 was selected.
        if len(self.tree.selection()) < 2:
            iid = self.tree.identify_row(ev.y)
            if iid:
                if iid not in self.tree.selection():
                    self.tree.selection_set(iid)
                self.tree.focus(iid)
                self._on_select()
        # Same Options menu, but WITHOUT the View section for the table right-click.
        # open_menu reads _sm_items synchronously, so swap-and-restore is safe.
        orig = self._opt_btn._sm_items
        self._opt_btn._sm_items = lambda: self._history_options(include_view=False)
        try:
            self._opt_btn.open_menu(ev.x_root, ev.y_root)
        finally:
            self._opt_btn._sm_items = orig
        return 'break'

    # ── right-click context menu (mirrors the Site Structure tree) ──
    def _on_right_click(self, ev):
        """Post a context menu. Over a row: the per-row actions. Over the empty
        area inside the list (no row): only the list-wide actions (Clear All
        History + Export as JSON). The menu auto-closes when the cursor leaves it
        (a short timer, cancelled on re-entry) — same as the Site Structure tree."""
        m = tk.Menu(self, tearoff=0, bg=C['btn'], fg=C['black'],
                    activebackground=C['sel_bg'], activeforeground=C['sel_fg'],
                    font=C['font'])
        iid = self.tree.identify_row(ev.y)
        if iid:
            # Keep an existing multi-selection (so Compare works); otherwise
            # select just the clicked row.
            if iid not in self.tree.selection():
                self.tree.selection_set(iid)
            self.tree.focus(iid)
            self._on_select()
            if len(self.tree.selection()) == 2:
                m.add_command(label='Compare Requests',
                              command=lambda: self._compare_selected('request'))
                m.add_command(label='Compare Responses',
                              command=lambda: self._compare_selected('response'))
                m.add_separator()
            m.add_command(label='Send to Repeater', command=self._repeat_selected)
            m.add_command(label='Send to Fuzzer', command=self._fuzz_selected)
            m.add_separator()
            m.add_command(label='Save in Site Structure',
                          command=self._save_selected_node)
            m.add_separator()
            m.add_command(label='Delete selected', command=self._clear_selected)
            m.add_command(label='Delete all', command=self._clear_all)
            m.add_command(label='Export as JSON', command=self._export_json)
        else:
            m.add_command(label='Delete all', command=self._clear_all)
            m.add_command(label='Export as JSON', command=self._export_json)
        arm_menu_autoclose(m, self)   # close once the pointer is outside the menu
        self._ctx_menu = m
        try:
            m.tk_popup(ev.x_root, ev.y_root)
        finally:
            m.grab_release()

    def _schedule_menu_dismiss(self):
        """Arm the deferred close of the open context menu (cursor left it)."""
        self._cancel_menu_dismiss()
        if self._ctx_menu is None:
            return
        self._menu_dismiss_after = self.after(140, self._do_ctx_dismiss)

    def _cancel_menu_dismiss(self):
        """Cancel a pending context-menu dismiss (cursor re-entered the menu)."""
        if getattr(self, '_menu_dismiss_after', None) is not None:
            try:
                self.after_cancel(self._menu_dismiss_after)
            except Exception:
                dbg('cancelling menu-dismiss timer failed', cat='proxy-ui')
            self._menu_dismiss_after = None

    def _do_ctx_dismiss(self):
        """Close the context menu — the timer fired without re-entry."""
        self._menu_dismiss_after = None
        m, self._ctx_menu = self._ctx_menu, None
        if m is None:
            return
        try:
            m.unpost()
        except tk.TclError:
            dbg('context menu unpost failed', cat='proxy-ui')
        try:
            m.grab_release()
        except tk.TclError:
            dbg('context menu grab_release failed', cat='proxy-ui')

    def _row_haystack(self, rid):
        """A row's full searchable text (Options ▾ ▸ Search on the table)."""
        rec = next((r for r in self.panel.history if str(r['id']) == rid), None)
        return history_search_haystack(rec) if rec is not None else ''

    def _show(self, rec):
        """Paint (or clear) the four boxes for history record `rec`, and load its
        annotation (flag/tags/note) into the editor.

        WS frame rows (WS→/WS←) show ONLY their own payload (stored req_head/body +
        direction/opcode) — the handshake is never injected onto a frame. The
        connection's upgrade handshake lives on its own GET→101 upgrade row, which
        renders through this same normal path (req_head = the GET upgrade request +
        real handshake headers, resp_head = 101)."""
        self.req_head_txt.set_content(rec['req_head'] if rec else '')
        self.resp_head_txt.set_content(rec['resp_head'] if rec else '')
        if rec is None:
            fill_body(self.req_body_txt, None, text='')
            fill_body(self.resp_body_txt, None, text='')
        else:
            self._fill_body(self.req_body_txt, rec, 'req')
            self._fill_body(self.resp_body_txt, rec, 'resp')
        ann = annotation_of(rec) if rec else blank_annotation()
        self._flag_var.set(ann['flag'] or '(none)')
        self._tags_var.set(', '.join(ann['tags']))
        self._note_var.set(ann['note'])

    @staticmethod
    def _fill_body(box, rec, side):
        """Byte-faithful body box for a record side ('req' / 'resp'): the wire
        bytes `<side>_raw` when recorded (Content-Encoding undone by fill_body),
        else a media response's already-decoded `resp_bytes`, else the stored
        text."""
        raw = rec.get(side + '_raw')
        headers = rec.get(side + '_headers') or {}
        if raw is None and side == 'resp' and rec.get('resp_bytes') is not None:
            raw = rec['resp_bytes']                 # decoded by requests already
            headers = {k: v for k, v in headers.items()
                       if k.lower() != 'content-encoding'}
        fill_body(box, raw, headers, text=rec.get(side + '_body') or '')

    def _apply_annotation(self):
        """Write the editor's flag/tags/note onto the selected record, refresh its
        row, and persist via the panel's on_annotate hook (feature #5)."""
        rec = self._selected_record()
        if rec is None:
            return
        flag = self._flag_var.get()
        flag = '' if flag in ('(none)', '') else flag
        tags = [t.strip() for t in self._tags_var.get().split(',') if t.strip()]
        note = self._note_var.get().strip()
        rec['tags'], rec['note'], rec['flag'] = tags, note, flag
        # Re-tint / refresh just this row in place.
        rid = str(rec['id'])
        if self.tree.exists(rid):
            self.tree.item(
                rid, tags=(('flag_' + flag,) if flag in self._FLAG_BG else ()))
            vals = list(self.tree.item(rid, 'values'))
            # columns: id, src, flag, method, status, req, resp, tags, url
            vals[2] = '●' if flag else ''
            vals[7] = (', '.join(tags))[:40]
            self.tree.item(rid, values=vals)
        if getattr(self.panel, 'on_annotate', None):
            try:
                self.panel.on_annotate(rec['id'], annotation_of(rec))
            except Exception:
                dbg_exc('persisting history annotation failed', cat='proxy-ui',
                        rec_id=rec.get('id'))

    # ── actions ──
    def _clear_selected(self):
        """Drop the selected transaction(s) from the history, the list and the
        session store."""
        sel = set(self.tree.selection())
        if not sel:
            warn_unavailable(self, 'Delete selected', 'Select a row first.')
            return
        gone = [r['id'] for r in self.panel.history if str(r['id']) in sel]
        self.panel.history[:] = [r for r in self.panel.history
                                 if str(r['id']) not in sel]
        dbg_info('deleting history rows', cat='proxy-ui', count=len(gone))
        if getattr(self.panel, 'on_history_delete', None) and gone:
            try:
                self.panel.on_history_delete(gone)
            except Exception:
                dbg_exc('on_history_delete hook failed', cat='proxy-ui')
        self._rebuild_list()
        self._show(None)

    def _clear_all(self):
        """Wipe the entire proxy history (after confirmation)."""
        if not self.panel.history:
            warn_unavailable(self, 'Delete all', 'The history is already empty.')
            return
        if not messagebox.askyesno(
                'Delete all history',
                'Delete all intercepted traffic from the history?',
                parent=self):
            return
        dbg_info('clearing all proxy history', cat='proxy-ui')
        self.panel.history.clear()
        if getattr(self.panel, 'on_history_clear', None):
            try:
                self.panel.on_history_clear()
            except Exception:
                dbg_exc('on_history_clear hook failed', cat='proxy-ui')
        self._rebuild_list()
        self._show(None)

    def _export_json(self):
        """Write the whole history to a JSON file chosen by the user."""
        if not self.panel.history:
            messagebox.showinfo('Export History', 'History is empty.',
                                parent=self)
            return
        fn = filedialog.asksaveasfilename(
            parent=self, title='Export proxy history',
            defaultextension='.json',
            filetypes=[('JSON', '*.json'), ('All files', '*.*')])
        if not fn:
            return
        try:
            with open(fn, 'w', encoding='utf-8') as fh:
                json.dump(self.panel.history, fh, indent=2, ensure_ascii=False)
            dbg_ok('history exported to json', cat='proxy-ui',
                   count=len(self.panel.history), path=fn)
            messagebox.showinfo(
                'Export History',
                f'Exported {len(self.panel.history)} transactions.',
                parent=self)
        except Exception as e:
            dbg_exc('history json export failed', cat='proxy-ui', path=fn)
            messagebox.showerror('Export History', f'Export failed:\n{e}',
                                 parent=self)

    def _on_close(self):
        """Detach from the panel (stop live updates) and close."""
        if getattr(self.panel, '_history_win', None) is self:
            self.panel._history_win = None
        self.destroy()


class HistoryDiffDialog(tk.Toplevel):
    """A unified diff of two history transactions' requests or responses (feature
    #5 compare). Content is syntax-coloured like the request/response boxes, with
    green/red backgrounds for added/removed lines and gray header lines; read-only.
    The Options ▾ menu carries the View toggles (Show media / Decompress bodies /
    Pretty-print bodies) — Pretty-print re-formats the bodies before diffing, and
    any toggle re-renders the diff."""

    def __init__(self, parent, rec_a, rec_b, which):
        super().__init__(parent, bg=C['bg'])
        self.rec_a, self.rec_b, self.which = rec_a, rec_b, which
        self.title(f'Compare {which}s — #{rec_a.get("id")} vs #{rec_b.get("id")}')
        self.configure(bg=C['bg'])
        self.geometry('900x600')
        # Top bar: the diff caption (left) + the Options ▾ View menu (right).
        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(fill='x', padx=8, pady=(8, 2))
        tk.Label(bar, bg=C['bg'], font=C['font_b'], anchor='w',
                 text=f'Unified diff of the two selected {which}s '
                      f'(− = first row, + = second row):').pack(side='left')
        self._opt_btn = scroll_menu(bar, 'Options', self._opt_items, width=10)
        self._opt_btn.pack(side='right')
        wrap = tk.Frame(self, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=8, pady=(0, 8))
        self._txt = tk.Text(wrap, bg=C['window'], fg=C['black'], font=C['mono'],
                            relief='sunken', bd=2, highlightthickness=0,
                            wrap='none')
        sb = tk.Scrollbar(wrap, orient='vertical', command=self._txt.yview)
        sbx = tk.Scrollbar(self, orient='horizontal')
        self._txt.config(yscrollcommand=sb.set)
        stable_hscroll(self._txt, sbx)
        # Backgrounds only (green = added / second row, red = removed / first);
        # gray header lines keep their own foreground. Syntax foreground tags are
        # lowered so these stay on top — same scheme as the request/response boxes.
        self._txt.tag_configure('add', background=C['diff_add'])
        self._txt.tag_configure('del', background=C['diff_del'])
        self._txt.tag_configure('hdr', foreground=C['diff_hdr'])
        self._txt.pack(side='left', fill='both', expand=True)
        sb.pack(side='right', fill='y')
        sbx.pack(fill='x', padx=8, pady=(0, 8))
        self._render()
        lock_popup_size(self)

    def _opt_items(self):
        """Options ▾ — the View toggles (Show media + every body-view toggle,
        BODY_VIEW_TOGGLES); each flips the shared setting and re-renders the
        diff."""
        def row(label, is_on, toggle):
            return ('%s %s' % ('☑' if is_on() else '☐', label),
                    lambda: (toggle(), self._render()))
        return tools_rows([self._txt], self) + [
            (divider('View'), None),
            row('Show media', show_media_enabled, toggle_show_media),
        ] + [row(label, on, flip) for _k, label, on, flip in BODY_VIEW_TOGGLES
             ] + guidance_rows()                 # Guidance (Tips + AI-Helper) sits last

    def _syntax_line(self, lineno, content, col_off):
        """Colour one diff content line like the request/response boxes: HTTP
        syntax foreground spans, offset past the +/-/space prefix and lowered so
        the add/del background stays visible."""
        txt = self._txt
        spans_fn = globals().get('highlight_spans')
        if not spans_fn or not content.strip():
            return
        syn_colors = globals().get('SYNTAX_COLORS') or {}
        syn_font = globals().get('_syn_font')
        try:
            spans = spans_fn(content, 'http-headers')
        except Exception:
            dbg('diff syntax highlight span failed', cat='proxy-ui')
            return
        for tag, a, b in spans:
            if b <= a:
                continue
            name = 'syn_' + tag
            spec = syn_colors.get(tag) or {}
            try:
                txt.tag_configure(
                    name, foreground=spec.get('foreground', C['black']),
                    font=(syn_font(spec.get('font_style')) if syn_font
                          else C['mono']))
                txt.tag_add(name, '%d.%d' % (lineno, col_off + a),
                            '%d.%d' % (lineno, col_off + b))
                txt.tag_lower(name)
            except tk.TclError:
                pass

    def _render(self):
        """(Re)compute the diff for the current View settings and repaint."""
        txt = self._txt
        diff_lines = history_diff(self.rec_a, self.rec_b, self.which,
                                  pretty=pretty_enabled(),
                                  entities=entities_enabled(),
                                  decode_text=text_decode_enabled())
        txt.config(state='normal')
        txt.delete('1.0', 'end')
        if diff_lines:
            lineno = 1
            for line in diff_lines:
                if (line.startswith('+++') or line.startswith('---')
                        or line.startswith('@@')):
                    txt.insert('end', line + '\n', ('hdr',))
                elif line.startswith('+'):
                    txt.insert('end', line + '\n', ('add',))
                    self._syntax_line(lineno, line[1:], 1)
                elif line.startswith('-'):
                    txt.insert('end', line + '\n', ('del',))
                    self._syntax_line(lineno, line[1:], 1)
                else:
                    off = 1 if line[:1] == ' ' else 0
                    txt.insert('end', line + '\n')
                    self._syntax_line(lineno, line[off:], off)
                lineno += 1
        else:
            txt.insert('end', '(identical — no differences)')
        text_home(txt)
        txt.config(state='disabled')


class WSInterceptDialog(tk.Toplevel):
    """Live WebSocket-frame interceptor (feature #1). When a trapped frame matches
    a breakpoint rule, the relay thread pauses and this popup shows the frame in a
    WSFrameEditor (frontend's widget: banner + editable text/hex payload). Forward
    sends the (possibly edited) frame, Drop discards it, and 'Forward all' forwards
    it and stops intercepting the rest of this stream. One dialog is reused for the
    queue of trapped frames; it hides when none is pending."""

    _DIR_LABEL = {'→': 'client → server', '←': 'server → client'}

    def __init__(self, parent, controller):
        super().__init__(parent, bg=C['bg'])
        self.controller = controller
        self.title('WebSocket Frame Interceptor')
        self.configure(bg=C['bg'])
        self.geometry('640x420')
        lock_popup_size(self)
        self._build()
        # Closing the window just hides it; forward the current frame so the
        # relay thread never blocks forever on a destroyed dialog.
        self.protocol('WM_DELETE_WINDOW', self._on_close)

    def _build(self):
        tk.Label(self, text='Paused WebSocket frame — edit and Forward, or Drop:',
                 bg=C['bg'], font=C['font_b'], anchor='w').pack(
            fill='x', padx=8, pady=(8, 2))
        body = tk.Frame(self, bg=C['bg'])
        body.pack(fill='both', expand=True, padx=8, pady=(0, 4))
        # Compose frontend's WSFrameEditor when present; fall back to a minimal
        # built-in editor otherwise (keeps the panel functional during dev).
        if 'WSFrameEditor' in globals():
            self.editor = WSFrameEditor(body)
            self._fallback = False
        else:
            self.editor = EditText95(body, height=14)
            self._fallback = True
            attach_tooltip(self.editor, 'Edit the paused WebSocket frame’s '
                           'payload, then Forward (or Drop).')
        self.editor.pack(fill='both', expand=True)
        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(fill='x', padx=8, pady=(0, 8))
        # Same ▶▮ / ▶ / ✕ scheme as the Proxy panel toolbar (WS-only here), the
        # three buttons sharing one fixed width + padding so they match in size.
        _ACT_W = 4
        fwd = Btn(bar, text='▶▮', width=_ACT_W, command=self._forward,
                  bg=C['go_bg'], fg=C['action_fg'])
        fwd.pack(side='left', padx=4)
        attach_tooltip(fwd, 'Forward: release this frame and hold the next.')
        fwdall = Btn(bar, text='▶', width=_ACT_W, command=self._forward_all,
                     bg=C['btn'], fg=C['black'])
        fwdall.pack(side='left', padx=4)
        attach_tooltip(fwdall, 'Forward all: release this frame and stop holding '
                               "this stream's frames, then re-intercept.")
        drop = Btn(bar, text='✕', width=_ACT_W, command=self._drop,
                   bg=C['danger_bg'], fg=C['action_fg'])
        drop.pack(side='left', padx=4)
        attach_tooltip(drop, 'Drop: suppress this frame.')
        self._bar = bar

    # ── trap lifecycle (called on the UI thread via the app show-callback) ──
    def show_trap(self, trap):
        """Display `trap` (or hide the dialog when trap is None)."""
        if trap is None:
            try:
                self.withdraw()
            except tk.TclError:
                dbg('ws intercept dialog withdraw failed', cat='proxy-ui')
            return
        dbg('showing paused ws frame', cat='proxy-ui', direction=trap.direction,
            opcode=trap.frame.get('opcode'))
        self._cur_is_binary = (trap.frame.get('opcode') == 0x2)
        self._cur_control = trap.frame.get('opcode') not in (0x1, 0x2)
        frame_dict = {
            'direction': trap.direction,
            'dir_label': self._DIR_LABEL.get(trap.direction, ''),
            'opcode': trap.frame.get('opcode'),
            'opcode_name': trap.frame.get('opcode_name', ''),
            'is_binary': self._cur_is_binary,
            'fin': trap.frame.get('fin', True),
            'length': trap.frame.get('length', len(trap.payload)),
            'url': trap.url,
            'payload': trap.payload,
        }
        if self._fallback:
            self.editor.set_content(
                bytes_to_hex(trap.payload) if self._cur_is_binary
                else trap.payload.decode('utf-8', 'replace'))
        else:
            self.editor.set_frame(frame_dict)
            try:
                self.editor.set_editable(not self._cur_control)
            except Exception:
                dbg_exc('ws frame editor set_editable failed', cat='proxy-ui')
        try:
            self.deiconify()
            self.lift()
        except tk.TclError:
            dbg('ws intercept dialog deiconify failed', cat='proxy-ui')

    def _payload_bytes(self):
        """The edited payload as bytes, from the composed widget or the fallback."""
        if not self._fallback:
            return self.editor.get_payload_bytes()
        text = self.editor.get('1.0', 'end-1c')
        return hex_to_bytes(text) if self._cur_is_binary \
            else text.encode('utf-8')

    def _forward(self):
        try:
            payload = self._payload_bytes()
        except ValueError as e:
            dbg_warn('ws forward blocked by bad hex payload', cat='proxy-ui',
                     err=e)
            messagebox.showerror('Forward frame', f'Bad hex payload:\n{e}',
                                 parent=self)
            return
        self.controller.resolve_ws('forward', payload)

    def _forward_all(self):
        try:
            payload = self._payload_bytes()
        except ValueError as e:
            dbg_warn('ws forward-all: bad hex payload, forwarding original',
                     cat='proxy-ui', err=e)
            payload = None
        self.controller.resolve_ws('forward_all', payload)

    def _drop(self):
        self.controller.resolve_ws('drop')

    def _on_close(self):
        """Hiding the window forwards the current frame unedited so the relay
        thread is never left blocked."""
        self.controller.resolve_ws('forward_all')
        try:
            self.withdraw()
        except tk.TclError:
            dbg('ws intercept dialog close-withdraw failed', cat='proxy-ui')


class TorManagerDialog(ModalToplevel):
    """Configure + control Tor routing: the SOCKS proxy address, the optional
    control port (+ password), and the exit country. Test verifies real egress
    through Tor; New Identity requests a fresh circuit; Save persists the settings
    (and pushes the exit country live when the control port is reachable)."""

    # Curated exit-country list for the dropdown (code → label; '' = any).
    _COUNTRIES = [('', 'Any'),
                  ('ar', 'Argentina'), ('at', 'Austria'), ('au', 'Australia'),
                  ('be', 'Belgium'), ('bg', 'Bulgaria'), ('br', 'Brazil'),
                  ('ca', 'Canada'), ('ch', 'Switzerland'), ('cl', 'Chile'),
                  ('cn', 'China'), ('cz', 'Czechia'), ('de', 'Germany'),
                  ('dk', 'Denmark'), ('ee', 'Estonia'), ('es', 'Spain'),
                  ('fi', 'Finland'), ('fr', 'France'), ('gb', 'United Kingdom'),
                  ('gr', 'Greece'), ('hk', 'Hong Kong'), ('hu', 'Hungary'),
                  ('id', 'Indonesia'), ('ie', 'Ireland'), ('il', 'Israel'),
                  ('in', 'India'), ('ir', 'Iran'), ('is', 'Iceland'),
                  ('it', 'Italy'), ('jp', 'Japan'), ('kr', 'South Korea'),
                  ('lt', 'Lithuania'), ('lu', 'Luxembourg'), ('lv', 'Latvia'),
                  ('md', 'Moldova'), ('mx', 'Mexico'), ('my', 'Malaysia'),
                  ('nl', 'Netherlands'), ('no', 'Norway'), ('nz', 'New Zealand'),
                  ('pl', 'Poland'), ('pt', 'Portugal'), ('ro', 'Romania'),
                  ('rs', 'Serbia'), ('ru', 'Russia'), ('se', 'Sweden'),
                  ('sg', 'Singapore'), ('sk', 'Slovakia'), ('th', 'Thailand'),
                  ('tr', 'Turkey'), ('tw', 'Taiwan'), ('ua', 'Ukraine'),
                  ('us', 'United States'), ('vn', 'Vietnam'),
                  ('za', 'South Africa')]

    def __init__(self, parent):
        super().__init__(parent, modal=True, resizable=False)
        self.title('Manage Tor')
        self.configure(bg=C['bg'])
        s = tor_settings()
        self._vars = {}
        self._cc_label = {code: lbl for code, lbl in self._COUNTRIES}
        self._label_cc = {lbl: code for code, lbl in self._COUNTRIES}

        wrap = tk.Frame(self, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=12, pady=12)

        # Route through Tor — the live on/off toggle (was Options ▾ ▸ Manage ▸
        # Route through Tor). Persisted by set_tor_enabled() and applied live; the
        # fields below only describe WHERE Tor is.
        trow = tk.Frame(wrap, bg=C['bg'])
        trow.pack(fill='x', pady=(0, 8))
        self._route_var = tk.BooleanVar(value=tor_enabled())
        route_cb = tk.Checkbutton(
            trow, text='Route through Tor', variable=self._route_var, bg=C['bg'],
            activebackground=C['bg'], selectcolor=C['window'], highlightthickness=0,
            takefocus=0, font=C['font_b'], anchor='w', command=self._toggle_route)
        route_cb.pack(side='left')
        attach_tooltip(route_cb, 'Send every upstream request (and the raw HTTPS '
                                 "tunnel) through Tor's SOCKS5 proxy. Applies live.")

        def field(label, key, default, show=None):
            fr = tk.Frame(wrap, bg=C['bg'])
            fr.pack(fill='x', pady=3)
            tk.Label(fr, text=label, bg=C['bg'], font=C['font'], width=16,
                     anchor='w').pack(side='left')
            v = tk.StringVar(value=str(s.get(key, default) or ''))
            self._vars[key] = v
            e = Entry95(fr, textvariable=v, width=24)
            if show:
                e.config(show=show)
            e.pack(side='left', fill='x', expand=True)
            attach_tooltip(e, {
                'tor_socks_host': 'Tor SOCKS proxy host; blank uses 127.0.0.1.',
                'tor_socks_port': 'Tor SOCKS proxy port; blank uses 9050.',
                'tor_control_host': 'Tor control-port host; blank uses 127.0.0.1.',
                'tor_control_port': 'Tor control-port number; blank uses 9051.',
                'tor_control_password': 'Tor control-port password; blank for '
                                        'cookie auth or no password.',
            }.get(key, ''))

        field('SOCKS host:', 'tor_socks_host', '127.0.0.1')
        field('SOCKS port:', 'tor_socks_port', 9050)
        field('Control host:', 'tor_control_host', '127.0.0.1')
        field('Control port:', 'tor_control_port', 9051)
        field('Control password:', 'tor_control_password', '', show='*')

        cf = tk.Frame(wrap, bg=C['bg'])
        cf.pack(fill='x', pady=3)
        tk.Label(cf, text='Exit country:', bg=C['bg'], font=C['font'], width=16,
                 anchor='w').pack(side='left')
        cur = (s.get('tor_exit_country') or '').strip().lower()
        self._cc_var = tk.StringVar(value=self._cc_label.get(cur, 'Any'))
        styled_dropdown(cf, self._cc_var,
                        [lbl for _c, lbl in self._COUNTRIES], width=20
                        ).pack(side='left')

        srow = tk.Frame(wrap, bg=C['bg'])
        srow.pack(fill='x', pady=(6, 2))
        self._status_box = StatusBox(srow, size=18)
        self._status_box.pack(side='left', padx=(0, 6))
        # Single clipped line (… suffix) — the full message goes to the log.
        self._status_lbl = ClipLabel(srow)
        self._status_lbl.pack(side='left', fill='x', expand=True)

        bar = tk.Frame(wrap, bg=C['bg'])
        bar.pack(fill='x', pady=(8, 0))
        Btn(bar, text='  Save  ', command=self._save,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='right')
        Btn(bar, text=' Close ', command=self.destroy).pack(side='right', padx=6)
        Btn(bar, text='Test', command=self._test).pack(side='left')
        Btn(bar, text='New Identity',
            command=self._new_identity).pack(side='left', padx=6)

        self.geometry('+%d+%d' % (parent.winfo_rootx() + 60,
                                   parent.winfo_rooty() + 60))

    def _toggle_route(self):
        """Flip 'Route through Tor' live (persisted by set_tor_enabled); mirrors
        the old Options ▾ menu row, including the PySocks-missing hint."""
        on = not tor_enabled()
        set_tor_enabled(on)
        self._route_var.set(tor_enabled())
        if on and not _HAS_SOCKS:
            self._set_status('PySocks not installed — run `pip install PySocks`.',
                             False)
        else:
            log_event('Tor routing %s.' % ('ON' if on else 'OFF'))

    def _collect(self):
        """Read the fields into a settings dict (raises ValueError on bad ports)."""
        return dict(
            tor_socks_host=self._vars['tor_socks_host'].get().strip() or '127.0.0.1',
            tor_socks_port=int(self._vars['tor_socks_port'].get().strip() or 9050),
            tor_control_host=self._vars['tor_control_host'].get().strip() or '127.0.0.1',
            tor_control_port=int(self._vars['tor_control_port'].get().strip() or 9051),
            tor_control_password=self._vars['tor_control_password'].get(),
            tor_exit_country=self._label_cc.get(self._cc_var.get(), ''))

    def _set_status(self, text, ok):
        self._status_lbl.set_text(text)
        (self._status_box.success if ok else self._status_box.fail)()
        if not ok:
            log_event('✖ Tor: %s' % text)

    def _save(self):
        try:
            cfg = self._collect()
        except ValueError as e:
            dbg_warn('tor save: invalid port fields', cat='proxy-ui', err=e)
            self._set_status('SOCKS/Control ports must be numbers.', False)
            return
        dbg_info('saving tor settings', cat='proxy-ui')
        set_tor_settings(**cfg)
        cc = cfg['tor_exit_country']
        if cc:                      # push the exit country to a running Tor
            ok, msg = tor_apply_exit()
            self._set_status('Saved. Exit %s — %s' % (cc.upper(), msg), ok)
        else:
            self._set_status('Saved.', True)

    def _test(self):
        try:
            cfg = self._collect()
            set_tor_settings(**cfg)
        except ValueError as e:
            dbg_warn('tor test: invalid port fields', cat='proxy-ui', err=e)
            self._set_status('SOCKS/Control ports must be numbers.', False)
            return
        dbg_info('testing tor egress', cat='proxy-ui')
        self._set_status('Testing through Tor…', True)
        self.update_idletasks()
        ok, msg = tor_check()
        self._set_status(msg, ok)
        # A SOCKS-level failure means the daemon isn't reachable — MitMagick is
        # only a Tor client and never starts it, so point the user at starting /
        # enabling it, then testing again. (A 'NOT via Tor' or missing-PySocks
        # result is a different problem, so don't nag there.)
        if not ok and msg.startswith('SOCKS test failed'):
            host = cfg.get('tor_socks_host') or '127.0.0.1'
            port = cfg.get('tor_socks_port') or 9050
            messagebox.showwarning(
                'Tor not reachable',
                'Could not reach the Tor SOCKS proxy at %s:%s.\n\n'
                'MitMagick is only a Tor client — it does not start Tor. Start '
                'the daemon yourself, then press Test again:\n\n'
                '  • systemd:     sudo systemctl enable --now tor\n'
                '  • sysv / WSL:  sudo service tor start\n\n'
                'Details: %s' % (host, port, msg),
                parent=self)

    def _new_identity(self):
        try:
            set_tor_settings(**self._collect())
        except ValueError as e:
            dbg_warn('tor new-identity: invalid port fields', cat='proxy-ui',
                     err=e)
            self._set_status('SOCKS/Control ports must be numbers.', False)
            return
        dbg_info('requesting new tor identity', cat='proxy-ui')
        ok, msg = tor_new_identity()
        self._set_status('New identity — ' + msg, ok)


class ProxyPanel(tk.Frame):
    """The intercepting-proxy panel (repeater-style). An intercept toolbar over
    four editable boxes (request line+headers / request body / response
    line+headers / response body). When a flow is trapped it is shown here;
    Forward / Forward-and-continue / Drop drive the InterceptProxy controller, and
    the editor text is parsed back into the flow before it is released — so both
    the request sent and the response delivered can be edited. The Intercept
    button toggles trapping; the Open Browser button launches a real proxied
    browser for manual exploration (traffic flows through the proxy and the
    page live-highlights each element as you use it)."""

    def __init__(self, parent, controller=None, on_open_browser=None,
                 on_save_node=None, on_repeat_node=None, on_fuzz_node=None,
                 is_scan_active=None, on_intercept_change=None,
                 on_import_har=None, on_export_har=None,
                 on_manage_proxy=None,
                 on_open_console=None, **kw):
        """Build the panel; `controller` is the InterceptProxy (may be set later
        via set_controller), `is_scan_active()` reports whether a scan is running
        (intercept can't be turned on during a scan), `on_open_browser()` launches
        the proxied manual browser, `on_save_node(node)` adds a SiteNode to the
        graph, and
        `on_repeat_node(node)` / `on_fuzz_node(node)` open the Repeater / Fuzzer
        seeded with one."""
        super().__init__(parent, bg=C['bg'], relief='ridge', bd=2, **kw)
        self.controller = controller
        self.on_open_browser = on_open_browser
        self.on_import_har = on_import_har   # frontend wires this to app.import_har
        self.on_export_har = on_export_har   # frontend wires this to app.export_har
        self.on_manage_proxy = on_manage_proxy  # → app._open_manage_proxy
        self.on_save_node = on_save_node
        self.on_repeat_node = on_repeat_node
        self.on_fuzz_node = on_fuzz_node
        self.on_open_console = on_open_console
        # History persistence hooks (set by the app post-build; None = no-op):
        #   on_annotate(rec_id, {'tags','note','flag'}) — persist an annotation,
        #   on_history_delete(ids)                      — drop rows from the store,
        #   on_history_clear()                          — wipe stored history.
        self.on_annotate = None
        self.on_history_delete = None
        self.on_history_clear = None
        self.is_scan_active = is_scan_active
        self.on_intercept_change = on_intercept_change  # app hook: kills scan + re-locks
        self._current = None            # the ProxyFlow being shown, or None
        self._ws_current = None         # the held _WSTrap being shown, or None
        self._ws_binary = False         # current held WS frame is binary (hex view)
        self._intercept_locked = False  # True while a scan runs (greys the toggles)
        self.history = []               # every relayed transaction (records)
        self._history_win = None        # the open ProxyHistoryDialog, if any
        self._build()

    def set_controller(self, controller):
        """Attach the InterceptProxy controller and sync the toolbar state."""
        self.controller = controller
        self._refresh_intercept_btn()
        self._update_buttons()

    def _build(self):
        """Build the title bar, intercept toolbar, status line and the 4 boxes."""
        _titlebar(self, 'Proxy').pack(fill='x')
        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(fill='x', padx=4, pady=3)
        # Fixed width (sized to the longer 'OFF' text) so toggling doesn't resize
        # the button and shift the row.
        self.intercept_btn = Btn(bar, text='Intercept: OFF', width=14,
                                 command=self._toggle_intercept,
                                 bg=C['stop_bg'], fg=C['action_fg'])
        self.intercept_btn.pack(side='left', padx=(0, 6))
        # WS Intercept is a SECOND, independent toggle (controller.ws_intercept_
        # enabled) — ON holds every WebSocket text/binary frame in the boxes
        # below, exactly like the HTTP Intercept flow. It lives as a checkbox in
        # Options ▾ ▸ Manage proxy (a checkbox in ProxySettingsDialog), not here.
        # The three action buttons share one fixed width + padding so they render
        # identical in size (▶▮ Forward | ▶ Forward all | ✕ Drop).
        _ACT_W = 4
        # ▶▮ forward ONE step: release the current item and hold the next. The
        # vertical bar (▮) hugs the triangle as a short, thick "step" mark. Grey
        # button, black icon; greyed/blocked when the proxy isn't running. Shared
        # by HTTP flows and held WS frames.
        self.fwd_btn = Btn(bar, text='▶▮', width=_ACT_W, command=self._forward,
                           bg=C['btn'], fg=C['black'], state='disabled')
        self.fwd_btn.pack(side='left', padx=2)
        attach_tooltip(self.fwd_btn, 'Forward: release the current item and hold '
                                     'the next one.')
        # ▶ Forward all: release the current item AND everything held, then turn
        # Intercept OFF so all later traffic flows until the user re-enables it
        # (HTTP: an intercepting proxy's "intercept off"; WS: forward this stream's
        # frames). Always visible, between Forward and Drop. Serves both HTTP and
        # WS (see _forward_all).
        self.fwdall_btn = Btn(bar, text='▶', width=_ACT_W,
                              command=self._forward_all,
                              bg=C['btn'], fg=C['black'], state='disabled')
        self.fwdall_btn.pack(side='left', padx=2)
        attach_tooltip(self.fwdall_btn,
                       'Forward all: release the current item and everything held, '
                       'then turn Intercept off — traffic flows until you switch '
                       'Intercept back on.')
        # Drop keeps its red colour even when blocked (only its state changes).
        self.drop_btn = Btn(bar, text='✕', width=_ACT_W, command=self._drop,
                            bg=C['stop_bg'], fg=C['action_fg'], state='disabled')
        self.drop_btn.pack(side='left', padx=2)
        # Top-right Options ▾: Encode/Decode·Sign·Crack over the four boxes, plus
        # the proxy-specific History (browse/save past transactions) and Open
        # Browser (launch a real browser routed through the proxy for ZAP-style
        # manual exploring) — both moved here from the toolbar.
        self._codec_btn = build_codec_menus(
            bar, lambda: [self.req_txt, self.body_txt,
                          self.resp_txt, self.resp_body_txt], side='right',
            show_media=True, crlf=False, reset_view=self._reset_view,
            # Send-side config (CRLF bodies, extra headers, upstream system proxy
            # / Tor) lives in the Manage proxy / Manage Tor popups, opened from
            # the Proxy section (there is no separate Manage section).
            extra_items=lambda: self.search_bar.rows() + [
                                 (divider('Proxy'), None),
                                 ('History', self._open_history),
                                 ('Manage proxy', self._manage_proxy),
                                 ('Manage Tor', self._manage_tor),
                                 ('Open Browser', self._open_browser),
                                 ('Open Console', self._open_console)])

        cont, self.req_txt, self.body_txt, self.resp_txt, self.resp_body_txt = \
            _build_req_resp_fixed(self, req_label='Request Headers',
                                  body_label='Request Body',
                                  resp_label='Response Headers',
                                  resp_body_label='Response Body',
                                  req_editable=True, resp_editable=True,
                                  media=True)
        cont.pack(fill='both', expand=True, padx=6, pady=(2, 4))
        self._view_conts = [cont]      # Options ▾ ▸ Reset view re-centres these
        # Options ▾ ▸ Search — this panel's own request and response boxes only.
        # Search: the clicked box; Search all: all four.
        self.search_bar = SearchHub(self, groups=[
            lambda: [self.req_txt, self.body_txt,
                     self.resp_txt, self.resp_body_txt]])
        self._show_empty()
        # Right-click anywhere in the panel opens the same Options menu.
        bind_rightclick_menu(self, self._codec_btn.open_menu)

    # ── status / intercept toggle ──
    def set_status(self, msg):
        """No-op: the panel has no status line (proxy status shows in the app's
        status bar). Kept so existing callers stay valid."""
        return

    def _toggle_intercept(self):
        """Flip interception on/off via the controller and re-sync the toolbar.
        The button is greyed-out while a scan runs (the scanner and interceptor
        can't run together); the app's on_intercept_change handler also kills any
        running scan as a safeguard when intercept goes ON."""
        if not self.controller:
            return
        self.controller.set_intercept(not self.controller.intercept)
        self._refresh_intercept_btn()
        self._update_buttons()
        if self.on_intercept_change is not None:
            self.on_intercept_change(self.controller.intercept)

    def set_intercept_locked(self, locked):
        """Grey out / re-enable the intercept toggles (locked while a scan runs —
        scanning and intercepting, HTTP or WS, are mutually exclusive). The HTTP
        Intercept button greys directly; the WS Intercept toggle lives in the
        Manage Proxy popup, so `_intercept_locked` disables its checkbox (the app
        calls that popup's refresh_ws_lock while it is open)."""
        self._intercept_locked = bool(locked)
        b = getattr(self, 'intercept_btn', None)
        try:
            if b is not None:
                b.config(state=('disabled' if locked else 'normal'))
        except tk.TclError:
            dbg('intercept button lock state update failed', cat='proxy-ui')

    def _refresh_intercept_btn(self):
        """Repaint the Intercept button: green ON, red OFF (fixed width)."""
        on = bool(self.controller and self.controller.intercept)
        self.intercept_btn.config(
            text=('Intercept: ON' if on else 'Intercept: OFF'),
            bg=(C['go_bg'] if on else C['stop_bg']), fg=C['action_fg'])

    def _ws_intercept_enabled(self):
        """True when the controller is holding WebSocket frames."""
        return bool(self.controller
                    and getattr(self.controller, 'ws_intercept_enabled', False))

    def _toggle_ws_intercept(self):
        """Flip WebSocket interception on/off via the controller (driven by the
        WS Intercept checkbox in the Manage Proxy popup). Independent of the HTTP
        Intercept toggle. Notifies the app (on_intercept_change) so a running scan
        is killed and the scan/intercept locks re-sync — WS intercept and scanning
        are mutually exclusive too."""
        if not self.controller or self._intercept_locked:
            return
        self.controller.set_ws_intercept(not self._ws_intercept_enabled())
        self._update_buttons()
        if self.on_intercept_change is not None:
            self.on_intercept_change(self._ws_intercept_enabled())

    # ── flow display ──
    def _reset_view(self):
        """Options ▾ ▸ Reset view — re-centre the request/response resize bars."""
        _reset_view_conts(getattr(self, '_view_conts', ()))

    def _set_resp_editable(self, on):
        """Make Response Headers (`resp_txt`) + Response Body (`resp_body_txt`)
        editable (`on`) or read-only. They're editable EXACTLY when a response is
        intercepted (flow.phase == 'response'); read-only for a held request, a
        held WS frame, or the empty state — matching `_edited_head_body`, which
        only reads the response boxes in response phase. Read-only is enforced by
        swallowing user keystrokes (copy / selection / navigation still work);
        programmatic set_content/fill_body is unaffected, so the boxes still
        refresh normally."""
        for box in (self.resp_txt, self.resp_body_txt):
            box._resp_readonly = not on
            # Read-only like every uneditable box: selectable/copyable, but no
            # caret and an arrow pointer; editable restores both.
            try:
                if not hasattr(box, '_resp_caret'):
                    box._resp_caret = (box.cget('insertwidth'),
                                       box.cget('insertontime'),
                                       box.cget('cursor'))
                iw, ion, cur = box._resp_caret
                box.config(insertwidth=iw if on else 0,
                           insertontime=ion if on else 0,
                           cursor=cur if on else 'arrow')
            except tk.TclError:
                pass
            if not getattr(box, '_resp_ro_bound', False):
                box.bind('<Key>', self._resp_ro_guard, add='+')
                for seq in ('<<Paste>>', '<<Cut>>', '<Button-2>'):
                    box.bind(seq, self._resp_ro_block, add='+')
                box._resp_ro_bound = True

    @staticmethod
    def _resp_ro_guard(ev):
        """`<Key>` guard for a response box: block edits while read-only (reusing
        Text95's rule so copy/navigation keys pass), else let the key through."""
        if not getattr(ev.widget, '_resp_readonly', False):
            return None
        return Text95._block_edit(ev)

    @staticmethod
    def _resp_ro_block(ev):
        """Swallow paste / cut / middle-click paste while a response box is
        read-only."""
        return 'break' if getattr(ev.widget, '_resp_readonly', False) else None

    def _show_empty(self):
        """Clear the editor (no flow trapped)."""
        self._current = None
        self.req_txt.set_content('')
        self.body_txt.set_content('')
        set_media_bytes(self.resp_body_txt, None)
        _set_split(self.resp_txt, self.resp_body_txt, '')
        self._set_resp_editable(False)      # nothing held → response boxes read-only
        self._update_buttons()
        sb = getattr(self, 'search_bar', None)
        if sb is not None:
            sb.refresh()

    def show_item(self, flow):
        """Display a trapped flow (request or response phase), or clear when None.
        Called on the UI thread by the controller."""
        self._current = flow
        self._refresh_intercept_btn()
        if flow is None:
            self._show_empty()
            return
        # Heads as text; bodies through fill_body (decoded per Content-Encoding,
        # byte-faithful, remembered so read_body can tell an untouched body).
        _set_split(self.req_txt, self.body_txt, flow.raw_request())
        fill_body(self.body_txt, flow.req_body, flow.req_headers)
        if flow.phase == 'request':
            set_media_bytes(self.resp_body_txt, None)
            _set_split(self.resp_txt, self.resp_body_txt, '')
            self._set_resp_editable(False)   # no response yet → read-only
            self.set_status(f'intercepted REQUEST: {flow.method} {flow.url[:80]}')
        else:
            _set_split(self.resp_txt, self.resp_body_txt, flow.raw_response())
            fill_body(self.resp_body_txt, flow.resp_body, flow.resp_headers)
            self._set_resp_editable(True)    # intercepted RESPONSE → editable
            self.set_status(f'intercepted RESPONSE: {flow.status} {flow.url[:80]}')
        self._update_buttons()
        sb = getattr(self, 'search_bar', None)
        if sb is not None:
            sb.refresh()

    _WS_DIR_LABEL = {'→': 'client → server', '←': 'server → client'}

    def _ws_held_count(self):
        """How many WS frames are held right now (the one shown + any queued),
        via the controller's public accessor; 0 if unavailable."""
        try:
            return int(self.controller.ws_held_count())
        except (AttributeError, TypeError, ValueError):
            dbg('ws held-count unavailable', cat='proxy-ui')
            return 0

    def _ws_ctx_line(self, trap):
        """The Request Headers context line for a held WS frame: direction /
        opcode / fin / len, a '· WS held: N' tail when more than one is held
        (shown + queued), then the url. Single source of truth for both the
        initial render (show_ws_trap) and the live-count refresh."""
        dir_label = self._WS_DIR_LABEL.get(trap.direction, trap.direction or '')
        op = trap.frame.get('opcode_name') or ''
        fin = trap.frame.get('fin', True)
        length = trap.frame.get('length', len(trap.payload or b''))
        held = self._ws_held_count()
        return ('WebSocket frame  [%s]  opcode=%s  fin=%s  len=%s%s\n%s'
                % (dir_label, op, fin, length,
                   ('   ·   WS held: %d' % held) if held > 1 else '', trap.url))

    def _refresh_ws_count(self, depth=None):
        """controller.on_ws_count_change handler (UI thread): update ONLY the
        Request Headers context/count line for the held WS frame, so a frame
        queuing behind the shown one (or a release) updates 'WS held: N' live.
        Deliberately does NOT touch the Request Body — the user may be mid-edit on
        the held frame's payload. `depth` is the new count (ignored; _ws_ctx_line
        reads ws_held_count() itself). No-op when nothing is held."""
        trap = self._ws_current
        if trap is None:
            return
        try:
            self.req_txt.set_content(self._ws_ctx_line(trap))
        except tk.TclError:
            dbg('ws count-line refresh on torn-down box', cat='proxy-ui')

    def show_ws_trap(self, trap):
        """Display a held WebSocket frame (routed here by app._ws_trap_show), or
        clear and restore the empty view when `trap` is None. The payload goes in
        the Request Body box (hex when the frame is binary), a direction / opcode /
        url context line in Request Headers, and the Response side is blanked.
        Called on the UI thread (the controller marshals via ui_call)."""
        if trap is None:
            self._ws_current = None
            self._show_empty()
            self._update_buttons()
            self.set_status('')
            return
        self._ws_current = trap
        self._ws_binary = (trap.frame.get('opcode') == 0x2)
        payload = trap.payload or b''
        # Context line in Request Headers (direction/opcode/fin/len + the held
        # count), its single source of truth in _ws_ctx_line so the live-count
        # refresh rewrites exactly this line.
        self.req_txt.set_content(self._ws_ctx_line(trap))
        self.body_txt.set_content(
            bytes_to_hex(payload) if self._ws_binary
            else payload.decode('utf-8', 'replace'))
        # Blank the response side while a frame is held (and keep it read-only —
        # there's no intercepted response to edit for a WS frame).
        set_media_bytes(self.resp_body_txt, None)
        _set_split(self.resp_txt, self.resp_body_txt, '')
        self._set_resp_editable(False)
        self._update_buttons()
        self.set_status(
            'Held WS frame (%s) — edit the Body and ▶| forward, or ✕ drop'
            % self._WS_DIR_LABEL.get(trap.direction, trap.direction or ''))
        sb = getattr(self, 'search_bar', None)
        if sb is not None:
            sb.refresh()

    def _update_buttons(self):
        """Enable/disable the toolbar buttons by intercept state. With intercept
        OFF everything here is greyed/blocked (the drop button stays red, only its
        state changes). With intercept ON, the buttons also need a trapped flow. A
        held WS frame enables them independently of HTTP intercept. Forward (▶|),
        Forward all (▶) and Drop (✕) share one condition: something is held now."""
        on = bool(self.controller and self.controller.intercept)
        have = self._current is not None
        ws = self._ws_current is not None
        active = (on and have) or ws
        for btn in (self.fwd_btn, self.fwdall_btn, self.drop_btn):
            btn.config(state=('normal' if active else 'disabled'))

    # ── actions ──
    def _edited_head_body(self):
        """The editor's head text and, for the body, a callable mapping the
        edited head's headers to the FINAL wire bytes (helpers.wire_body): the
        box knows whether it is untouched and which view — decoded or
        compressed (Decompress OFF) — it shows, so it alone can say what to
        send. Called by the controller on this (UI) thread."""
        if self._current is not None and self._current.phase == 'response':
            head, box = self.resp_txt.get('1.0', 'end'), self.resp_body_txt
        else:
            head, box = self.req_txt.get('1.0', 'end'), self.body_txt
        return head, (lambda headers, box=box: wire_body(box, headers))

    def _ws_payload_bytes(self):
        """The edited WS payload as bytes from the Request Body box — hex-decoded
        when the held frame is binary, else UTF-8 (unmasked bytes; the controller
        re-masks per direction on forward). Raises ValueError on bad hex."""
        text = self.body_txt.get('1.0', 'end-1c')
        return hex_to_bytes(text) if self._ws_binary else text.encode('utf-8')

    def _ws_resolve(self, action):
        """Forward (with the edited payload) or forward-all a held WS frame."""
        if not self.controller:
            return
        try:
            payload = self._ws_payload_bytes()
        except ValueError as e:
            dbg_warn('panel ws forward blocked by bad hex payload', cat='proxy-ui',
                     err=e)
            messagebox.showerror('Forward frame', 'Bad hex payload:\n%s' % e,
                                 parent=self)
            return
        self.controller.resolve_ws(action, payload)

    def _resolve_http(self, action):
        """Resolve the current HTTP flow with `action` ('forward' or
        'forward_all'), applying the editor's edits to the shown flow. Mapping an
        edited pretty-printed body back to its bytes (wire_body, run by the
        controller here on the UI thread) can take ~1 s on a big body, so show a
        busy cursor meanwhile."""
        if not (self.controller and self._current):
            return
        head, body = self._edited_head_body()
        top = self.winfo_toplevel()
        try:
            top.config(cursor='watch')
            top.update_idletasks()
        except tk.TclError:
            dbg('setting busy cursor failed', cat='proxy-ui')
        try:
            self.controller.resolve(action, head, body)
        finally:
            try:
                top.config(cursor='')
            except tk.TclError:
                dbg('clearing busy cursor failed', cat='proxy-ui')

    def _forward(self):
        """Forward ONE step (▶|): release the current item and hold the next. A
        held WS frame takes priority — forward it (with the edited payload) via
        resolve_ws; otherwise forward the current HTTP flow (request → fetch + trap
        response; response → deliver), applying any edits."""
        if self._ws_current is not None:
            self._ws_resolve('forward')
            return
        self._resolve_http('forward')

    def _forward_all(self):
        """Forward all (▶): release the shown item and everything held, then turn
        Intercept OFF so all subsequent traffic flows until the user re-enables it
        — an intercepting proxy's "intercept off" (no auto re-arm). A held
        WS frame takes priority — resolve_ws('forward_all') forwards the rest of
        THAT WebSocket stream's frames (its own per-connection control)."""
        if self._ws_current is not None:
            self._ws_resolve('forward_all')
            return
        self._resolve_http('forward_all')
        # The controller turned interception off — re-sync the toolbar exactly
        # like a manual Intercept-off toggle (repaint the button, re-enable SCAN
        # via the app's on_intercept_change, refresh the action buttons).
        self._refresh_intercept_btn()
        self._update_buttons()
        if self.on_intercept_change is not None:
            self.on_intercept_change(self.controller.intercept)

    def _drop(self):
        """Drop the current item. A held WS frame takes priority (resolve_ws
        ('drop') suppresses it); otherwise drop the current HTTP flow (the client
        gets a 502 / the connection closes)."""
        if self._ws_current is not None:
            if self.controller:
                self.controller.resolve_ws('drop')
            return
        if not (self.controller and self._current):
            return
        self.controller.resolve('drop')

    # ── save as node (shared with the History popup) ──
    @staticmethod
    def _classify_node_type(url, status, content_type):
        """Pick a tree node type from the response (mirrors the auto-capture
        classifier)."""
        ct = (content_type or '').lower()
        path = (urlparse(url).path or '').lower()
        if status and 300 <= status < 400:
            return 'redirect'
        if 'javascript' in ct or path.endswith('.js'):
            return 'script'
        if 'html' in ct:
            return 'page'
        if any(path.endswith(e) for e in ('.css', '.png', '.jpg', '.jpeg', '.gif',
                                          '.svg', '.ico', '.woff', '.woff2', '.ttf')):
            return 'file'
        if 'json' in ct or 'xml' in ct:
            return 'endpoint'
        return 'page'

    @staticmethod
    def _referer_parent(req_headers, self_url):
        """The Referer URL to use as the node's parent (so it nests under the page
        that triggered it), or None when absent / self-referential."""
        for k, v in (req_headers or {}).items():
            if k.lower() == 'referer' and v and v != self_url:
                return v
        return None

    @classmethod
    def build_node(cls, method, url, req_headers, req_body, status, reason,
                   resp_headers, resp_body, time_ms=None):
        """Build a user-created (edited=True) SiteNode from a captured request /
        response, parented to its Referer. Shared by the panel button and the
        History popup so both produce identical nodes. Bodies may be wire bytes
        (decoded per Content-Encoding for the text fields, and kept exactly in
        req_raw/resp_raw when the text can't reproduce them) or text."""
        req_headers = dict(req_headers or {})
        resp_headers = dict(resp_headers or {})
        ct = resp_headers.get('Content-Type', '') or next(
            (v for k, v in resp_headers.items() if k.lower() == 'content-type'),
            '')
        node = SiteNode(url=url,
                        node_type=cls._classify_node_type(url, status, ct),
                        parent_url=cls._referer_parent(req_headers, url))
        body = decoded_text(req_body, req_headers) \
            if isinstance(req_body, bytes) else (req_body or '')
        rbody = decoded_text(resp_body, resp_headers) \
            if isinstance(resp_body, bytes) else (resp_body or '')
        node.req_method = method
        node.req_url = url
        node.req_headers = req_headers
        node.req_body = body
        node.req_raw = faithful_raw(req_body, body)
        node.headers = resp_headers
        node.status_code = status
        node.resp_status = status
        node.resp_reason = reason or ''
        node.resp_headers = resp_headers
        node.resp_body = rbody
        node.resp_raw = faithful_raw(resp_body, rbody)
        node.content_type = ct
        node.raw_html = rbody
        node.text_content = rbody
        node.time_ms = time_ms
        node.scanned = True
        node.edited = True
        return node

    def _save_as_node(self):
        """Save the displayed (sent + caught) flow as a graph node."""
        f = self._current
        if not (f is not None and f.status is not None and self.on_save_node):
            return
        node = self.build_node(f.method, f.url, f.req_headers, f.req_body,
                               f.status, f.reason, f.resp_headers, f.resp_body,
                               time_ms=getattr(f, 'time_ms', None))
        self.on_save_node(node)

    # ── history ──
    def record_flow(self, flow):
        """Snapshot a completed proxied transaction into the history (and push it
        to an open History popup). Called on the UI thread for every flow the
        proxy relays, trapped or not."""
        rq_head, rq_body = split_req_body(flow.raw_request())
        rs_head, rs_body = split_req_body(flow.raw_response())
        req_size = len(flow.req_body) if isinstance(flow.req_body, bytes) \
            else len((flow.req_body or '').encode('utf-8', 'replace'))
        resp_size = len(flow.resp_body) if isinstance(flow.resp_body, bytes) \
            else len((flow.resp_body or '').encode('utf-8', 'replace'))
        rec = {
            'id': flow.id,
            'source': 'proxy',
            'method': flow.method,
            'url': flow.url,
            'status': flow.status,
            'reason': flow.reason,
            'req_size': req_size,
            'resp_size': resp_size,
            'time_ms': getattr(flow, 'time_ms', None),
            'req_headers': dict(flow.req_headers),
            'resp_headers': dict(flow.resp_headers),
            'req_head': rq_head,
            'req_body': rq_body,
            'resp_head': rs_head,
            'resp_body': rs_body,
            # History annotations (feature #5) — edited in the History popup.
            'tags': [], 'note': '', 'flag': '',
        }
        rec.update(flow.media_fields())     # 'resp_bytes' for media responses
        # Exact wire bytes for bodies the text view can't reproduce (compressed
        # or non-UTF-8), so the History box shows them decoded/byte-faithful via
        # fill_body. Plain-text bodies skip this to keep memory/session.db small.
        for key, raw, text in (('req_raw', flow.req_body, rq_body),
                               ('resp_raw', flow.resp_body, rs_body)):
            if faithful_raw(raw, text) is not None:
                rec[key] = raw
        self.history.append(rec)
        if self._history_win is not None:
            self._history_win.add_row(rec)

    def record_external(self, raw, base_url, response, response_text,
                        source='repeater'):
        """Record a Repeater/Fuzzer-generated transaction in the history, tagged
        with `source` ('repeater'/'fuzzer') so the History popup's Type column
        shows R / F. `raw` is the sent request text, `response` the
        requests.Response (or None), `response_text` the formatted raw response.
        Runs on the UI thread."""
        parsed = parse_raw_request(raw, base_url)
        if not parsed:
            dbg_warn('external record skipped: request parse failed',
                     cat='proxy-ui', source=source)
            return
        method, url, req_headers, req_body = parsed
        req_head, _ = split_req_body(raw)
        resp_head, resp_body = split_req_body(response_text or '')
        if response is not None:
            status = response.status_code
            reason = getattr(response, 'reason', '') or ''
            resp_headers = dict(response.headers)
        else:
            status, reason, resp_headers = None, '', {}
        rb = req_body or ''
        rec = {
            'id': next(ProxyFlow._ids),     # shared id counter — never collides
            'source': source,
            'method': method, 'url': url, 'status': status, 'reason': reason,
            'req_size': len(rb.encode('utf-8', 'replace')),
            'resp_size': len((resp_body or '').encode('utf-8', 'replace')),
            'time_ms': response_time_ms(response),
            'req_headers': dict(req_headers or {}),
            'resp_headers': resp_headers,
            'req_head': req_head, 'req_body': rb,
            'resp_head': resp_head, 'resp_body': resp_body,
            'tags': [], 'note': '', 'flag': '',
        }
        if response is not None:
            rec.update(media_record_fields(
                response.headers.get('Content-Type', ''), response.content))
        self.history.append(rec)
        if self._history_win is not None:
            self._history_win.add_row(rec)

    def record_node(self, node, source='scan'):
        """Record a scanner-captured request/response (a SiteNode) in the history,
        tagged `source` ('scan') so the Type column shows 'S'. Builds the row from
        the node's captured request/response fields. Runs on the UI thread."""
        url = node.req_url or node.url
        if not url:
            dbg_warn('node record skipped: no url', cat='proxy-ui', source=source)
            return
        method = node.req_method or 'GET'
        req_headers = dict(node.req_headers or {})
        resp_headers = dict(node.resp_headers or {})
        req_body = node.req_body if isinstance(node.req_body, str) \
            else (node.req_body or b'').decode('utf-8', 'replace')
        resp_body = node.resp_body if isinstance(node.resp_body, str) \
            else (node.resp_body or b'').decode('utf-8', 'replace')
        status = node.resp_status
        reason = node.resp_reason or ''
        pu = urlparse(url)
        path = (pu.path or '/') + (('?' + pu.query) if pu.query else '')
        rlines = [f'{method} {path} HTTP/1.1', f'Host: {pu.netloc}']
        rlines += [f'{k}: {v}' for k, v in req_headers.items()
                   if k.lower() != 'host']
        req_head = '\n'.join(rlines)
        slines = [(f'HTTP/1.1 {status if status is not None else ""} '
                   f'{reason}').rstrip()]
        slines += [f'{k}: {v}' for k, v in resp_headers.items()]
        resp_head = '\n'.join(slines)
        rec = {
            'id': next(ProxyFlow._ids),
            'source': source,
            'method': method, 'url': url, 'status': status, 'reason': reason,
            'req_size': len(req_body.encode('utf-8', 'replace')),
            'resp_size': len(resp_body.encode('utf-8', 'replace')),
            'req_headers': req_headers, 'resp_headers': resp_headers,
            'req_head': req_head, 'req_body': req_body,
            'resp_head': resp_head, 'resp_body': resp_body,
            'tags': [], 'note': '', 'flag': '',
        }
        rec.update(media_record_fields(node.content_type or '',
                                       getattr(node, 'resp_bytes', None)))
        self.history.append(rec)
        if self._history_win is not None:
            self._history_win.add_row(rec)

    def _open_history(self):
        """Open (or focus) the proxy History popup."""
        if self._history_win is not None and self._history_win.winfo_exists():
            self._history_win.lift()
            self._history_win.focus_force()
            return
        self._history_win = ProxyHistoryDialog(self.winfo_toplevel(), self)

    def _open_browser(self):
        """Launch the proxied manual-explore browser via the app callback."""
        dbg_info('launching proxied browser', cat='proxy-ui')
        if self.on_open_browser is not None:
            self.on_open_browser()

    def _open_console(self):
        """Open the Console with no address preset (Options ▾ ▸ Open Console)."""
        if self.on_open_console is not None:
            self.on_open_console(None)

    def _import_har(self):
        """Import a .har capture via the app callback (History ▸ Options ▾ ▸
        Import as HAR)."""
        if self.on_import_har is not None:
            self.on_import_har()

    def _export_har(self, records=None):
        """Export proxy history to a .har capture via the app callback (History ▸
        Options ▾ ▸ Export all as HAR). With `records`, only those rows (History
        ▸ Export selected as HAR)."""
        if self.on_export_har is not None:
            if records is None:
                self.on_export_har()
            else:
                self.on_export_har(records=records)

    def _manage_tor(self):
        """Open the Manage Tor configuration popup (Options ▾ ▸ Manage ▸ Manage
        Tor — the SOCKS/control config plus the live 'Route through Tor' toggle)."""
        TorManagerDialog(self.winfo_toplevel())

    def _manage_proxy(self):
        """Open the Manage Proxy popup via the app callback (Options ▾ ▸ Manage ▸
        Manage proxy — listen port, CA, and the send-side toggles: CRLF body,
        WS Intercept, system proxy, and the Add-Headers editor)."""
        if self.on_manage_proxy is not None:
            self.on_manage_proxy()


